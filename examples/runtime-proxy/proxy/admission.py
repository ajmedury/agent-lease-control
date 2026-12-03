"""Verify broker passports and consult the authoritative grant on every request."""

import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

import jwt
from fastapi import HTTPException

BINDINGS = ("sub", "cluster_id", "namespace", "service_account_uid", "pod_uid", "run_id", "grant_id")
MAX_LIFETIME = 300
MAX_GRANT_AGE = 5
PASSPORT_TYPE = "agent-passport+jwt"
PASSPORT_ALGORITHM = "RS256"


def identifier(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.isascii() and value.isprintable()


def ed25519_public_key(key):
    return key.get("kty") == "OKP" and key.get("crv") == "Ed25519"


def rsa_public_key(key):
    return key.get("kty") == "RSA" and not any(
        field in key for field in ("p", "q", "dp", "dq", "qi", "oth")
    )


def public_keys(path, algorithm, valid_key):
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("Oversized key set")
    keys = json.loads(data)["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
        raise ValueError("Expected a bounded set of passport keys")
    result = {}
    for key in keys:
        if (
            not identifier(key.get("kid")) or key["kid"] in result
            or not valid_key(key)
            or key.get("alg") != algorithm or "d" in key
            or key.get("use", "sig") != "sig"
        ):
            raise ValueError("Invalid passport key set")
        public_key = jwt.PyJWK.from_dict(key, algorithm=algorithm).key
        if algorithm == "RS256" and public_key.key_size < 2048:
            raise ValueError("RSA signing key is too small")
        result[key["kid"]] = public_key
    return result


@dataclass(frozen=True)
class Principal:
    claims: dict
    tenant: str
    roles: tuple[str, ...]
    grant_expires: int
    checked_at: int
    grant_version: int
    policy: tuple[str, int, str] | None = None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ControlPlaneEndpoint:
    """Fixed, mutually authenticated control-plane JSON endpoint."""

    def __init__(self, url, secrets_dir):
        endpoint = urlsplit(url)
        if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.fragment:
            raise ValueError("Control-plane endpoint must be a fixed HTTPS URL")
        self.url = url
        context = ssl.create_default_context(cafile=str(secrets_dir / "grant-ca.crt"))
        context.load_cert_chain(secrets_dir / "grant-client.crt", secrets_dir / "grant-client.key")
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())

    def exchange(self, message):
        body = json.dumps(message).encode()
        request = Request(self.url, body, {"Content-Type": "application/json", "Cache-Control": "no-store"})
        with self.opener.open(request, timeout=2) as response:
            payload = response.read(16385)
        if len(payload) > 16384:
            raise ValueError("Oversized control-plane result")
        return json.loads(payload)


class LiveGrants(ControlPlaneEndpoint):
    """Nonce-bound lookup without an allow cache."""

    def lookup(self, broker, grant_id, nonce):
        return self.exchange({"broker": broker, "grant_id": grant_id, "nonce": nonce})


class Admission:
    requires_broker_claim = True

    def __init__(self, issuer, broker, audience, keys_file, grants, clock=time.time, *, algorithm="EdDSA"):
        if algorithm not in ("EdDSA", PASSPORT_ALGORITHM):
            raise ValueError("Unsupported passport algorithm")
        self.algorithm = algorithm
        if not all(map(identifier, (issuer, broker, audience))):
            raise ValueError("Issuer and broker audience are required")
        self.issuer = issuer
        self.broker = broker
        self.audience = audience
        self.keys_file = Path(keys_file)
        self.grants = grants
        self.clock = clock
        self.read_keys()

    def read_keys(self):
        if self.algorithm == PASSPORT_ALGORITHM:
            return public_keys(self.keys_file, self.algorithm, rsa_public_key)
        return public_keys(self.keys_file, self.algorithm, ed25519_public_key)

    def authenticate(self, header):
        try:
            scheme, token = header.split(" ")
            if scheme.lower() != "bearer" or not 0 < len(token) <= 8192:
                raise ValueError
            metadata = jwt.get_unverified_header(token)
            if (
                metadata.get("alg") != self.algorithm or not identifier(metadata.get("kid"))
                or (self.algorithm == PASSPORT_ALGORITHM and (
                    metadata.get("typ") != PASSPORT_TYPE or "crit" in metadata
                ))
            ):
                raise ValueError
        except (ValueError, jwt.PyJWTError):
            raise HTTPException(401, "Invalid passport", headers={"WWW-Authenticate": "Bearer"}) from None

        try:
            key = self.read_keys().get(metadata["kid"])
        except Exception:
            raise HTTPException(503, "Passport key state unavailable") from None

        try:
            if key is None:
                raise ValueError
            claims = jwt.decode(
                token, key, algorithms=[self.algorithm], issuer=self.issuer, audience=self.audience,
                options={
                    "require": ["iss", "aud", "iat", "exp", "jti", *BINDINGS]
                    + (["broker_id"] if self.requires_broker_claim else []),
                    "strict_aud": True, "verify_iat": False, "verify_exp": False, "verify_nbf": False,
                },
            )
            now = self.clock()
            if (
                (self.requires_broker_claim and claims["broker_id"] != self.broker)
                or not all(identifier(claims[name]) for name in (*BINDINGS, "jti"))
                or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or not claims["iat"] <= now < claims["exp"]
                or not 0 < claims["exp"] - claims["iat"] <= MAX_LIFETIME
                or ("nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now))
            ):
                raise ValueError
        except (jwt.PyJWTError, ValueError):
            raise HTTPException(401, "Invalid passport", headers={"WWW-Authenticate": "Bearer"}) from None
        return self.check_grant(claims)

    def check_grant(self, claims):
        nonce = secrets.token_urlsafe(24)
        started = self.clock()
        try:
            grant = self.grants.lookup(self.broker, claims["grant_id"], nonce)
            now = self.clock()
            checked = grant["checked_at"]
            if (
                grant["nonce"] != nonce or type(checked) is not int
                or not 0 <= now - started <= MAX_GRANT_AGE
                or not 0 <= now - checked < MAX_GRANT_AGE
                or type(grant["active"]) is not bool
            ):
                raise ValueError
            if not grant["active"]:
                raise HTTPException(403, "Inactive grant")
            expires = grant["expires_at"]
            version = grant["grant_version"]
            tenant, roles = grant["tenant"], grant["roles"]
            if (
                type(expires) is not int or type(version) is not int or version < 1 or not identifier(tenant)
                or not isinstance(roles, list) or len(roles) > 32 or not all(map(identifier, roles))
            ):
                raise ValueError
            if (
                grant["broker"] != self.broker or grant["issuer"] != self.issuer or grant["audience"] != self.audience
                or any(grant[name] != claims[name] for name in BINDINGS)
                or now >= expires
            ):
                raise HTTPException(403, "Inactive grant")
            if now >= claims["exp"]:
                raise HTTPException(401, "Expired passport", headers={"WWW-Authenticate": "Bearer"})
            if self.algorithm != PASSPORT_ALGORITHM:
                return Principal(claims, tenant, tuple(roles), expires, checked, version)
            policy = grant["broker_policy"]
            if (
                not isinstance(policy, dict) or set(policy) != {"id", "version", "engine", "sha256"}
                or not identifier(policy["id"]) or type(policy["version"]) is not int or policy["version"] < 1
                or not isinstance(policy["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", policy["sha256"])
            ):
                raise ValueError
            if policy["engine"] != "dogwood":
                raise HTTPException(403, "Policy assignment mismatch")
            assignment = (policy["id"], policy["version"], policy["sha256"])
            return Principal(claims, tenant, tuple(roles), expires, checked, version, assignment)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, "Grant state unavailable") from None
