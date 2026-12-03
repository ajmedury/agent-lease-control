"""Admission and local mean authorization for Agent Control Plane lifecycle v1."""

import hashlib
import json
import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from fastapi import HTTPException

from admission import Admission, BINDINGS, MAX_GRANT_AGE, PASSPORT_ALGORITHM, NoRedirect
from authorization import Authorization

UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
SUBJECT = re.compile(rf"({LABEL})/{LABEL}")
SHA256 = re.compile(r"[a-f0-9]{64}")
MAX_REGISTRY_BYTES = 6 * 65536 + 1024


@dataclass(frozen=True)
class LifecyclePrincipal:
    claims: dict
    grant_expires: float
    checked_at: float
    policy: tuple[str, int, str]
    tenant: str


class Registry:
    def __init__(self, origin, ca_file, token_file):
        url = urlsplit(origin)
        if (
            url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment
        ):
            raise ValueError("A fixed HTTPS control-plane origin is required")
        self.origin = origin.rstrip("/")
        self.token_file = Path(token_file)
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())

    def read(self, path):
        return self.request(path)

    def exchange_litellm(self, payload, timeout):
        return self.request("/v1/litellm/tokens", payload, timeout)

    def request(self, path, payload=None, timeout=2):
        token = self.token_file.read_text().strip()
        if not token:
            raise ValueError("Missing proxy credential")
        request = Request(self.origin + path, data=None if payload is None else json.dumps(payload).encode(), headers={
            "Authorization": "Bearer " + token, "Cache-Control": "no-store", "Content-Type": "application/json",
        })
        with self.opener.open(request, timeout=timeout) as response:
            payload = response.read(MAX_REGISTRY_BYTES + 1)
        if len(payload) > MAX_REGISTRY_BYTES:
            raise ValueError("Oversized control-plane response")
        return json.loads(payload)

    @lru_cache(maxsize=16)
    def artifact(self, policy_id, version, sha256):
        artifact = self.read(f"/v1/policies/{policy_id}/versions/{version}")
        if (
            artifact["id"] != policy_id or type(artifact["version"]) is not int
            or artifact["version"] != version or artifact["engine"] != "dogwood"
            or artifact["sha256"] != sha256 or artifact["media_type"] != "text/plain"
        ):
            raise ValueError("Policy reference mismatch")
        source = artifact["content"]
        encoded = source.encode("utf-8")
        if not 0 < len(encoded) <= 65536 or hashlib.sha256(encoded).hexdigest() != sha256:
            raise ValueError("Policy digest mismatch")
        return source


class LifecycleAdmission(Admission):
    requires_broker_claim = False

    def __init__(self, issuer, audience, keys_file, registry, proxy_id, **kwargs):
        if not UUID.fullmatch(proxy_id) or not re.fullmatch(r"urn:agent-runtime:guardrail-proxy:[\w-]+", audience, re.ASCII):
            raise ValueError("Expected a lifecycle proxy ID and broker audience")
        self.proxy_id = proxy_id
        super().__init__(issuer, proxy_id, audience, keys_file, registry, algorithm=PASSPORT_ALGORITHM, **kwargs)

    def check_grant(self, claims):
        started = self.clock()
        try:
            if not UUID.fullmatch(claims["grant_id"]):
                raise HTTPException(403, "Inactive grant")
            grant = self.grants.read("/v1/grants/" + claims["grant_id"])
            now = self.clock()
            if not 0 <= now - started < MAX_GRANT_AGE:
                raise ValueError("Grant lookup timeout")
            subject = SUBJECT.fullmatch(claims["sub"])
            if (
                not subject or grant["tenant_id"] != subject[1]
                or grant["audience"] != self.audience or grant["proxy_id"] != self.proxy_id
                or any(grant[name] != claims[name] for name in BINDINGS)
            ):
                raise HTTPException(403, "Inactive grant")
            expiry = grant["expires_at"]
            if not isinstance(expiry, str) or not expiry.endswith("Z"):
                raise ValueError("Invalid grant expiry")
            expires = datetime.fromisoformat(expiry).timestamp()
            if now >= expires:
                raise HTTPException(403, "Inactive grant")
            if now >= claims["exp"]:
                raise HTTPException(401, "Expired passport", headers={"WWW-Authenticate": "Bearer"})
            ref = grant["broker_policy"]
            if (
                ref["engine"] != "dogwood" or type(ref["version"]) is not int
                or not 1 <= ref["version"] <= 9007199254740991
                or not UUID.fullmatch(ref["id"]) or not SHA256.fullmatch(ref["sha256"])
            ):
                raise ValueError("Invalid policy reference")
            return LifecyclePrincipal(claims, expires, started, (ref["id"], ref["version"], ref["sha256"]), subject[1])
        except HTTPError as error:
            if error.code == 404:
                raise HTTPException(403, "Inactive grant") from None
            raise HTTPException(503, "Grant state unavailable") from None
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, "Grant state unavailable") from None


class LocalAuthorization:
    def __init__(self, registry, path, clock):
        self.registry = registry
        self.path = path
        self.clock = clock

    def authorize(self, principal, operation, argument_count, *, context=None, deadline=None):
        try:
            source = self.registry.artifact(*principal.policy)
            payload = json.dumps({
                "source": source, "principal": principal.claims["sub"],
                "operation": operation, "argument_count": argument_count, **(context or {}),
            }, ensure_ascii=False).encode("utf-8")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(min(2, deadline.require()) if deadline else 2)
                connection.connect(self.path)
                connection.sendall(payload)
                connection.shutdown(socket.SHUT_WR)
                result = connection.makefile("rb")
                with result:
                    verdict = result.read(7)
            if verdict not in (b"allow\n", b"deny\n"):
                raise ValueError("Invalid engine decision")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, "Policy state unavailable") from None
        Authorization.check_fresh(principal, self.clock())
        if verdict == b"deny\n":
            raise HTTPException(403, "Policy denied request")
