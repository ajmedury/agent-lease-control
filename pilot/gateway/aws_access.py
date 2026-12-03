"""AWS broker signer and client-certificate-authenticated listener."""

import base64
import json
import ssl
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlparse

import httpx
import uvicorn
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse
from uvicorn.protocols.http.h11_impl import H11Protocol

from access import encode, rsa_public_keys


class PeerCertificateProtocol(H11Protocol):
    def connection_made(self, transport):
        super().connection_made(transport)
        tls = transport.get_extra_info("ssl_object")
        cert = tls.getpeercert(binary_form=True) if tls else None
        downstream = self.app

        async def authenticated(scope, receive, send):
            await downstream({**scope, "aws_peer_fingerprint": sha256(cert).hexdigest() if cert else None},
                             receive, send)

        self.app = authenticated


class AwsSigner:
    def __init__(self, cfg):
        self.issuer = cfg["issuer"]
        parsed = urlparse(self.issuer)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
            raise ValueError("Invalid AWS passport issuer")
        self.brokers = cfg["brokers"]
        self.profiles = {}
        self.keysets = {}
        for alg in ("EdDSA", "RS256"):
            spec = cfg.get(alg)
            if spec is None:
                continue
            key = serialization.load_pem_private_key(Path(spec["key_file"]).read_bytes(), password=None)
            kid = spec["kid"]
            if alg == "RS256" and isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048:
                keys = rsa_public_keys(key, kid, tuple(spec.get("retained_keys", ())))
            elif alg == "EdDSA" and isinstance(key, ed25519.Ed25519PrivateKey):
                keys = [{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": alg, "kid": kid,
                         "x": encode(key.public_key().public_bytes_raw())}]
                for old in spec.get("retained_keys", ()):
                    if (set(old) != {"kty", "crv", "use", "alg", "kid", "x"}
                            or old["kty"] != "OKP" or old["crv"] != "Ed25519"
                            or old["use"] != "sig" or old["alg"] != alg):
                        raise ValueError("Invalid retained Ed25519 key")
                    value = base64.urlsafe_b64decode(old["x"] + "=" * (-len(old["x"]) % 4))
                    if encode(value) != old["x"]:
                        raise ValueError("Invalid retained Ed25519 public key")
                    ed25519.Ed25519PublicKey.from_public_bytes(value)
                    keys.append(old)
            else:
                raise ValueError("Invalid AWS signing key")
            self.keysets[alg] = keys
            self.profiles[alg] = (kid, key)
        if any(len(keys) > 32 or len({key["kid"] for key in keys}) != len(keys)
               or any(not isinstance(key["kid"], str) or not key["kid"] for key in keys)
               for keys in self.keysets.values()):
            raise ValueError("Invalid AWS signing key identifiers")
        if any(spec.get("alg", "EdDSA") not in self.profiles for spec in self.brokers.values()):
            raise ValueError("Missing configured AWS signing profile")
        audiences = [spec["audience"] for spec in self.brokers.values()]
        if len(audiences) != len(set(audiences)) or any(not value for value in audiences):
            raise ValueError("Each AWS broker requires a separate audience")

    def sign(self, claims):
        broker = self.brokers.get(claims["broker_id"])
        if broker is None or claims["aud"] != broker["audience"]:
            raise ValueError("Unknown AWS passport assignment")
        alg = broker.get("alg", "EdDSA")
        kid, key = self.profiles[alg]
        data = ".".join([encode({"alg": alg, "typ": "agent-passport+jwt" if alg == "RS256" else "JWT", "kid": kid}),
                         encode({**claims, "iss": self.issuer})])
        signature = (key.sign(data.encode(), padding.PKCS1v15(), hashes.SHA256())
                     if alg == "RS256" else key.sign(data.encode()))
        return data + "." + encode(signature)


def broker_server(cfg, socket, token):
    lifecycle = httpx.AsyncClient(base_url="http://lifecycle",
        transport=httpx.AsyncHTTPTransport(uds=socket), trust_env=False)

    @asynccontextmanager
    async def lifespan(_):
        async with lifecycle:
            yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/v1/aws-broker/grants")
    @app.post("/v1/aws-broker/lifecycle")
    async def broker(request: Request):
        def reply(value, status):
            return JSONResponse(value, status, headers={"Cache-Control": "no-store"})
        peer = request.scope.get("aws_peer_fingerprint")
        if not peer:
            return reply({}, 403)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 8192:
                return reply({}, 400)
            body.extend(chunk)
        try:
            value = json.loads(body)
        except ValueError:
            return reply({}, 400)
        try:
            result = await lifecycle.post("/internal/v1/aws-broker", timeout=8,
                headers={"Authorization": f"Bearer {token}"}, json={
                    "peer": peer, "grants": request.url.path.endswith("/grants"), "body": value})
            if result.status_code in (400, 403, 404):
                return reply({}, result.status_code)
            if result.status_code == 200 and isinstance(result.json(), dict):
                return reply(result.json(), 200)
        except (httpx.HTTPError, ValueError):
            pass
        return reply({}, 503)

    return uvicorn.Server(uvicorn.Config(app, host=cfg.get("host", "127.0.0.1"), port=cfg["port"],
        ssl_certfile=cfg["cert_file"], ssl_keyfile=cfg["key_file"], ssl_ca_certs=cfg["client_ca_file"],
        ssl_cert_reqs=ssl.CERT_REQUIRED, http=PeerCertificateProtocol, proxy_headers=False, access_log=False))
