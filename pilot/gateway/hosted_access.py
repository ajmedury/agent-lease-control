"""Exchange a current lifecycle proxy grant for a short-lived LiteLLM token."""

import base64
import json
import logging
import re
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import Request
from starlette.responses import JSONResponse, Response

from access import encode, modulus, rsa_public_keys

AUDIT = logging.getLogger("uvicorn.error.litellm_audit")
UUID_PATTERN = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"


def rsa_modulus(jwk, *, canonical=False):
    values = []
    for field in ("n", "e"):
        raw = jwk[field]
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        number = int.from_bytes(decoded, "big")
        if canonical and (not number or modulus(number) != raw):
            raise ValueError("Noncanonical LiteLLM RSA public key")
        values.append(number)
    return values[0]


def install_hosted_access(app, config, tenant, passport_audience, passport_keys,
                          broker_assignment, lookup_grant, error, headers, aws_signer):
    hosted = config is not None and config.get("enabled") is True
    if hosted:
        issuer, audience, kid = (config[field] for field in ("issuer", "audience", "kid"))
        teams = config["teams"]
        origin = urlparse(issuer)
        audiences = {passport_audience}
        reserved_keys = list(passport_keys)
        if aws_signer:
            audiences.update(broker["audience"] for broker in aws_signer.brokers.values())
            reserved_keys.extend(aws_signer.keysets.get("RS256", ()))
        if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
                or not isinstance(audience, str) or not re.fullmatch(r"[!-~]{1,256}", audience)
                or audience in audiences or not isinstance(kid, str) or not re.fullmatch(r"[!-~]{1,256}", kid)
                or not isinstance(teams, dict) or set(teams) != {tenant}
                or not isinstance(teams[tenant], str) or not re.fullmatch(r"[!-~]{1,256}", teams[tenant])):
            raise ValueError("Invalid LiteLLM exchange configuration")
        key = serialization.load_pem_private_key(Path(config["signing_key_file"]).read_bytes(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("LiteLLM requires a dedicated RSA signing key")
        keys = rsa_public_keys(key, kid, tuple(config.get("retained_keys", ())))
        hosted_moduli = {rsa_modulus(item, canonical=True) for item in keys}
        # A reused modulus shares its private factors regardless of the exponent.
        if len(hosted_moduli) != len(keys) or hosted_moduli & {rsa_modulus(item) for item in reserved_keys}:
            raise ValueError("LiteLLM requires separate signing keys")

        @app.get("/.well-known/litellm-jwks.json")
        async def hosted_keys():
            return JSONResponse({"keys": keys}, headers={"Cache-Control": "public, max-age=60"})

    @app.post("/v1/litellm/tokens")
    async def exchange(request: Request):
        event = {"operation": "litellm_token_exchange", "request_id": str(uuid4())}
        response = await exchange_response(request, event)
        event["status"] = response.status_code
        if response.status_code >= 400:
            event["code"] = json.loads(response.body)["code"]
        AUDIT.info("%s", json.dumps(event, separators=(",", ":")))
        return response

    async def exchange_response(request, event):
        request_id = event["request_id"]
        assignment = broker_assignment(request)
        if assignment is None:
            return error(request_id, 401, "unauthenticated")
        event["caller"] = assignment
        if not hosted:
            return error(request_id, 503, "unavailable")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 16384:
                return error(request_id, 413, "body_too_large")
            body.extend(chunk)
        try:
            spec = json.loads(body)
        except (ValueError, RecursionError):
            return error(request_id, 400, "invalid_request")
        now = int(time.time())
        if (not isinstance(spec, dict) or set(spec) != {"grant_id", "audience", "expires_by"}
                or not isinstance(spec["grant_id"], str)
                or not re.fullmatch(UUID_PATTERN, spec["grant_id"])
                or not isinstance(spec["audience"], str) or not re.fullmatch(r"[!-~]{1,256}", spec["audience"])
                or type(spec["expires_by"]) is not int or not now < spec["expires_by"] <= 9007199254740991):
            return error(request_id, 400, "invalid_request")
        event["grant_id"] = spec["grant_id"]
        if spec["audience"] != audience:
            return error(request_id, 403, "ineligible")
        grant = await lookup_grant(request_id, assignment, spec["grant_id"])
        if isinstance(grant, Response):
            return grant
        run_id = grant["run_id"]
        if not isinstance(run_id, str) or not re.fullmatch(UUID_PATTERN, run_id):
            return error(request_id, 503, "unavailable")
        event["run_id"] = run_id
        try:
            expiration = min(now + 30, spec["expires_by"], int(datetime.fromisoformat(grant["expires_at"]).timestamp()))
        except (ValueError, TypeError, OverflowError):
            return error(request_id, 503, "unavailable")
        if expiration <= now:
            return error(request_id, 404, "not_found")
        claims = {"iss": issuer, "aud": audience, "sub": grant["sub"], "tenant_id": tenant,
                  "team_id": teams[tenant], "run_id": grant["run_id"], "jti": str(uuid4()),
                  "iat": now, "exp": expiration}
        message = ".".join([encode({"alg": "RS256", "typ": "litellm-access+jwt", "kid": kid}), encode(claims)])
        event["kid"] = kid
        try:
            signature = key.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            return error(request_id, 503, "unavailable")
        current = await lookup_grant(request_id, assignment, spec["grant_id"])
        if isinstance(current, Response):
            return current
        if current != grant or int(time.time()) >= expiration:
            return error(request_id, 404, "not_found")
        return JSONResponse({"token_type": "Bearer", "access_token": message + "." + encode(signature)},
                            headers=headers(request_id))
