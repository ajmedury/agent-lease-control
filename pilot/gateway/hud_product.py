"""Enrolled desktop access to the owner-scoped product session lifecycle."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from uuid import UUID, uuid4

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse

from app import BEARER, IDENTITY_HEADERS, LABEL
from warm_state import Denial


class Denied(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


class Enrollment:
    def __init__(self, path, tenant, internal_token):
        config = json.loads(Path(path).read_text())
        self.owners = config["owners"]
        if (config["tenant"] != tenant or not self.owners
                or any(not re.fullmatch("[a-f0-9]{64}", digest) or not LABEL.fullmatch(owner)
                       for digest, owner in self.owners.items())):
            raise ValueError("Invalid HUD enrollment configuration")
        self.key = hmac.digest(internal_token.encode(), b"acp.hud.desktop.access.v1\x00" + tenant.encode(), "sha256")

    def issue(self, credential):
        digest = hashlib.sha256(credential.encode()).digest()
        if digest.hex() not in self.owners:
            raise Denied(401, "unauthenticated")
        expires_ms = time.time_ns() // 1_000_000 + 300_000
        payload = expires_ms.to_bytes(8, "big") + digest + secrets.token_bytes(16)
        signed = payload + hmac.digest(self.key, payload, "sha256")
        return dict(access_token=base64.urlsafe_b64encode(signed).decode(), token_type="Bearer", expires_ms=expires_ms)

    def owner(self, token):
        try:
            signed = base64.b64decode(token, altchars=b"-_", validate=True)
        except (ValueError, UnicodeError):
            raise Denied(401, "unauthenticated") from None
        payload, mac = signed[:56], signed[56:]
        if (len(signed) != 88 or not hmac.compare_digest(mac, hmac.digest(self.key, payload, "sha256"))
                or int.from_bytes(payload[:8], "big") <= time.time_ns() // 1_000_000):
            raise Denied(401, "unauthenticated")
        owner = self.owners.get(payload[8:40].hex())
        if owner is None:
            raise Denied(401, "unauthenticated")
        return owner


def install(app, enrollment_file, tenant, internal_token, lifecycle, warm=None):
    enrolled = Enrollment(enrollment_file, tenant, internal_token)
    root = "/v1/tenants/{requested_tenant}/hud"

    async def operation(requested_tenant, request, op, handle=None, role=None):
        headers = {"Cache-Control": "no-store", "X-Request-Id": str(uuid4())}
        try:
            if IDENTITY_HEADERS.intersection(request.headers.keys()):
                raise Denied(400, "invalid_request")
            auth = request.headers.getlist("authorization")
            match = BEARER.fullmatch(auth[0]) if len(auth) == 1 and len(auth[0]) < 4096 else None
            if not match:
                raise Denied(401, "unauthenticated")
            if requested_tenant != tenant:
                raise Denied(404, "not_found")
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 128:
                    raise Denied(413, "body_too_large")
                raw.extend(chunk)
            if op not in ("investigate", "start") and raw not in (b"", b"{}"):
                raise Denied(422, "invalid_specification")
            if op == "access":
                return JSONResponse(enrolled.issue(match[1]), headers=headers)
            message = {"owner": enrolled.owner(match[1]), "tenant": tenant, "op": op}
            if handle:
                message["handle"] = str(UUID(handle))
            if op == "credential":
                if role not in {"coach", "understanding", "investigation"}:
                    raise Denied(404, "not_found")
                message["role"] = role
            if op == "start":
                body = json.loads(raw)
                if not isinstance(body, dict) or set(body) != {"roles"} or not isinstance(body["roles"], list):
                    raise ValueError
                roles = body["roles"]
                if (not 1 <= len(roles) <= 2 or any(r not in ("coach", "understanding") for r in roles)
                        or len(set(roles)) != len(roles)):
                    raise ValueError
                message["roles"] = sorted(roles)
                keys = request.headers.getlist("idempotency-key")
                if len(keys) != 1 or str(UUID(keys[0])) != keys[0]:
                    raise ValueError
                message["gesture"] = keys[0]
            if op == "investigate":
                body = json.loads(raw)
                if not isinstance(body, dict) or set(body) != {"parent_execution_id"} or not isinstance(body["parent_execution_id"], str):
                    raise ValueError
                message["parent_execution_id"] = str(UUID(body["parent_execution_id"]))
            result = await lifecycle.post("/internal/v1/hud-product", json=message,
                headers={"Authorization": f"Bearer {internal_token}"}, timeout=8.0, follow_redirects=False)
            if result.status_code not in (200, 201, 202):
                known = {404: "not_found", 409: "conflict", 422: "invalid_specification"}
                if result.status_code in known:
                    raise Denied(result.status_code, known[result.status_code])
                raise Denied(503, "unavailable")
            if op == "credential":
                issue = getattr(warm, "product_credential", None)
                if issue is None:
                    raise Denied(503, "unavailable")
                try:
                    scoped = await issue(result.json(), role)
                except Denial as exc:
                    raise Denied(exc.status, exc.reason) from None
                return JSONResponse(scoped, headers=headers)
            return JSONResponse(result.json(), result.status_code, headers=headers)
        except Denied as error:
            status, code = error.status, error.code
        except (ValueError, UnicodeError):
            status, code = 422, "invalid_specification"
        except httpx.HTTPError:
            status, code = 503, "unavailable"
        return JSONResponse({"code": code, "request_id": headers["X-Request-Id"]}, status, headers=headers)

    @app.post(root + "/access")
    async def exchange(requested_tenant: str, request: Request):
        return await operation(requested_tenant, request, "access")

    @app.post(root + "/sessions")
    async def start(requested_tenant: str, request: Request):
        return await operation(requested_tenant, request, "start")

    @app.get(root + "/sessions/{handle}")
    async def status(requested_tenant: str, handle: str, request: Request):
        return await operation(requested_tenant, request, "status", handle)

    @app.delete(root + "/sessions/{handle}")
    async def stop(requested_tenant: str, handle: str, request: Request):
        return await operation(requested_tenant, request, "stop", handle)

    @app.post(root + "/sessions/{handle}/investigations")
    async def investigate(requested_tenant: str, handle: str, request: Request):
        return await operation(requested_tenant, request, "investigate", handle)

    @app.post(root + "/sessions/{handle}/roles/{role}/credential")
    async def role_credential(requested_tenant: str, handle: str, role: str, request: Request):
        return await operation(requested_tenant, request, "credential", handle, role)
