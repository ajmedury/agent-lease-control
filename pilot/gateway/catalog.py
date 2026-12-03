"""Management API for immutable policies and dynamically managed proxies."""

import json
from hashlib import sha256
from uuid import uuid4

import httpx
from fastapi import Request
from starlette.responses import JSONResponse

from app import BEARER, BODY_LIMIT, ERRORS, IDENTITY_HEADERS, LABEL


def install_catalog(app, tenant, identities, internal_token, lifecycle):
    async def call(request, requested_tenant, collection, key=None, versions=False, version=None):
        request_id = str(uuid4())
        headers = {"X-Request-Id": request_id, "Cache-Control": "no-store"}

        def error(status, code):
            return JSONResponse({"code": code, "request_id": request_id}, status, headers=headers)

        if IDENTITY_HEADERS.intersection(request.headers.keys()):
            return error(400, "invalid_request")
        credentials = request.headers.getlist("authorization")
        match = BEARER.fullmatch(credentials[0]) if len(credentials) == 1 else None
        identity = identities.get(sha256(match[1].encode()).digest()) if match else None
        if identity is None:
            return error(401, "unauthenticated")
        if collection == "guardrail-proxies":
            roles = {"manager"}
        elif collection == "network-policy-assignments":
            roles = {"tenant-operator"}
        else:
            roles = {"manager", "policy-publisher"} if request.method == "GET" else {"policy-publisher"}
        if requested_tenant != tenant or tenant not in identity.tenants or not roles.intersection(identity.roles):
            return error(404, "not_found")
        if key is not None and not LABEL.fullmatch(key):
            return error(404, "not_found")
        body = None
        if request.method == "PUT":
            incoming = bytearray()
            async for chunk in request.stream():
                if len(incoming) + len(chunk) > BODY_LIMIT:
                    return error(413, "body_too_large")
                incoming.extend(chunk)
            try:
                body = json.loads(incoming.decode("utf-8"), parse_constant=lambda value: None)
                # Reject lone surrogate values while preserving valid Unicode bytes.
                json.dumps(body, ensure_ascii=False).encode("utf-8")
            except (ValueError, UnicodeError):
                return error(400, "invalid_request")
        try:
            reply = await lifecycle.post("/internal/v1/catalog",
                headers={"Authorization": f"Bearer {internal_token}"},
                json={"tenant": tenant, "roles": sorted(roles.intersection(identity.roles)),
                      "method": request.method, "collection": collection, "key": key,
                      "versions": versions, "version": version, "body": body,
                      "limit": request.query_params.get("limit"), "cursor": request.query_params.get("cursor")},
                timeout=8.0, follow_redirects=False)
            result = reply.json()
        except (httpx.HTTPError, ValueError):
            return error(503, "unavailable")
        if isinstance(result, dict):
            allowed = {"GET": {200}, "PUT": {200, 201}, "DELETE": {202}}
            if (reply.status_code in allowed[request.method] or
                    (collection == "network-policy-assignments" and request.method == "PUT" and reply.status_code == 202)):
                return JSONResponse(result, reply.status_code, headers=headers)
            code = result.get("code")
            if isinstance(code, str) and (code in ERRORS.get(reply.status_code, ())
                    or (reply.status_code == 400 and code == "invalid_pagination")):
                return error(reply.status_code, code)
        return error(503, "unavailable")

    @app.get("/v1/tenants/{requested_tenant}/policies")
    async def policies(requested_tenant: str, request: Request):
        return await call(request, requested_tenant, "policies")

    @app.get("/v1/tenants/{requested_tenant}/policies/{key}")
    async def policy(requested_tenant: str, key: str, request: Request):
        return await call(request, requested_tenant, "policies", key)

    @app.get("/v1/tenants/{requested_tenant}/policies/{key}/versions")
    async def versions(requested_tenant: str, key: str, request: Request):
        return await call(request, requested_tenant, "policies", key, versions=True)

    @app.api_route("/v1/tenants/{requested_tenant}/policies/{key}/versions/{version}", methods=["GET", "PUT"])
    async def artifact(requested_tenant: str, key: str, version: str, request: Request):
        return await call(request, requested_tenant, "policies", key, versions=True, version=version)

    @app.get("/v1/tenants/{requested_tenant}/guardrail-proxies")
    async def proxies(requested_tenant: str, request: Request):
        return await call(request, requested_tenant, "guardrail-proxies")

    @app.api_route("/v1/tenants/{requested_tenant}/guardrail-proxies/{key}", methods=["GET", "PUT", "DELETE"])
    async def proxy(requested_tenant: str, key: str, request: Request):
        return await call(request, requested_tenant, "guardrail-proxies", key)

    @app.api_route("/v1/tenants/{requested_tenant}/network-policy-assignments/{target}", methods=["GET", "PUT"])
    async def network_assignment(requested_tenant: str, target: str, request: Request):
        return await call(request, requested_tenant, "network-policy-assignments", target)
