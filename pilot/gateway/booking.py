"""Tenant and actor authorization for the opt-in Booking API."""
import json
import re
from hashlib import sha256
from uuid import UUID, uuid4

import httpx
from fastapi import Request
from starlette.responses import JSONResponse

from app import BEARER, BODY_LIMIT, LABEL

CUSTOMER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
ERRORS = {
    400: {"invalid_pagination"},
    404: {"not_found"},
    409: {"conflict", "schedule_quota"},
    422: {"invalid_specification"},
    503: {"unavailable"},
}


def install_booking(app, tenant, identities, token, lifecycle):
    root = "/v1/tenants/{requested_tenant}/scheduled-jobs/{key}"

    async def call(request, requested_tenant, key, action, execution=None):
        request_id = str(uuid4())
        headers = {"X-Request-Id": request_id, "Cache-Control": "no-store"}

        def error(status, code):
            return JSONResponse({"code": code, "request_id": request_id}, status, headers=headers)

        credentials = request.headers.getlist("authorization")
        match = BEARER.fullmatch(credentials[0]) if len(credentials) == 1 else None
        identity = identities.get(sha256(match[1].encode()).digest()) if match else None
        if identity is None:
            return error(401, "unauthenticated")
        role = "booking-inbox" if action == "handoffs" else "manager"
        if (requested_tenant != tenant or tenant not in identity.tenants or role not in identity.roles
                or not LABEL.fullmatch(key) or (action == "resolve" and "booking-resolver" not in identity.roles)):
            return error(404, "not_found")
        data = {"key": key, "caller": identity.name, "operation": action}
        if action == "handoffs":
            customer = request.headers.getlist("x-booking-customer")
            if len(customer) != 1 or not CUSTOMER.fullmatch(customer[0]):
                return error(404, "not_found")
            data["customer"] = customer[0]
        elif action == "list":
            limit = request.query_params.get("limit", "20")
            cursor = request.query_params.get("cursor")
            if not re.fullmatch(r"[0-9]{1,2}", limit) or not 1 <= int(limit) <= 32:
                return error(400, "invalid_pagination")
            data.update(limit=int(limit), cursor=cursor)
        elif execution is not None:
            try:
                data["id"] = str(UUID(execution))
            except ValueError:
                return error(404, "not_found")
        if action in {"put", "resolve"}:
            incoming = bytearray()
            async for chunk in request.stream():
                if len(incoming) + len(chunk) > BODY_LIMIT:
                    return error(413, "body_too_large")
                incoming.extend(chunk)
            try:
                data["body"] = json.loads(incoming)
            except (ValueError, UnicodeError):
                return error(400, "invalid_request")
        try:
            response = await lifecycle.post("/internal/v1/booking", json=data,
                headers={"Authorization": f"Bearer {token}"}, timeout=5)
            body = response.json()
            if isinstance(body, dict):
                if response.status_code in {200, 201, 202}:
                    return JSONResponse(body, response.status_code, headers=headers)
                if isinstance(body.get("code"), str) and body["code"] in ERRORS.get(response.status_code, ()):
                    return error(response.status_code, body["code"])
        except (ValueError, httpx.HTTPError):
            pass
        return error(503, "unavailable")

    @app.api_route(root, methods=["PUT", "GET", "DELETE"])
    async def schedule(requested_tenant: str, key: str, request: Request):
        action = {"PUT": "put", "GET": "get", "DELETE": "cancel"}[request.method]
        return await call(request, requested_tenant, key, action)

    @app.get(root + "/executions")
    async def executions(requested_tenant: str, key: str, request: Request):
        return await call(request, requested_tenant, key, "list")

    @app.get(root + "/handoffs")
    async def handoffs(requested_tenant: str, key: str, request: Request):
        return await call(request, requested_tenant, key, "handoffs")

    @app.post(root + "/executions/{execution}/resolution")
    async def resolve(requested_tenant: str, key: str, execution: str, request: Request):
        return await call(request, requested_tenant, key, "resolve", execution)


def dispatch_server(config):
    """Private control-Pod socket. Rust authorizes and consumes each ticket."""
    from datetime import datetime, timezone
    from ipaddress import ip_address
    from pathlib import Path
    import asyncio
    import uvicorn
    from fastapi import FastAPI
    from starlette.responses import Response

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    internal = Path(config["internal_token_file"]).read_text().strip()

    @app.post("/simulate")
    async def dispatch(request: Request):
        credential = BEARER.fullmatch(request.headers.get("authorization", ""))
        if credential is None:
            return Response(status_code=403)
        try:
            incoming = await request.json()
            async with httpx.AsyncClient(base_url="http://lifecycle", trust_env=False,
                    transport=httpx.AsyncHTTPTransport(uds=config["socket"])) as lifecycle:
                authorization = await lifecycle.post("/internal/v1/access", headers={"Authorization": f"Bearer {internal}"},
                    json={"operation":"booking_dispatch", "key":incoming["key"], "id":incoming["id"],
                          "generation":incoming["generation"], "ticket":credential[1]})
            if authorization.status_code != 200:
                return Response(status_code=authorization.status_code)
            route = authorization.json()
            deadline = datetime.fromisoformat(route["deadline"])
            seconds = (deadline - datetime.now(timezone.utc)).total_seconds()
            if seconds <= 0:
                return Response(status_code=504)
            target = httpx.URL(scheme="http", host=str(ip_address(route["address"])),
                               port=route["port"], path="/simulate")
            async with asyncio.timeout(seconds), httpx.AsyncClient(trust_env=False, timeout=seconds) as worker:
                async with worker.stream("POST", target, json={"visit_date":route["visit_date"]}) as reply:
                    if reply.status_code != 200:
                        return Response(status_code=502)
                    body = bytearray()
                    async for chunk in reply.aiter_bytes():
                        if len(body) + len(chunk) > 16384:
                            return Response(status_code=502)
                        body.extend(chunk)
                    return Response(bytes(body), media_type="application/json")
        except (TimeoutError, httpx.HTTPError, ValueError, TypeError, KeyError):
            return Response(status_code=502)

    return uvicorn.Server(uvicorn.Config(app, uds=config["booking_dispatch_socket"],
                          access_log=False, proxy_headers=False))
