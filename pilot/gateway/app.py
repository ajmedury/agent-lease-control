"""HTTP boundary for the opt-in leased-worker management operations."""

import base64
import json
from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
import httpx
from pydantic import AnyHttpUrl, AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from starlette.responses import JSONResponse, Response

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BEARER = re.compile(r"Bearer ([^\s]+)", re.IGNORECASE)
IDENTITY_HEADERS = frozenset({
    "x-acp-caller", "x-acp-tenant", "x-acp-roles", "x-acp-identity",
    "x-forwarded-user", "x-remote-user",
})
BODY_LIMIT = 128 * 1024
ERRORS = {
    400: {"invalid_request"},
    404: {"not_found"},
    409: {"conflict"},
    413: {"body_too_large"},
    422: {"invalid_specification"},
    503: {"unavailable"},
}


Label = Annotated[str, Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")]
Version = Annotated[int, Field(ge=1, le=9007199254740991)]


class PublicObject(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class PolicySelector(PublicObject):
    key: Label
    version: Version


class PolicyPin(PublicObject):
    id: UUID
    version: Version
    engine: Literal["dogwood", "openshell", "openshift"]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class WorkerSpec(PublicObject):
    ttl_seconds: Annotated[int, Field(ge=1, le=86400)]
    guardrail_proxy_key: Label
    sandbox_policy: PolicySelector

class PromptSpec(WorkerSpec):
    prompt: Annotated[str, Field(max_length=8192)]
    tools: Annotated[list[Label], Field(max_length=64)]


class ProfileSpec(WorkerSpec):
    runtime_profile: Label
    warm_session: Literal[True] | None = None
    session_key: Label | None = None


class SessionScope(PublicObject):
    uid: Annotated[str, Field(min_length=1, max_length=128)]
    namespace: Label


class WorkerResponse(PublicObject):
    tenant_id: Label
    key: Label
    id: UUID
    desired: Literal["active", "terminated", "expired"]
    status: Literal["pending", "ready", "failed", "terminating", "terminated", "expired"]
    reason: str
    created_at: AwareDatetime
    updated_at: AwareDatetime
    expires_at: AwareDatetime
    endpoint: AnyHttpUrl | None
    broker_policy: PolicyPin
    kind: Literal["agents"]
    spec: ProfileSpec | PromptSpec
    proxy_id: UUID
    sandbox_policy: PolicyPin
    # The stacked TenantSession pilot exposes this placement on session runs.
    session: SessionScope | None = None


@dataclass(frozen=True)
class Manager:
    name: str
    tenants: frozenset[str]
    roles: frozenset[str]


def create_app(
    tenant: str,
    managers: dict[str, Manager],
    internal_token: str,
    lifecycle: httpx.AsyncClient,
    lifespan=None,
    booking=False,
) -> FastAPI:
    """Use an HTTP client with a Unix socket transport shared with lifecycle."""
    if not LABEL.fullmatch(tenant) or len(internal_token) < 32 or internal_token in managers:
        raise ValueError("A pilot tenant and a separate internal credential are required")
    identities = {sha256(token.encode()).digest(): identity for token, identity in managers.items()}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False, lifespan=lifespan)

    @app.get("/v1/tenants/{requested_tenant}/agents")
    async def inventory(requested_tenant: str, request: Request) -> Response:
        return await worker(requested_tenant, "inventory", request, listing=True)

    @app.api_route("/v1/tenants/{requested_tenant}/agents/{key}", methods=["GET", "PUT", "DELETE"])
    async def resource(requested_tenant: str, key: str, request: Request) -> Response:
        return await worker(requested_tenant, key, request)

    async def worker(requested_tenant: str, key: str, request: Request, *, listing=False) -> Response:
        request_id = str(uuid4())
        headers = {"X-Request-Id": request_id, "Cache-Control": "no-store"}

        def error(status: int, code: str) -> JSONResponse:
            return JSONResponse({"code": code, "request_id": request_id}, status, headers=headers)

        if IDENTITY_HEADERS.intersection(request.headers.keys()):
            return error(400, "invalid_request")
        credentials = request.headers.getlist("authorization")
        match = BEARER.fullmatch(credentials[0]) if len(credentials) == 1 else None
        identity = identities.get(sha256(match[1].encode()).digest()) if match else None
        if identity is None:
            return error(401, "unauthenticated")
        if (requested_tenant != tenant or requested_tenant not in identity.tenants
                or "manager" not in identity.roles or not LABEL.fullmatch(key)):
            return error(404, "not_found")

        body = None
        if request.method == "PUT":
            incoming = bytearray()
            async for chunk in request.stream():
                if len(incoming) + len(chunk) > BODY_LIMIT:
                    return error(413, "body_too_large")
                incoming.extend(chunk)
            # Preserve the bytes so Rust can apply the lifecycle JSON contract.
            body = base64.b64encode(incoming).decode("ascii")

        page = {}
        if listing:
            try:
                limit = int(request.query_params.get("limit", "50"))
                if not 1 <= limit <= 100:
                    raise ValueError
                after = ""
                cursor = request.query_params.get("cursor")
                if cursor is not None:
                    if len(cursor) > 1024:
                        raise ValueError
                    decoded = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
                    if decoded["scope"] != [tenant, "agents"] or not LABEL.fullmatch(decoded["after"]):
                        raise ValueError
                    after = decoded["after"]
                page = {"limit": limit, "after": after}
            except (ValueError, TypeError, KeyError):
                return error(400, "invalid_pagination")

        try:
            reply = await lifecycle.post(
                "/internal/v1/workers",
                headers={"Authorization": f"Bearer {internal_token}"},
                json={
                    "tenant": tenant,
                    "caller": identity.name,
                    "roles": ["manager"],
                    "key": key,
                    "request_id": request_id,
                    "method": "LIST" if listing else request.method,
                    "body_base64": body,
                    **page,
                },
                follow_redirects=False,
                timeout=5.0,
            )
            result = reply.json()
        except (httpx.HTTPError, ValueError):
            return error(503, "unavailable")

        allowed = {"PUT": {200, 201}, "GET": {200}, "DELETE": {202}}
        if isinstance(result, dict):
            if listing and reply.status_code == 200:
                if set(result) != {"items", "next_cursor"} or not isinstance(result["items"], list):
                    return error(503, "unavailable")
                try:
                    for item in result["items"]:
                        validated = WorkerResponse.model_validate_json(json.dumps(item))
                        if validated.tenant_id != tenant:
                            raise ValueError
                except (ValueError, ValidationError):
                    return error(503, "unavailable")
                if result["next_cursor"] is not None and not isinstance(result["next_cursor"], str):
                    return error(503, "unavailable")
                return JSONResponse(result, headers=headers)
            if not listing and reply.status_code in allowed[request.method]:
                try:
                    worker = WorkerResponse.model_validate_json(reply.content)
                except ValidationError:
                    return error(503, "unavailable")
                if worker.tenant_id != requested_tenant or worker.key != key:
                    return error(503, "unavailable")
                if (("session" in result and worker.session is None)
                        or ("session_key" in result["spec"] and getattr(worker.spec, "session_key", None) is None)):
                    return error(503, "unavailable")
                return JSONResponse(result, reply.status_code, headers=headers)
            code = result.get("code")
            if isinstance(code, str) and code in ERRORS.get(reply.status_code, ()):
                return error(reply.status_code, code)
        return error(503, "unavailable")

    from catalog import install_catalog
    install_catalog(app, tenant, identities, internal_token, lifecycle)
    if booking:
        from booking import install_booking
        install_booking(app, tenant, identities, internal_token, lifecycle)
    return app
