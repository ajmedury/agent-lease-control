"""Passport and private invocation routes for the dedicated pilot listener."""

import base64
import hmac
import json
import re
import time
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from app import BEARER, IDENTITY_HEADERS, LABEL, Manager, PolicyPin

HTTP_HEADERS = {"accept", "accept-encoding", "content-type", "content-encoding", "content-length"}
ERRORS = {
    401: {"invalid_assertion"},
    403: {"denied"},
    404: {"not_found"},
    409: {"conflict"},
    422: {"invalid_specification"},
    503: {"unavailable"},
}


@dataclass(frozen=True)
class Invoker:
    identity: Manager
    agents: frozenset[str]
    grant_audience: str | None = None


def encode(data):
    if not isinstance(data, bytes):
        data = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def modulus(value):
    return encode(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def rsa_public_keys(signing_key, kid, retained_keys):
    public = signing_key.public_key().public_numbers()
    keys = [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
                      "n": modulus(public.n), "e": modulus(public.e)}]

    if not isinstance(kid, str) or not kid or len(retained_keys) > 31:
        raise ValueError("Invalid passport key set")
    names = {kid}
    for public_key in retained_keys:
        if (set(public_key) != {"kty", "use", "alg", "kid", "n", "e"}
                or public_key["kty"] != "RSA" or public_key["alg"] != "RS256"
                or public_key["use"] != "sig" or not isinstance(public_key["kid"], str)
                or not public_key["kid"] or public_key["kid"] in names):
            raise ValueError("Invalid retained passport key")
        def number(field):
            raw = public_key[field]
            if not isinstance(raw, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", raw):
                raise ValueError("Invalid retained RSA key")
            return int.from_bytes(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)), "big")
        if rsa.RSAPublicNumbers(number("e"), number("n")).public_key().key_size < 2048:
            raise ValueError("Retained RSA key is too small")
        names.add(public_key["kid"])
        keys.append(public_key)
    return keys


def install_access(
    app: FastAPI,
    *,
    tenant: str,
    namespace: str,
    domain: str,
    internal_token: str,
    lifecycle: httpx.AsyncClient,
    upstream: httpx.AsyncClient,
    invokers: dict[str, Invoker],
    broker_token: str,
    proxy_id: UUID,
    audience: str,
    issuer: str,
    kid: str,
    signing_key: rsa.RSAPrivateKey,
    broker_policy: dict,
    sandbox_policies: tuple[dict, ...] = (),
    dynamic_broker_key: bytes | None = None,
    standalone_enabled: bool = False,
    retained_keys: tuple[dict, ...] = (),
    aws_signer=None,
    session_namespaces: tuple[str, ...] = (),
    session_write_admission: bool = False,
    hosted_config: dict | None = None,
):
    if not LABEL.fullmatch(namespace) or not all(LABEL.fullmatch(label) for label in domain.split(".")):
        raise ValueError("Invalid pilot namespace or domain")
    prefix = tenant[:38].rstrip("-") + "-"
    if any(not isinstance(name, str) or not name.startswith(prefix) or not LABEL.fullmatch(name)
           or name == namespace for name in session_namespaces):
        raise ValueError("Invalid session namespace")
    worker_namespaces = {namespace, *session_namespaces}
    if len(broker_token) < 32 or broker_token in invokers or broker_token == internal_token:
        raise ValueError("A separate broker credential is required")
    def artifact_pin(artifact, engine):
        fields = {"id", "version", "engine", "sha256", "content", "media_type", "tenant_id"}
        if set(artifact) != fields or artifact["tenant_id"] != tenant or artifact["engine"] != engine:
            raise ValueError("Invalid policy artifact")
        pin = {k: v for k, v in artifact.items() if k in PolicyPin.model_fields}
        PolicyPin.model_validate_json(json.dumps(pin))
        if sha256(artifact["content"].encode()).hexdigest() != artifact["sha256"]:
            raise ValueError("Policy digest mismatch")
        return pin

    policy_pin = artifact_pin(broker_policy, "dogwood")
    sandbox_by_version = {}
    for artifact in sandbox_policies:
        pin = artifact_pin(artifact, "openshell")
        key = (pin["id"], str(pin["version"]))
        if key in sandbox_by_version or pin["id"] == policy_pin["id"]:
            raise ValueError("Duplicate or conflicting policy reference")
        sandbox_by_version[key] = artifact
    broker_digest = sha256(broker_token.encode()).digest()
    exchange_window = time.monotonic()
    exchanges = 0
    identities = {sha256(token.encode()).digest(): identity for token, identity in invokers.items()}
    jwks = {"keys": rsa_public_keys(signing_key, kid, retained_keys)}
    if aws_signer is not None:
        if (any(key.get("n") == aws_key.get("n") for key in jwks["keys"] for aws_key in aws_signer.keysets.get("RS256", ()))
                or issuer == aws_signer.issuer
                or any(broker["audience"] == audience for broker in aws_signer.brokers.values())):
            raise ValueError("AWS passport profiles require separate keys, issuer and audiences")

        @app.get("/.well-known/aws-broker-jwks.json")
        async def aws_signing_keys():
            return {"keys": aws_signer.keysets.get("RS256", [])}

        @app.get("/.well-known/aws-broker-eddsa-jwks.json")
        async def aws_legacy_signing_keys():
            return {"keys": aws_signer.keysets.get("EdDSA", [])}

    def credential(request):
        candidates = request.headers.getlist("authorization")
        match = BEARER.fullmatch(candidates[0]) if len(candidates) == 1 else None
        return match[1] if match else ""

    def broker_assignment(request):
        supplied = credential(request)
        if hmac.compare_digest(sha256(supplied.encode()).digest(), broker_digest):
            return str(proxy_id)
        parts = supplied.split(".")
        if not dynamic_broker_key or len(parts) != 4 or parts[:2] != ["lifecycle", tenant]:
            return None
        try:
            if str(UUID(parts[2])) != parts[2]:
                return None
        except ValueError:
            return None
        expected = encode(hmac.new(dynamic_broker_key, ".".join(parts[:3]).encode(), "sha256").digest())
        return parts[2] if hmac.compare_digest(parts[3].encode(), expected.encode()) else None

    def headers(request_id):
        return {"X-Request-Id": request_id, "Cache-Control": "no-store"}

    def error(request_id, status, code):
        return JSONResponse({"code": code, "request_id": request_id}, status, headers=headers(request_id))

    async def rpc(operation, correlation, **fields):
        try:
            response = await lifecycle.post(
                "/internal/v1/access",
                headers={"Authorization": f"Bearer {internal_token}"},
                json={"operation": operation, **fields},
                timeout=8.0,
                follow_redirects=False,
            )
            if response.status_code == 204 and operation in {"result", "workspace"}:
                return Response(status_code=204, headers=headers(correlation))
            value = response.json()
            if isinstance(value, dict):
                if response.status_code == 200:
                    return value
                code = value.get("code")
                if isinstance(code, str) and code in ERRORS.get(response.status_code, ()):
                    return error(correlation, response.status_code, code)
        except (httpx.HTTPError, ValueError):
            pass
        return error(correlation, 503, "unavailable")

    def standalone_broker(identity):
        return (standalone_enabled and identity is not None and tenant in identity.identity.tenants
                and "broker" in identity.identity.roles and identity.grant_audience == audience)

    async def standalone_rpc(operation, request_id, **fields):
        try:
            reply = await lifecycle.post("/internal/v1/standalone",
                headers={"Authorization": f"Bearer {internal_token}"},
                json={"operation": operation, **fields}, timeout=8.0)
            if reply.status_code == 204 and operation == "revoke":
                return Response(status_code=204, headers=headers(request_id))
            result = reply.json()
            allowed = {400: {"invalid_request"}, 401: {"invalid_assertion"}, 403: {"denied"},
                       404: {"not_found"}, 409: {"binding_conflict"}, 503: {"unavailable"}}
            if isinstance(result, dict):
                if reply.status_code == (201 if operation == "enroll" else 200):
                    ids = {"run_id", "grant_id"}
                    if operation == "enroll":
                        if set(result) != ids | {"status"} or result["status"] != "pending":
                            raise ValueError("Invalid enrollment response")
                    elif operation in ("bind", "grant"):
                        binding = ids | {"tenant_id", "sub", "audience", "cluster_id", "namespace",
                                         "service_account_uid", "pod_uid", "expires_at", "broker_policy"}
                        if operation == "bind":
                            binding |= {"agent_id", "service_account_name", "lease_expires_at", "policy_bundle_id",
                                        "sandbox_policy", "pod_name", "status"}
                            aws = {"aws_broker_id", "aws_broker_generation"}
                            if aws.intersection(result):
                                binding |= aws
                        if (set(result) != binding or result["tenant_id"] != tenant
                                or result["namespace"] != namespace
                                or (operation == "grant" and (result["grant_id"] != fields["id"]
                                                              or result["audience"] != audience))
                                or (operation == "bind" and (result["run_id"] != fields["id"]
                                                             or result["status"] != "active"))):
                            raise ValueError("Invalid standalone binding response")
                    elif operation == "policy":
                        pin = artifact_pin(result, "dogwood")
                        if pin["id"] != fields["id"] or pin["version"] != fields["version"]:
                            raise ValueError("Invalid standalone policy response")
                        del result["tenant_id"]
                    return JSONResponse(result, reply.status_code, headers=headers(request_id))
                code = result.get("code")
                if isinstance(code, str) and code in allowed.get(reply.status_code, ()):
                    return error(request_id, reply.status_code, "ineligible" if code == "denied" else code)
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            pass
        return error(request_id, 503, "unavailable")

    async def launch_operation(request, operation, identifier=None):
        request_id = str(uuid4())
        if not standalone_enabled:
            return error(request_id, 404, "not_found")
        principal = identities.get(sha256(credential(request).encode()).digest())
        if principal is None:
            return error(request_id, 401, "unauthenticated")
        roles = {"launcher", "operator"} if operation == "revoke" else {"launcher"}
        if not roles.intersection(principal.identity.roles):
            return error(request_id, 403, "ineligible")
        if tenant not in principal.identity.tenants:
            return error(request_id, 403 if operation == "enroll" else 404,
                         "ineligible" if operation == "enroll" else "not_found")
        fields = {}
        if identifier is not None:
            try:
                fields["id"] = str(UUID(identifier))
            except ValueError:
                return error(request_id, 404, "not_found")
        if operation != "revoke":
            try:
                data = bytearray()
                async for chunk in request.stream():
                    if len(data) + len(chunk) > 16384:
                        return error(request_id, 413, "body_too_large")
                    data.extend(chunk)
                fields["body"] = json.loads(data)
            except (ValueError, UnicodeError):
                return error(request_id, 400, "invalid_request")
        return await standalone_rpc(operation, request_id, **fields)

    @app.post("/v1/runs")
    async def enroll(request: Request):
        return await launch_operation(request, "enroll")

    @app.put("/v1/runs/{run_id}/workload")
    async def bind(run_id: str, request: Request):
        return await launch_operation(request, "bind", run_id)

    @app.post("/v1/runs/{run_id}/revoke")
    async def revoke(run_id: str, request: Request):
        return await launch_operation(request, "revoke", run_id)

    async def json_body(request):
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 131072:
                raise OverflowError
            body.extend(chunk)
        return json.loads(body)

    @app.middleware("http")
    async def private_ingress(request, call_next):
        request_id = str(uuid4())
        if IDENTITY_HEADERS.intersection(request.headers.keys()):
            return error(request_id, 400, "invalid_request")
        host = request.headers.get("host", "").lower()
        if not host.endswith("." + domain):
            return await call_next(request)
        if request.scope.get("raw_path", b"/").startswith(b"//"):
            return error(request_id, 404, "not_found")
        candidate = host.removesuffix("." + domain)
        identity = identities.get(sha256(credential(request).encode()).digest())
        if (not identity or tenant not in identity.identity.tenants
                or "agent-invoker" not in identity.identity.roles
                or not ({candidate, "*"} & identity.agents)
                or not re.fullmatch(r"[0-9a-f-]{36}", candidate)):
            return error(request_id, 404, "not_found")
        try:
            if str(UUID(candidate)) != candidate:
                raise ValueError
        except ValueError:
            return error(request_id, 404, "not_found")
        resolved = await rpc("route", request_id, id=candidate, host=host)
        if isinstance(resolved, Response):
            return resolved
        if resolved.get("managed") is True:
            from managed_http import forward_assignment

            async def recheck():
                current = await rpc("route", request_id, id=candidate, host=host)
                if isinstance(current, Response) and current.status_code >= 500:
                    raise RuntimeError("Managed route authorization unavailable")
                return current

            return await forward_assignment(request, resolved, recheck, request_id, error, headers)
        url = resolved.get("url")
        worker = re.fullmatch(rf"http://acp-{candidate}\.([a-z0-9-]+)\.svc:[1-9][0-9]{{0,4}}", url) if isinstance(url, str) else None
        if worker is None or worker[1] not in worker_namespaces:
            return error(request_id, 503, "unavailable")
        try:
            service_ip = str(ip_address(resolved["service_ip"]))
        except (KeyError, ValueError, TypeError):
            return error(request_id, 503, "unavailable")
        service_url = httpx.URL(url)
        target = service_url.copy_with(host=service_ip, raw_path=request.scope.get("raw_path", b"/") +
            (b"?" + request.scope["query_string"] if request.scope["query_string"] else b""))
        try:
            outgoing = upstream.build_request(request.method, target,
                headers={**{key: value for key, value in request.headers.items() if key in HTTP_HEADERS},
                         "host": service_url.netloc.decode("ascii")},
                content=request.stream())
            reply = await upstream.send(outgoing, stream=True, follow_redirects=False)
        except (httpx.HTTPError, ValueError):
            return error(request_id, 502, "upstream_unavailable")

        async def forward():
            try:
                async for chunk in reply.aiter_raw():
                    yield chunk
            finally:
                await reply.aclose()

        return StreamingResponse(forward(), status_code=reply.status_code,
            headers={**headers(request_id), **{key: value for key, value in reply.headers.items()
                                              if key in HTTP_HEADERS}})

    @app.get("/.well-known/jwks.json")
    async def keys():
        return JSONResponse(jwks, headers={"Cache-Control": "public, max-age=60"})

    @app.post("/v1/passports/exchange")
    async def exchange(request: Request):
        nonlocal exchange_window, exchanges
        request_id = str(uuid4())
        now = time.monotonic()
        if now - exchange_window >= 1:
            exchange_window, exchanges = now, 0
        exchanges += 1
        if exchanges > 32:
            return error(request_id, 429, "rate_limited")
        try:
            body = await json_body(request)
            if not isinstance(body, dict) or set(body) != {"run_id"}:
                raise ValueError
            run_id = str(UUID(body["run_id"]))
        except OverflowError:
            return error(request_id, 413, "body_too_large")
        except (ValueError, AttributeError, TypeError):
            return error(request_id, 400, "invalid_request")
        token = credential(request)
        if not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token, flags=re.ASCII):
            return error(request_id, 401, "invalid_assertion")
        standalone = None
        if standalone_enabled:
            standalone = await standalone_rpc("exchange", request_id, id=run_id, assertion=token)
        if standalone is not None and standalone.status_code != 404:
            if standalone.status_code != 200:
                return standalone
            claims = json.loads(standalone.body)
        else:
            claims = await rpc("exchange", request_id, id=run_id, assertion=token, request_id=request_id)
        if isinstance(claims, Response):
            return claims
        claim_fields = {"aud", "sub", "cluster_id", "namespace", "service_account_uid", "pod_uid",
                        "run_id", "grant_id", "exp", "iat", "jti"}
        aws = "broker_id" in claims
        if aws:
            claim_fields.add("broker_id")
        if (set(claims) != claim_fields or claims.get("run_id") != run_id
                or (aws and (aws_signer is None or standalone is None or standalone.status_code != 200))
                or (not aws and claims.get("aud") != audience)
                or not isinstance(claims.get("namespace"), str)
                or claims["namespace"] not in (worker_namespaces if standalone is None or standalone.status_code == 404
                                               else {namespace})
                or not isinstance(claims.get("sub"), str)
                or not claims["sub"].startswith(tenant + "/")
                or type(claims.get("exp")) is not int or not 0 < claims["exp"] - time.time() <= 300):
            return error(request_id, 503, "unavailable")
        if aws:
            try:
                token = aws_signer.sign(claims)
            except (TypeError, ValueError):
                return error(request_id, 503, "unavailable")
        else:
            token = ".".join([encode({"alg": "RS256", "typ": "agent-passport+jwt", "kid": kid}),
                              encode({**claims, "iss": issuer})])
            signature = signing_key.sign(token.encode(), padding.PKCS1v15(), hashes.SHA256())
            token += "." + encode(signature)
        return JSONResponse({"access_token": token, "token_type": "Bearer",
                             "expires_in": max(1, claims["exp"] - int(time.time()))}, headers=headers(request_id))

    @app.get("/v1/grants/{grant_id}")
    async def grant(grant_id: str, request: Request):
        request_id = str(uuid4())
        assignment = broker_assignment(request)
        principal = identities.get(sha256(credential(request).encode()).digest()) if assignment is None else None
        if assignment is None and principal is None:
            return error(request_id, 401, "unauthenticated")
        try:
            grant_id = str(UUID(grant_id))
        except ValueError:
            return error(request_id, 404, "not_found")
        if principal is not None:
            if not standalone_broker(principal):
                return error(request_id, 404, "not_found")
            return await standalone_rpc("grant", request_id, id=grant_id)
        result = await lookup_grant(request_id, assignment, grant_id)
        return result if isinstance(result, Response) else JSONResponse(result, headers=headers(request_id))

    async def lookup_grant(request_id, assignment, grant_id, hosted=False):
        result = await (rpc("hosted_grant", request_id, id=grant_id, proxy_id=assignment)
                        if hosted else rpc("grant", request_id, id=grant_id))
        if isinstance(result, Response):
            return result
        if (result.get("tenant_id") != tenant or result.get("proxy_id") != assignment
                or result.get("grant_id") != grant_id or result.get("audience") != audience
                or (assignment == str(proxy_id) and result.get("broker_policy") != policy_pin)):
            return error(request_id, 404, "not_found")
        fields = {"grant_id", "run_id", "tenant_id", "sub", "audience", "cluster_id", "namespace",
                  "service_account_uid", "pod_uid", "expires_at", "broker_policy", "proxy_id"}
        if "hud_scope" in result:
            scope = result["hud_scope"]
            base = {"tenant", "session", "epoch", "role", "generation", "model_alias"}
            if isinstance(scope, dict) and scope.get("source") == "apple.on-device.transcript.v1":
                base.update(("source", "execution_id", "parent_execution_id", "live_work"))
                if not isinstance(scope.get("live_work"), dict) or len(scope["live_work"]) > 8:
                    return error(request_id, 503, "unavailable")
            if (not isinstance(scope, dict) or set(scope) != base
                    or scope["tenant"] != tenant or scope["role"] not in ("understanding", "investigation", "coach")
                    or type(scope["generation"]) is not int or scope["generation"] < 1
                    or not all(isinstance(scope[k], str) and scope[k] for k in ("model_alias", "epoch", "session"))):
                return error(request_id, 503, "unavailable")
            fields.add("hud_scope")
        if set(result) != fields:
            return error(request_id, 503, "unavailable")
        return result

    from hosted_access import install_hosted_access
    install_hosted_access(app, hosted_config, tenant, audience, jwks["keys"],
                          broker_assignment, lambda *args: lookup_grant(*args, hosted=True), error, headers, aws_signer)

    @app.get("/v1/policies/{policy_id}/versions/{version}")
    async def policy(policy_id: str, version: str, request: Request):
        request_id = str(uuid4())
        digest = sha256(credential(request).encode()).digest()
        identity = identities.get(digest)
        assignment = broker_assignment(request)
        standalone = standalone_broker(identity)
        gateway = identity and tenant in identity.identity.tenants and "gateway" in identity.identity.roles
        if assignment == str(proxy_id):
            artifact = broker_policy if (policy_id, version) == (policy_pin["id"], str(policy_pin["version"])) else None
            if artifact is None:
                return error(request_id, 404, "not_found")
        elif assignment or standalone or gateway:
            artifact = sandbox_by_version.get((policy_id, version)) if not assignment and gateway else None
            if artifact is None:
                try:
                    identifier = str(UUID(policy_id))
                    revision = int(version)
                    if identifier != policy_id or str(revision) != version or not 1 <= revision <= 9007199254740991:
                        raise ValueError
                except ValueError:
                    return error(request_id, 404, "not_found")
                if assignment is None and standalone:
                    result = await standalone_rpc("policy", request_id, id=identifier, version=revision)
                    if result.status_code != 404 or not gateway:
                        return result
                artifact = await rpc("policy", request_id, id=identifier, version=revision, proxy_id=assignment)
                if isinstance(artifact, Response):
                    return artifact
        else:
            return error(request_id, 404 if identity else 401, "not_found" if identity else "unauthenticated")
        return JSONResponse({k: v for k, v in artifact.items() if k != "tenant_id"}, headers=headers(request_id))

    if session_write_admission:
        @app.post("/validate-session-write", include_in_schema=False)
        async def validate_session_write(request: Request):
            data = bytearray()
            try:
                async for chunk in request.stream():
                    if len(data) + len(chunk) > 2 * 1024 * 1024:
                        return Response(status_code=413)
                    data.extend(chunk)
                reply = await lifecycle.post("/internal/v1/session-admission", content=bytes(data),
                    headers={"Authorization": f"Bearer {internal_token}", "Content-Type": "application/json"},
                    timeout=8.0)
                if reply.status_code == 200:
                    return Response(reply.content, media_type="application/json")
            except httpx.HTTPError:
                pass
            return Response(status_code=503)

    @app.api_route("/v1/tenants/{requested_tenant}/agents/{key}/workspace/{entry}", methods=["GET", "PUT"])
    async def workspace(requested_tenant: str, key: str, entry: str, request: Request):
        request_id = str(uuid4())
        if requested_tenant != tenant or not LABEL.fullmatch(key):
            return error(request_id, 404, "not_found")
        fields = {}
        if request.method == "PUT":
            try:
                body = await json_body(request)
            except OverflowError:
                return error(request_id, 413, "body_too_large")
            except (ValueError, TypeError):
                return error(request_id, 400, "invalid_request")
            if (not isinstance(body, dict) or set(body) != {"content_base64"}
                    or not isinstance(body["content_base64"], str)):
                return error(request_id, 422, "invalid_specification")
            fields = body
        result = await rpc("workspace", request_id, key=key, entry=entry, assertion=credential(request), **fields)
        return result if isinstance(result, Response) else JSONResponse(result, headers=headers(request_id))

    @app.get("/v1/tenants/{requested_tenant}/agents/{key}/result")
    async def retained_result(requested_tenant: str, key: str, request: Request):
        request_id = str(uuid4())
        principal = identities.get(sha256(credential(request).encode()).digest())
        if (requested_tenant != tenant or not LABEL.fullmatch(key) or principal is None
                or tenant not in principal.identity.tenants or "manager" not in principal.identity.roles):
            return error(request_id, 404, "not_found")
        result = await rpc("retained_result", request_id, key=key)
        return result if isinstance(result, Response) else JSONResponse(result, headers=headers(request_id))

    @app.put("/v1/tenants/{requested_tenant}/agents/{key}/result")
    async def result(requested_tenant: str, key: str, request: Request):
        request_id = str(uuid4())
        if requested_tenant != tenant or not LABEL.fullmatch(key):
            return error(request_id, 404, "not_found")
        try:
            body = await json_body(request)
        except OverflowError:
            return error(request_id, 413, "body_too_large")
        except (ValueError, TypeError):
            return error(request_id, 400, "invalid_request")
        if (not isinstance(body, dict) or not {"sha256"} <= set(body) <= {"sha256", "artifact_base64"}
                or not all(isinstance(value, str) for value in body.values())):
            return error(request_id, 422, "invalid_specification")
        reply = await rpc("result", request_id, key=key, assertion=credential(request),
                          request_id=request_id, **body)
        return reply if isinstance(reply, Response) else error(request_id, 503, "unavailable")
