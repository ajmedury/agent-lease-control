import asyncio
import json
import logging
import os
import statistics
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from uuid import uuid4

import boto3
from botocore.config import Config
from botocore.exceptions import ParamValidationError
from botocore.session import get_session
from botocore.validate import validate_parameters
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from admission import Admission, LiveGrants, identifier
from authorization import Authorization, Dogwood
from crawl_chat import CrawlChat
from lifecycle import Deadline, Lifecycle, LiveLifecycle
from lifecycle_dogwood import LifecycleAdmission, LocalAuthorization, Registry
from web_search import MAX_REQUEST, MIN_REMAINING, SEARCH_PATH, SEARCH_SECONDS, catalog, live_adapter, normalize, parameters

policy = json.loads(os.environ["BROKER_LIFECYCLE_CONFIG"]) if "BROKER_LIFECYCLE_CONFIG" in os.environ else json.loads(
    Path(os.environ.get("BROKER_POLICY", "/config/broker.json")).read_text()
)
log = logging.getLogger("uvicorn.error")

MAX_BODY_BYTES = 1024 * 1024
mode = policy["mode"]
local_lifecycle = mode in {"lifecycle-mean", "lifecycle-chat"}
crawl = None
if mode not in {"mock", "aws", "lifecycle-mean", "lifecycle-chat"}:
    raise ValueError("Unknown broker mode")
admission = authorization = lifecycle = None
if policy["mode"] == "aws":
    if not identifier(policy["model"]) or policy["model"] == "local-mock":
        raise ValueError("AWS mode requires a registered model")
    if "mean" in policy["allowedTools"] and (
        not identifier(policy["codeInterpreterId"]) or policy["codeInterpreterId"] == "aws.codeinterpreter.v1"
    ):
        raise ValueError("AWS mean requires a dedicated VPC interpreter")
    if "browser_title" in policy["allowedTools"]:
        raise ValueError("Browser requires managed egress integration")
    secure = policy["admission"]
    secret_dir = Path(os.environ.get("BROKER_SECRETS", "/secrets"))
    grants = LiveGrants(secure["grantUrl"], secret_dir)
    lifecycle = Lifecycle(
        policy["lifecycle"], secure["audience"],
        LiveLifecycle(policy["lifecycle"]["url"], secret_dir),
    )
    admission = Admission(
        secure["issuer"], lifecycle.broker, lifecycle.audience, secret_dir / "jwks.json", grants,
        algorithm=secure.get("passportAlgorithm", "EdDSA"),
    )
    evaluator = Dogwood(os.environ.get("DOGWOOD_BIN", "dogwood"), Path(__file__).parent / "dogwood")
    authorization = Authorization(evaluator, os.environ.get("BROKER_HISTORY", "/history/broker.sqlite3"), policy)

if local_lifecycle:
    if policy["allowedTools"] != ([] if mode == "lifecycle-chat" else ["mean"]):
        raise ValueError("Invalid lifecycle tool configuration")
    secure = policy["admission"]
    registry = Registry(secure["origin"], secure["caFile"], secure["tokenFile"])
    admission = LifecycleAdmission(secure["issuer"], secure["audience"], secure["keysFile"], registry, os.environ["PROXY_ID"])
    authorization = LocalAuthorization(registry, secure["engineSocket"], admission.clock)
    if mode == "lifecycle-chat":
        crawl = CrawlChat(policy, registry, secure["audience"])

search_config = policy.get("webSearch", {}) if crawl else {}
search_catalog = catalog(search_config)
search_live_adapter = live_adapter(search_config, search_catalog)
converse_shape = get_session().get_service_model("bedrock-runtime").operation_model("Converse").input_shape


def worker_event(event, outcome, reason):
    log.info("broker_lifecycle %s", json.dumps({
        "schema_version": 1,
        "event": event,
        "occurred_at": int(lifecycle.clock()),
        "broker_id": lifecycle.broker,
        "generation": lifecycle.generation,
        "pod_uid": os.environ.get("BROKER_POD_UID") or None,
        "outcome": outcome,
        "reason": reason,
    }, separators=(",", ":")))


@asynccontextmanager
async def lifespan(app):
    if lifecycle:
        worker_event("worker_initialized", "success", "dependencies_initialized")
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class ResponseDeadline(Exception):
    pass


class AdmissionMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        search = crawl is not None and path == SEARCH_PATH
        chat = crawl is not None and path.startswith("/model/") and path.endswith("/chat/completions")
        if scope["method"] == "POST" and (search or chat):
            scope["crawl_request_id"] = uuid4().hex
            send = self.crawl_response(scope, send)
            try:
                deadline = crawl.deadline(Request(scope).headers, time.time, time.monotonic)
                if search:
                    scope["search_gesture"] = deadline
                    scope["body_limit"] = MAX_REQUEST
                    deadline = Deadline(deadline.expires_at, time.time, time.monotonic, max_duration=SEARCH_SECONDS)
            except HTTPException as error:
                await JSONResponse({"detail": error.detail}, error.status_code)(scope, receive, send)
                return
        elif lifecycle:
            deadline = lifecycle.deadline()
        else:
            await self.handle(scope, receive, send)
            return
        scope["deadline"] = deadline
        started = False

        async def track_response(message):
            nonlocal started
            if message["type"] == "http.response.start":
                if message["status"] < 400 and deadline.remaining() <= 0:
                    raise ResponseDeadline
                started = True
            await send(message)

        try:
            remaining = deadline.remaining()
            if remaining <= 0:
                raise ResponseDeadline
            async with asyncio.timeout(remaining):
                await self.handle(scope, receive, track_response)
        except (TimeoutError, ResponseDeadline):
            if started:
                raise
            await JSONResponse({"detail": "Broker operation deadline reached"}, 504 if crawl else 403)(scope, receive, send)

    @staticmethod
    def crawl_response(scope, send):
        async def respond(message):
            if message["type"] == "http.response.start":
                request_id = scope["crawl_request_id"]
                message["headers"] = [*message.get("headers", []), (b"x-request-id", request_id.encode("ascii"))]
                operation = "web_search" if scope["path"] == SEARCH_PATH else "chat"
                log.info("mode=lifecycle-chat operation=%s request_id=%s status=%s", operation, request_id, message["status"])
            await send(message)
        return respond

    async def handle(self, scope, receive, send):
        request = Request(scope, receive)
        try:
            health_check = local_lifecycle and request.method == "GET" and request.url.path == "/healthz"
            if admission and not health_check:
                if request.url.scheme != "https" or len(request.headers.getlist("authorization")) != 1:
                    raise HTTPException(401, "Passport required over TLS", headers={"WWW-Authenticate": "Bearer"})
                scope["principal"] = await run_in_threadpool(admission.authenticate, request.headers["authorization"])
            chunks = bytearray()
            async for chunk in request.stream():
                if len(chunks) + len(chunk) > scope.get("body_limit", MAX_BODY_BYTES):
                    raise HTTPException(422, "Request body exceeds broker limit")
                chunks.extend(chunk)
        except HTTPException as error:
            log.info("request_rejected status=%s", error.status_code)
            await JSONResponse({"detail": error.detail}, error.status_code, headers=error.headers)(scope, receive, send)
            return
        except ClientDisconnect:
            return

        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": bytes(chunks)}

        await self.app(scope, bounded_receive, send)


app.add_middleware(AdmissionMiddleware)


@app.exception_handler(RequestValidationError)
async def invalid_input(request, error):
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


def dispatch(request, action, argument_count, invoke):
    if authorization:
        principal = request.scope["principal"]
        if lifecycle and "broker-readiness" in principal.roles:
            raise HTTPException(403, "Readiness grant cannot dispatch operations")
        keys = request.headers.getlist("idempotency-key")
        if len(keys) > 1 or (keys and not identifier(keys[0])):
            raise HTTPException(422, "Invalid idempotency key")
        if policy["mode"] == "lifecycle-mean":
            authorization.authorize(request.scope["principal"], "mean", argument_count)
            return invoke(None)
        return authorization.dispatch(
            principal, action, keys[0] if keys else str(uuid4()), argument_count, invoke,
            lifecycle, request.scope["deadline"],
        )
    try:
        return invoke(None)
    except Exception as error:
        log.warning("operation=%s status=failed type=%s", action, type(error).__name__)
        raise HTTPException(502, "Operation failed") from None


class MeanInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    values: list[float] = Field(min_length=1, max_length=128)


class BrowserInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    site: str = Field(min_length=1, max_length=64)


def aws(service, timeout=20):
    return boto3.client(
        service,
        region_name=policy["region"],
        config=Config(connect_timeout=min(5, timeout), read_timeout=min(20, timeout), retries={"total_max_attempts": 1}),
    )


def authorize(name):
    if name not in policy["allowedTools"]:
        log.info("tool=%s decision=deny reason=disabled", name)
        raise HTTPException(403, "Tool disabled by policy")


def require_private_network(resource):
    if resource["networkConfiguration"]["networkMode"] != "VPC":
        raise RuntimeError("AgentCore resource must use VPC network mode")


def run_mean(values, operation):
    identifier = policy["codeInterpreterId"]
    control = aws("bedrock-agentcore-control", operation.check())
    operation.require()
    require_private_network(control.get_code_interpreter(codeInterpreterId=identifier))
    client = aws("bedrock-agentcore", operation.check())
    session_seconds = int(operation.require())
    if session_seconds < 1:
        raise HTTPException(403, "Insufficient time to start interpreter")
    session = client.start_code_interpreter_session(
        codeInterpreterIdentifier=identifier, name=str(uuid4()), sessionTimeoutSeconds=session_seconds,
    )["sessionId"]
    value = None
    cleanup_failed = False
    try:
        client = aws("bedrock-agentcore", operation.check())
        operation.require()
        response = client.invoke_code_interpreter(
            codeInterpreterIdentifier=identifier,
            sessionId=session,
            name="executeCode",
            arguments={"language": "python", "code": f"import statistics\nprint(statistics.mean({values!r}))"},
        )
        stream = response["stream"]
        with operation.watch_stream(stream):
            for event in stream:
                operation.require()
                result = event.get("result", {})
                output = result.get("structuredContent", {})
                if not result.get("isError") and output.get("exitCode") == 0:
                    value = float(output["stdout"])
                    break
        if value is None:
            raise RuntimeError("Interpreter returned no successful result")
    finally:
        # Cleanup is allowed after expiry and uses its own short transport budget.
        try:
            cleanup = aws("bedrock-agentcore", 2)
            cleanup.stop_code_interpreter_session(codeInterpreterIdentifier=identifier, sessionId=session)
            log.info("broker=%s interpreter_session=%s cleanup=confirmed", lifecycle.broker, session)
        except Exception:
            cleanup_failed = True
            log.warning("broker=%s interpreter_session=%s cleanup=unconfirmed", lifecycle.broker, session)
    if cleanup_failed:
        raise RuntimeError("Interpreter session cleanup unconfirmed")
    return value


def read_title(url):
    from bedrock_agentcore.tools.browser_client import BrowserClient
    from playwright.sync_api import sync_playwright

    identifier = policy["browserId"]
    control = aws("bedrock-agentcore-control")
    require_private_network(control.get_browser(browserId=identifier))
    client = BrowserClient(region=policy["region"])
    client.start(identifier=identifier, session_timeout_seconds=120)
    try:
        ws_url, headers = client.generate_ws_headers()
        with sync_playwright() as playwright:
            browser = playwright.chromium.connect_over_cdp(ws_url, headers=headers, timeout=10000)
            try:
                context = browser.contexts[0]
                context.route("**/*", lambda route: route.continue_() if route.request.url == url else route.abort())
                page = context.pages[0] if context.pages else context.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=10000)
                if page.url != url:
                    raise RuntimeError("Unexpected browser destination")
                return page.title()[:256]
            finally:
                browser.close()
    finally:
        client.stop()


def mock_converse(request):
    messages = request["messages"]
    last = messages[-1]["content"]
    tools = request.get("toolConfig", {}).get("tools", [])
    if "toolResult" in last[0]:
        content = [{"text": f"Mock broker tool result: {last[0]['toolResult']['content'][0]}"}]
        reason = "end_turn"
    elif any(entry.get("toolSpec", {}).get("name") == "mean" for entry in tools):
        content = [{"toolUse": {"toolUseId": "local-mean", "name": "mean", "input": {"values": [2, 4, 6]}}}]
        reason = "tool_use"
    else:
        content = [{"text": "Mock model reached the broker."}]
        reason = "end_turn"
    return {
        "output": {"message": {"role": "assistant", "content": content}},
        "stopReason": reason,
        "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
        "metrics": {"latencyMs": 0},
    }


@app.get("/healthz")
def health():
    return {"ok": True}


@app.get("/readyz")
def route_readiness(request: Request):
    if not lifecycle:
        raise HTTPException(404, "Route readiness is available in secure mode")
    principal = request.scope["principal"]
    if "broker-readiness" not in principal.roles:
        raise HTTPException(403, "Route readiness grant required")
    deadline = request.scope["deadline"]
    pod_uid = os.environ.get("BROKER_POD_UID")
    reason = "pod_identity"
    try:
        if not identifier(pod_uid):
            raise RuntimeError("Missing pod identity")
        reason = "dependencies"
        authorization.probe()
        reason = "lifecycle"
        lifecycle.probe(deadline)
        reason = "grant"
        authorization.check_fresh(principal, lifecycle.clock())
    except HTTPException:
        worker_event("worker_readiness_checked", "failure", reason)
        raise
    except Exception:
        worker_event("worker_readiness_checked", "failure", reason)
        raise HTTPException(503, "Broker route unavailable") from None
    worker_event("worker_readiness_checked", "success", "probe_passed")
    return JSONResponse(
        {"broker_id": lifecycle.broker, "generation": lifecycle.generation, "pod_uid": pod_uid},
        headers={"Cache-Control": "no-store"},
    )


def invoke_converse(client, arguments):
    result = client.converse(**arguments)
    result.pop("ResponseMetadata", None)
    if "output" not in result:
        raise RuntimeError("Missing Converse output")
    return result


@app.post("/model/{alias}/chat/completions")
def chat(alias: str, request: dict, incoming: Request):
    if not crawl:
        raise HTTPException(404, "Chat completions unavailable")
    if not crawl.enabled:
        raise HTTPException(503, "Hosted Crawl disabled")
    principal = incoming.scope["principal"]
    deadline = incoming.scope["deadline"]
    correlation = incoming.scope["crawl_request_id"]
    started = time.monotonic()
    provider_ms = None
    approved_alias = None
    status = 200
    try:
        payload = crawl.arguments(principal, alias, request)
        authorization.authorize(principal, "chat", len(payload["messages"]), context={
            "model_alias": alias, "max_tokens": payload["max_tokens"],
        }, deadline=deadline)
        approved_alias = alias
        crawl.require_budget(principal, deadline)
        token, token_expiry = crawl.token(principal, deadline, alias)
        Authorization.check_fresh(principal, time.time())
        crawl.require_budget(principal, deadline, token_expiry)
        provider_started = time.monotonic()
        try:
            result = crawl.complete(payload, token, correlation)
        except TimeoutError:
            raise HTTPException(504, "Hosted response timed out") from None
        except URLError as error:
            if isinstance(error.reason, TimeoutError):
                raise HTTPException(504, "Hosted response timed out") from None
            raise HTTPException(502, "Hosted provider unavailable") from None
        except Exception:
            raise HTTPException(502, "Hosted provider unavailable") from None
        finally:
            provider_ms = round((time.monotonic() - provider_started) * 1000)
        if deadline.remaining() <= 0 or time.time() >= min(
            token_expiry, crawl.authorization_deadline(principal, deadline)
        ):
            raise HTTPException(504, "Hosted result arrived after the deadline")
        return result
    except HTTPException as error:
        status = error.status_code
        raise
    finally:
        log.info(
            "mode=lifecycle-chat request_id=%s status=%s policy=%s version=%s sha256=%s alias=%s elapsed_ms=%s provider_ms=%s",
            correlation, status, *principal.policy, approved_alias, round((time.monotonic() - started) * 1000), provider_ms,
        )


@app.post(SEARCH_PATH)
async def web_search(request: Request):
    if crawl is None:
        raise HTTPException(404, "Web Search unavailable")
    adapter = search_live_adapter or getattr(request.app.state, "web_search_adapter", None)
    if not search_catalog or adapter is None:
        raise HTTPException(503, "Web Search disabled")
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(422, "Expected JSON search request")
    query_id, count = parameters(await request.body())
    query = search_catalog.get(query_id)
    if query is None:
        raise HTTPException(403, "Search query unavailable")
    return await run_in_threadpool(search_dispatch, request.scope, adapter, query_id, query, count)


def search_dispatch(scope, adapter, query_id, query, count):
    principal = scope["principal"]
    deadline = scope["deadline"]
    gesture = scope["search_gesture"]
    started = time.monotonic()
    decision = "failed"
    try:
        require_search_budget(gesture, deadline)
        authorization.authorize(principal, "web_search", count, context={"query_id": query_id}, deadline=deadline)
        # Re-read the grant after policy evaluation and require the same pinned policy.
        if deadline.remaining() <= 0:
            raise HTTPException(504, "Search deadline reached")
        current = admission.check_grant(principal.claims)
        if current.policy != principal.policy or current.tenant != principal.tenant:
            raise HTTPException(403, "Search grant changed")
        now = time.time()
        budget = min(require_search_budget(gesture, deadline), current.grant_expires - now,
                     principal.grant_expires - now, principal.claims["exp"] - now)
        if budget <= 0:
            raise HTTPException(504, "Search deadline reached")
        Authorization.check_fresh(principal, now)
        try:
            raw = adapter(query=query.text, domains=query.domains, max_results=count, timeout=budget)
            response = normalize(raw, query, count)
        except TimeoutError:
            raise HTTPException(504, "Search provider timed out") from None
        except Exception:
            raise HTTPException(502, "Search provider unavailable") from None
        if deadline.remaining() <= 0 or time.time() >= min(
            current.grant_expires, principal.grant_expires, principal.claims["exp"]
        ):
            raise HTTPException(504, "Search deadline reached")
        decision = "allowed"
        return response
    except HTTPException as error:
        if deadline.remaining() <= 0:
            decision = "status_504"
            raise HTTPException(504, "Search deadline reached") from None
        decision = f"status_{error.status_code}"
        raise
    finally:
        log.info(
            "operation=web_search request_id=%s decision=%s policy=%s version=%s sha256=%s elapsed_ms=%s",
            scope["crawl_request_id"], decision, *principal.policy, round((time.monotonic() - started) * 1000),
        )


def require_search_budget(gesture, deadline):
    remaining = deadline.remaining()
    if remaining <= 0 or gesture.remaining() <= 0:
        raise HTTPException(504, "Search deadline reached")
    if gesture.remaining() < MIN_REMAINING:
        raise HTTPException(429, "Insufficient remaining search budget")
    return remaining


@app.post("/model/{model_id:path}/converse")
def converse(model_id: str, request: dict, incoming: Request):
    if local_lifecycle:
        raise HTTPException(403, "Tool disabled by policy")
    if model_id != policy["model"]:
        raise HTTPException(403, "Model disabled by policy")
    messages = request.get("messages")
    if (
        not isinstance(messages, list) or not messages
        or any(not isinstance(message, dict) or not message.get("content") for message in messages)
    ):
        raise HTTPException(422, "Messages required")
    # Preserve the unsigned client request while retaining broker control of AWS features.
    arguments = {key: request[key] for key in ("messages", "system", "toolConfig") if key in request}
    arguments.update(modelId=model_id, inferenceConfig={"maxTokens": 512})
    try:
        validate_parameters(arguments, converse_shape)
    except (ParamValidationError, RecursionError):
        raise HTTPException(422, "Invalid Converse arguments") from None

    def invoke(operation):
        if policy["mode"] == "mock":
            return mock_converse(request)
        client = aws("bedrock-runtime", operation.require())
        operation.require()
        return invoke_converse(client, arguments)

    return dispatch(incoming, "Converse", len(messages), invoke)


@app.post("/tools/mean")
def mean(request: MeanInput, incoming: Request):
    authorize("mean")
    if any(not -1e12 <= value <= 1e12 for value in request.values):
        raise HTTPException(422, "Values must be finite and within bounds")

    def invoke(operation):
        value = statistics.mean(request.values) if policy["mode"] in {"mock", "lifecycle-mean"} else run_mean(request.values, operation)
        return {"mean": value}

    return dispatch(incoming, "Mean", len(request.values), invoke)


@app.post("/tools/browser_title")
def browser_title(request: BrowserInput):
    authorize("browser_title")
    url = policy["browserSites"].get(request.site)
    if not url:
        raise HTTPException(403, "Site alias disabled by policy")
    destination = urlsplit(url)
    if destination.scheme != "https" or not destination.hostname or destination.username or destination.password:
        raise HTTPException(500, "Broker site configuration invalid")
    if policy["mode"] == "mock":
        return {"title": f"Mock page for {request.site}"}
    try:
        return {"title": read_title(url)}
    except Exception as error:
        log.warning("tool=browser_title status=failed type=%s", type(error).__name__)
        raise HTTPException(502, "Browser operation failed") from None
