"""Guardrail Proxy for coding agents.

It holds the provider keys, hands each leased Pod its own assignment, and relays
model calls. Every request needs a live grant. A stream that is already open ends
within RECHECK_SECONDS of the grant being withdrawn.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import ssl
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from lifecycle_dogwood import LifecycleAdmission, LocalAuthorization, Registry

log = logging.getLogger("uvicorn.error")
KEY = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ROUTES = {
    "anthropic": {"v1/messages", "v1/messages/count_tokens"},
    "openai": {"v1/responses", "v1/chat/completions"},
    "review": {"v1/chat/completions"},
}
MAX_MODEL_BODY = 64 * 1024 * 1024
MAX_FILE_BODY = 256 * 1024 * 1024
RECHECK_SECONDS = 5
# Credentials and connection-level headers stay on their own side of the proxy. Everything
# else passes, because harnesses rely on provider headers that change between versions.
PRIVATE = {"host", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "content-length",
           "proxy-authorization", "proxy-connection", "proxy-authenticate", "authorization", "x-api-key",
           "cookie", "set-cookie", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}
ASSIGNMENT = {"harness", "auth", "prompt", "checks", "reviewers", "review_rounds", "final_review",
              "review_model", "wall_seconds"}


class Runs:
    """Assignments and results, one directory per run key. A key is never reused."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, key):
        if not KEY.fullmatch(key):
            raise HTTPException(404, "Unknown run")
        return self.root / key

    def assignment(self, key):
        try:
            return json.loads((self.path(key) / "assignment.json").read_text())
        except FileNotFoundError:
            raise HTTPException(403, "No assignment for this run") from None

    def write_once(self, key, name, data):
        target = self.path(key) / name
        if target.exists():
            if target.read_bytes() != data:
                raise HTTPException(409, "Already recorded with different content")
            return
        partial = target.with_suffix(".partial")
        partial.write_bytes(data)
        partial.rename(target)


async def read_body(request, limit):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "Request body is too large")
        body.extend(chunk)
    return bytes(body)


def bearer(request):
    values = request.headers.getlist("authorization")
    return values[0] if len(values) == 1 else ""


def run_key(principal):
    return principal.claims["sub"].split("/", 1)[1]


def create_app(config, admission, authorization, client=None):
    runs = Runs(config["state"])
    dispatch_digest = hashlib.sha256(Path(config["dispatch_token_file"]).read_text().strip().encode()).digest()
    client = client or httpx.AsyncClient(
        timeout=httpx.Timeout(600, connect=15), trust_env=False, follow_redirects=False,
        verify=ssl.create_default_context(cafile=config.get("upstream_ca_file")))

    @asynccontextmanager
    async def lifespan(_):
        async with client:
            yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    async def worker(request):
        principal = await run_in_threadpool(admission.authenticate, bearer(request))
        return principal, run_key(principal)

    def dispatcher(request):
        token = bearer(request).removeprefix("Bearer ")
        if not hmac.compare_digest(hashlib.sha256(token.encode()).digest(), dispatch_digest):
            raise HTTPException(401, "Dispatcher credential required")

    async def granted(principal):
        """A passport may expire during a long response. The grant itself must stay live."""
        try:
            await run_in_threadpool(admission.check_grant, principal.claims)
        except HTTPException as error:
            return error.status_code == 401
        return True

    async def authorize(principal, provider, model, count):
        await run_in_threadpool(lambda: authorization.authorize(
            principal, "code", count, context={"provider": provider, "model": model}))

    @app.get("/healthz")
    async def health():
        return {"ok": True}

    @app.put("/dispatch/{key}")
    async def assign(key: str, request: Request):
        dispatcher(request)
        try:
            assignment = json.loads(await read_body(request, MAX_MODEL_BODY))
            valid = set(assignment) == ASSIGNMENT and assignment["auth"] in ("api_key", "subscription")
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise HTTPException(422, "Invalid assignment")
        runs.path(key).mkdir(exist_ok=True)
        runs.write_once(key, "assignment.json", json.dumps(assignment, sort_keys=True).encode())
        return Response(status_code=204)

    @app.put("/dispatch/{key}/source")
    async def source(key: str, request: Request):
        dispatcher(request)
        runs.assignment(key)
        runs.write_once(key, "source.tar.gz", await read_body(request, MAX_FILE_BODY))
        return Response(status_code=204)

    @app.get("/dispatch/{key}/result")
    async def pickup(key: str, request: Request):
        dispatcher(request)
        path = runs.path(key) / "result.json"
        return FileResponse(path) if path.exists() else Response(status_code=204)

    @app.delete("/dispatch/{key}")
    async def remove(key: str, request: Request):
        dispatcher(request)
        shutil.rmtree(runs.path(key), ignore_errors=True)
        return Response(status_code=204)

    @app.get("/v1/assignment")
    async def own_assignment(request: Request):
        principal, key = await worker(request)
        return {"tenant": principal.tenant, "key": key, **runs.assignment(key)}

    @app.get("/v1/source")
    async def own_source(request: Request):
        _, key = await worker(request)
        path = runs.path(key) / "source.tar.gz"
        if not path.exists():
            raise HTTPException(503, "Source is not uploaded yet")
        return FileResponse(path)

    @app.put("/v1/result")
    async def own_result(request: Request):
        _, key = await worker(request)
        runs.assignment(key)
        runs.write_once(key, "result.json", await read_body(request, MAX_FILE_BODY))
        return Response(status_code=204)

    @app.post("/model/{provider}/{path:path}")
    async def model(provider: str, path: str, request: Request):
        principal, key = await worker(request)
        assignment = runs.assignment(key)
        harness = assignment["harness"]
        upstream = config["upstreams"].get(provider)
        # The harness and the self-review tools each get one pinned model.
        if provider == "review":
            pinned = assignment["review_model"]
        else:
            pinned = harness["model"] if (assignment["auth"], provider) == ("api_key", harness["provider"]) else None
        if not pinned or upstream is None or path not in ROUTES.get(provider, ()):
            raise HTTPException(403, "Route is not part of this assignment")
        body = await read_body(request, MAX_MODEL_BODY)
        try:
            payload = json.loads(body)
            requested, turns = payload["model"], payload.get("messages", payload.get("input", ""))
        except (ValueError, KeyError, AttributeError, TypeError):
            raise HTTPException(422, "Expected a model request") from None
        if requested != pinned:
            log.info("model_denied run=%s requested=%r", key, str(requested)[:128])
            raise HTTPException(403, "Model is not part of this assignment")
        if params := upstream.get("params"):  # Operator settings win, such as which host may serve the model.
            body = json.dumps({**payload, **params}).encode()
        await authorize(principal, provider, pinned, max(1, len(turns)) if isinstance(turns, list) else 1)

        headers = {name: value for name, value in request.headers.items() if name not in PRIVATE}
        secret = Path(upstream["key_file"]).read_text().strip()
        headers.update({"x-api-key": secret} if provider == "anthropic" else {"authorization": "Bearer " + secret})
        url = upstream["origin"] + "/" + path + (f"?{request.url.query}" if request.url.query else "")
        began = time.monotonic()
        try:
            reply = await client.send(client.build_request("POST", url, headers=headers, content=body), stream=True)
        except httpx.HTTPError as error:
            log.warning("model_call run=%s provider=%s failed=%s", key, provider, type(error).__name__)
            raise HTTPException(502, "Model provider unavailable") from None

        async def relay():
            outcome = "complete"
            chunks = reply.aiter_raw()
            pending = None
            checked = time.monotonic()
            try:
                while True:
                    pending = pending or asyncio.ensure_future(anext(chunks, None))
                    wait = max(0, checked + RECHECK_SECONDS - time.monotonic())
                    await asyncio.wait({pending}, timeout=wait)
                    if time.monotonic() - checked >= RECHECK_SECONDS:
                        if not await granted(principal):
                            outcome = "lease_ended"
                            raise httpx.StreamClosed()
                        checked = time.monotonic()
                    if pending.done():
                        chunk, pending = pending.result(), None
                        if chunk is None:
                            return
                        yield chunk
            except httpx.HTTPError:
                outcome = "provider_interrupted"
                raise
            finally:
                if pending is not None:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
                await reply.aclose()
                log.info("model_call run=%s provider=%s model=%s status=%s outcome=%s seconds=%.1f",
                         key, provider, requested, reply.status_code, outcome, time.monotonic() - began)

        return StreamingResponse(relay(), reply.status_code, headers={
            name: value for name, value in reply.headers.items() if name not in PRIVATE})

    @app.exception_handler(HTTPException)
    async def refused(request, error):
        # Both provider SDKs can show this shape to the user.
        return JSONResponse({"type": "error", "error": {"type": "lease_proxy", "message": error.detail}},
                            error.status_code, headers=error.headers)

    async def tunnel_target(authority, credential):
        """Return the principal and address for a permitted CONNECT request."""
        principal = await run_in_threadpool(admission.authenticate, credential)
        assignment = runs.assignment(run_key(principal))
        host, _, port = authority.rpartition(":")
        hosts = assignment["harness"].get("subscription", {}).get("hosts", ())
        if (assignment["auth"] != "subscription" or port != "443" or host not in hosts
                or host not in config["tunnel_hosts"]):
            log.info("tunnel_denied run=%s destination=%r", run_key(principal), authority[:128])
            raise HTTPException(403, "Destination is not part of this assignment")
        await authorize(principal, assignment["harness"]["provider"], assignment["harness"]["model"], 1)
        address = config["tunnel_hosts"][host]
        return principal, address["host"], address["port"]

    app.state.tunnel_target, app.state.granted = tunnel_target, granted
    return app


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (OSError, ssl.SSLError):
        pass


async def splice(client, upstream, live=None):
    """Copy both ways until one side closes or the grant ends."""
    tasks = {asyncio.create_task(pump(client[0], upstream[1])), asyncio.create_task(pump(upstream[0], client[1]))}
    try:
        while True:
            done, _ = await asyncio.wait(tasks, timeout=RECHECK_SECONDS if live else None,
                                         return_when=asyncio.FIRST_COMPLETED)
            if done or not await live():
                return
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        upstream[1].close()


def front(app, internal_socket):
    """Accept TLS on the one port a leased Pod can reach. CONNECT opens a tunnel; the rest is HTTP."""

    async def handle(reader, writer):
        try:
            async with asyncio.timeout(15):
                head = await reader.readuntil(b"\r\n")
                if not head.startswith(b"CONNECT "):
                    upstream = await asyncio.open_unix_connection(internal_socket)
                    upstream[1].write(head)
                    live = None
                else:
                    rest = await reader.readuntil(b"\r\n\r\n")
                    credential = re.search(rb"(?im)^proxy-authorization: *(.+?)\r$", rest)
                    try:
                        principal, host, port = await app.state.tunnel_target(
                            head.split(b" ")[1].decode("ascii"), credential[1].decode("ascii") if credential else "")
                    except (HTTPException, UnicodeError) as error:
                        status = getattr(error, "status_code", 400)
                        writer.write(f"HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\n\r\n".encode())
                        await writer.drain()
                        return
                    upstream = await asyncio.open_connection(host, port)
                    writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    log.info("tunnel_open run=%s host=%s", run_key(principal), host)

                    async def live():
                        return await app.state.granted(principal)
            await splice((reader, writer), upstream, live)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    return handle


async def serve(config):
    secure = config["admission"]
    registry = Registry(secure["origin"], secure["caFile"], secure["tokenFile"])
    admission = LifecycleAdmission(secure["issuer"], secure["audience"], secure["keysFile"], registry,
                                   os.environ["PROXY_ID"])
    app = create_app(config, admission, LocalAuthorization(registry, secure["engineSocket"], admission.clock))
    internal = "/tmp/http.sock"
    server = uvicorn.Server(uvicorn.Config(app, uds=internal, access_log=False, proxy_headers=False))
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(config["tls_cert_file"], config["tls_key_file"])
    running = asyncio.create_task(server.serve())
    while not server.started and not running.done():
        await asyncio.sleep(0.05)
    async with await asyncio.start_server(front(app, internal), "0.0.0.0", 8080, ssl=context):
        await running


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve(json.loads(Path(os.environ["CODING_PROXY_CONFIG"]).read_text())))
