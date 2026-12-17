"""Spike: Dogwood decisions as an OpenShell supervisor middleware (HTTP request hook).

Maps a broker HTTP request to a Dogwood operation, asks the local
agent-dogwood-local evaluator, and allows or denies. Any failure denies.
Not production code: no caller authentication, one policy profile.
"""

from concurrent import futures
import json
import os
import re
import socket
import subprocess
import sys
import time

import grpc
from google.protobuf.json_format import MessageToDict

import extension_pb2 as ext
import supervisor_middleware_pb2 as mw
import supervisor_middleware_pb2_grpc as mw_grpc

SOCKET = "/run/dogwood/decide.sock"
ENGINE = "/usr/local/bin/agent-dogwood-local"
MAX_BODY = 65536
DECIDE_BUDGET = 1.5  # seconds for one evaluator exchange
CONTRACT = "openshell.supervisor-middleware.contract"
HOOKS = "openshell.supervisor-middleware.http-hooks"
# Same rule as dns_label in dogwood-local: no leading or trailing hyphen.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
AGENT = re.compile(LABEL + "/" + LABEL)
CONFIG_KEYS = {"agent", "source", "chat_max_tokens"}


def log(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def check_fields(config):
    """Cheap shape checks, safe on the request path. Returns an error or None."""
    if not isinstance(config, dict) or set(config) - CONFIG_KEYS:
        return "config accepts only agent, source and chat_max_tokens"
    if not isinstance(config.get("agent"), str) or not AGENT.fullmatch(config["agent"]):
        return "agent must be <tenant>/<key>"
    source = config.get("source")
    if not isinstance(source, str) or not source:
        return "source must be Dogwood policy text"
    limit = config.get("chat_max_tokens", 128)
    # bool is an int subclass; a YAML true must not pass as 1.
    # The range is tested before int(): NaN and the infinities fail it, and
    # int() would raise on them.
    if (isinstance(limit, bool) or not isinstance(limit, (int, float))
            or not 1 <= limit <= 512 or limit != int(limit)):
        return "chat_max_tokens must be an integer from 1 to 512"
    return None


def to_config(struct):
    """The config as a dict, or None if it cannot be represented: the JSON
    conversion refuses a Struct that carries NaN or an infinity."""
    try:
        return MessageToDict(struct)
    except Exception:
        return None


def check_config(config):
    """Publish-time check: the shape checks plus the Dogwood validator."""
    error = check_fields(config)
    if error:
        return error
    try:
        done = subprocess.run([ENGINE, "validate"], input=config["source"].encode(), timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "Dogwood validator unavailable"
    if done.returncode != 0:
        return "Dogwood source failed validation"
    return None


def decide(config, operation):
    """Ask the evaluator. Returns 'allow', 'deny' or 'error'."""
    # Serialised before the clock starts, so the budget covers only the exchange.
    payload = json.dumps({"source": config["source"], "principal": config["agent"],
                          **operation}).encode()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            # One budget for the whole exchange, inside the gateway's 2 s hook
            # timeout: a verdict arriving in pieces must not restart the clock.
            deadline = time.monotonic() + DECIDE_BUDGET

            def remaining():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                return left

            client.settimeout(remaining())
            client.connect(SOCKET)
            client.settimeout(remaining())
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            # A stream socket may deliver the verdict line in pieces. Read to
            # end of stream, so the result does not depend on where the pieces
            # fall: anything after the line makes the answer invalid.
            answer = b""
            while len(answer) <= 16:
                client.settimeout(remaining())
                chunk = client.recv(17 - len(answer))
                if not chunk:
                    break
                answer += chunk
            else:
                return "error"  # longer than any verdict
    except OSError:
        return "error"
    # Only the evaluator's complete line counts. "allow" cut short before its
    # newline, or followed by anything else, is not a verdict.
    return {b"allow\n": "allow", b"deny\n": "deny"}.get(answer, "error")


def denial(code):
    return mw.HttpRequestHookResult(
        deny=mw.HttpDenial(diagnostics=mw.MiddlewareDiagnostics(reason_code=code))
    )


class Service(mw_grpc.SupervisorMiddlewareServicer, mw_grpc.HttpHooksServicer):
    def Describe(self, request, context):
        return mw.MiddlewareManifest(
            name="dogwood",
            bindings=[
                mw.MiddlewareBinding(
                    operation=mw.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
                    phase=mw.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
                    max_payload_bytes=MAX_BODY,
                )
            ],
            extension=ext.PeerMetadata(
                protocol_version=ext.ProtocolVersion(major=1, minor=0),
                implementation_name="acp-spike/dogwood-middleware",
                implementation_version="0.0.1",
                supported_capabilities=[CONTRACT, HOOKS],
                required_capabilities=[HOOKS],
            ),
        )

    def ValidateConfig(self, request, context):
        error = check_config(to_config(request.config))
        return mw.ValidateConfigResponse(valid=error is None, reason=error or "")

    def EvaluateHttpRequestHook(self, request_iterator, context):
        first = next(request_iterator, None)
        if first is None or first.WhichOneof("event") != "preflight":
            yield denial("dogwood_protocol_error")
            return
        pre = first.preflight
        config = to_config(pre.config)  # None is refused by check_fields below
        target = pre.request.target
        record = {
            "sandbox_id": pre.context.sandbox_id,
            "request_id": pre.context.request_id,
            "agent": config.get("agent") if config else None,
            "method": target.method,
            "path": target.path,
        }

        def finish(code, result):
            log(decision=code, **record)
            return result

        # The validator subprocess runs only in ValidateConfig. Here the
        # evaluator itself rejects a bad source, which decide() reports as error.
        if check_fields(config) is not None:
            yield finish("dogwood_invalid_config", denial("dogwood_invalid_config"))
            return

        chat = re.fullmatch(r"/model/([^/]+)/converse", target.path)
        if target.method == "POST" and chat:
            # KNOWN LIMIT, kept as measured: the chat body is not inspected.
            # The broker counts one argument per message, so a conversation of
            # any length is decided here as if it had one message, and the
            # token limit is the configured one, not the request's. A real
            # adapter must read the body, as the mean branch below does.
            verdict = decide(config, {
                "operation": "chat",
                "argument_count": 1,
                "model_alias": chat[1],
                "max_tokens": int(config.get("chat_max_tokens", 128)),
            })
            if verdict == "allow":
                yield finish("allow", mw.HttpRequestHookResult(
                    preflight_result=mw.HttpPreflightResult(
                        continue_without_body=mw.HttpContinue()
                    )
                ))
            else:
                yield finish(f"dogwood_{verdict}", denial(f"dogwood_{verdict}"))
            return

        if not (target.method == "POST" and target.path == "/tools/mean"):
            yield finish("dogwood_unmapped_request", denial("dogwood_unmapped_request"))
            return
        if mw.HTTP_BODY_MODE_WHOLE_BODY not in pre.permitted_body_modes:
            yield finish("dogwood_body_unavailable", denial("dogwood_body_unavailable"))
            return
        yield mw.HttpRequestHookResult(
            preflight_result=mw.HttpPreflightResult(
                inspect=mw.HttpInspect(
                    whole_body=mw.HttpWholeBodyMode(
                        max_body_bytes=min(MAX_BODY, pre.limits.max_whole_body_bytes)
                    )
                )
            )
        )
        for event in request_iterator:
            kind = event.WhichOneof("event")
            if kind == "begin":
                continue
            if kind != "whole_body":
                # An explicit, logged denial, so a malformed exchange is not
                # mistaken for the middleware or the evaluator being down.
                yield finish("dogwood_protocol_error", denial("dogwood_protocol_error"))
                return
            try:
                values = json.loads(event.whole_body.data)["values"]
                if not isinstance(values, list):
                    raise ValueError
            except (ValueError, KeyError, TypeError, RecursionError):
                # RecursionError: a small body can still nest deeper than the
                # parser allows. It is a bad request, not a middleware fault.
                yield finish("dogwood_invalid_body", denial("dogwood_invalid_body"))
                return
            record["argument_count"] = len(values)
            verdict = decide(config, {"operation": "mean", "argument_count": len(values)})
            if verdict == "allow":
                yield finish("allow", mw.HttpRequestHookResult(
                    whole_body_result=mw.HttpWholeBodyResult(unchanged=mw.HttpUnchanged())
                ))
            else:
                yield finish(f"dogwood_{verdict}", denial(f"dogwood_{verdict}"))
            return
        # The stream ended before the body that was asked for arrived.
        yield finish("dogwood_protocol_error", denial("dogwood_protocol_error"))


def main():
    os.makedirs(os.path.dirname(SOCKET), exist_ok=True)
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    engine = subprocess.Popen([ENGINE, "serve", SOCKET])
    for _ in range(50):
        if os.path.exists(SOCKET):
            break
        time.sleep(0.1)
    else:
        sys.exit("Dogwood evaluator did not start")
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=8),
        options=[("grpc.max_receive_message_length", 5 * 1024 * 1024)],
    )
    service = Service()
    mw_grpc.add_SupervisorMiddlewareServicer_to_server(service, server)
    mw_grpc.add_HttpHooksServicer_to_server(service, server)
    server.add_insecure_port("0.0.0.0:50051")
    server.start()
    log(event="listening", port=50051)
    engine.wait()
    sys.exit("Dogwood evaluator exited")


if __name__ == "__main__":
    main()
