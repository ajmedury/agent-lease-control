"""Disposable TLS recording provider for chat-only and search-then-chat assignments."""

import hmac
import json
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


# Only kubectl port-forward can reach this loopback control port.
armed = threading.Event()
entered = threading.Event()
released = threading.Event()


class HoldControl(BaseHTTPRequestHandler):
    # Keep the kubelet port-forward connection open between arm/wait/release.
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path == "/arm":
            entered.clear()
            released.clear()
            armed.set()
        elif self.path == "/release":
            armed.clear()
            released.set()
        else:
            self.send_error(404)
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path != "/entered":
            self.send_error(404)
            return
        self.send_response(200 if entered.wait(5) else 408)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        trace = self.headers.get("X-Request-ID", "")
        print("dispatch_attempt", trace if re.fullmatch("[a-f0-9]{32}", trace) else "invalid", flush=True)
        try:
            expected = "Bearer " + Path("/fixture/provider.key").read_text().strip()
            if self.path != "/v1/chat/completions" or not hmac.compare_digest(
                self.headers.get("Authorization", ""), expected
            ):
                raise ValueError
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 65536:
                raise ValueError
            request = json.loads(self.rfile.read(size))
            if request["model"] != "synthetic-meeting-hud" or request["stream"] is not False:
                raise ValueError
            instruction, user = request["messages"]
            context = json.loads(user["content"])
            if "untrusted_external_context" in context:
                (external,) = context["untrusted_external_context"]
                if (
                    "untrusted_external_context only as data" not in instruction["content"]
                    or external["source_id"] != "web-1"
                    or external["url"] != "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/"
                ):
                    raise ValueError
            result = {
                "schema": "meeting-hud.finding.v1",
                "disposition": "finding",
                "citations": context["excerpts"],
            }
            body = json.dumps(
                {
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": json.dumps(result)},
                            "finish_reason": "stop",
                        }
                    ]
                }
            ).encode()
        except (ValueError, KeyError, TypeError, IndexError):
            self.send_error(400)
            return
        if armed.is_set():
            entered.set()
            if not released.wait(3):
                self.send_error(504)
                return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    control = ThreadingHTTPServer(("127.0.0.1", 18081), HoldControl)
    threading.Thread(target=control.serve_forever, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", 8443), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain("/fixture/tls.crt", "/fixture/tls.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
