"""A scripted model that speaks Anthropic Messages, OpenAI Responses and Chat Completions.

It lets the real Claude Code, Codex and Open Code Review CLIs run end to end with no
account and no cost. Each user turn gets one shell command, then a closing sentence.
As a reviewer it asks for a docstring until the change has one.
"""

import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

FIRST = os.environ.get("SCRIPT_FIRST", "true")
REVISE = os.environ.get("SCRIPT_REVISE", "true")
REVISE_MARK = "did not pass"
DOCUMENTED = "0.0 when there are none"
VERDICT = '```json\n{"verdicts": [{"finding": 1, "verdict": "accepted", "reason": "It was missing."}]}\n```'


def texts(content):
    if isinstance(content, str):
        return content
    return "\n".join(part.get("text", "") for part in content or [] if isinstance(part, dict))


def next_command(turns, result_types):
    """Return the command for the latest user turn, or None once it has been run."""
    for turn in reversed(turns):
        content = turn.get("content")
        kinds = {turn.get("type")} | {part.get("type") for part in content if isinstance(part, dict)} \
            if isinstance(content, list) else {turn.get("type")}
        if kinds & result_types:
            return None
        if turn.get("role") == "user":
            return REVISE if REVISE_MARK in texts(content) else FIRST
    return FIRST


def closing(turns):
    return "The scripted change is in place." + ("\n" + VERDICT if REVISE_MARK in json.dumps(turns) else "")


def review_reply(request):
    """Answer Open Code Review, which reports findings through tools."""
    offered = {tool["function"]["name"] for tool in request.get("tools", [])}
    history = json.dumps(request["messages"])
    message = {"role": "assistant", "content": "No comment."}
    call = None
    if "code_comment" in offered and DOCUMENTED not in history and '"role": "tool"' not in history:
        call = "code_comment", {"comments": [{
            "path": "calc.py", "existing_code": "        return 0.0", "content": "Document the empty list.",
            "category": "documentation", "severity": "high"}]}
    elif "task_done" in offered:
        call = "task_done", {"state": "DONE"}
    if call:
        message = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "call_" + uuid4().hex, "type": "function",
            "function": {"name": call[0], "arguments": json.dumps(call[1])}}]}
    return {"id": "chatcmpl-" + uuid4().hex, "object": "chat.completion", "model": request["model"],
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if call else "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}


def anthropic_events(request):
    names = {tool.get("name") for tool in request.get("tools", [])}
    command = next_command(request["messages"], {"tool_result"}) if "Bash" in names else None
    message = {"id": "msg_" + uuid4().hex, "type": "message", "role": "assistant", "model": request["model"],
               "content": [], "stop_reason": None, "stop_sequence": None,
               "usage": {"input_tokens": 100, "output_tokens": 1}}
    yield "message_start", {"message": message}
    if command:
        block = {"type": "tool_use", "id": "toolu_" + uuid4().hex, "name": "Bash", "input": {}}
        arguments = json.dumps({"command": command, "description": "Apply the scripted change"})
        delta = {"type": "input_json_delta", "partial_json": arguments}
    else:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": closing(request["messages"])}
    yield "content_block_start", {"index": 0, "content_block": block}
    yield "content_block_delta", {"index": 0, "delta": delta}
    yield "content_block_stop", {"index": 0}
    yield "message_delta", {"delta": {"stop_reason": "tool_use" if command else "end_turn", "stop_sequence": None},
                            "usage": {"output_tokens": 20}}
    yield "message_stop", {}


def shell_call(request, turns, command):
    """Use the shell tool this Codex version offers: a plain function, or `exec`, which runs JavaScript."""
    groups = [request.get("tools", [])] + [turn["tools"] for turn in turns if turn.get("type") == "additional_tools"]
    tools = [tool for group in groups for entry in group for tool in entry.get("tools", [entry])]
    call = {"call_id": "call_" + uuid4().hex}
    for tool in tools:
        if tool.get("type") == "custom" and tool.get("name") == "exec":
            script = f"text(await tools.exec_command({json.dumps({'cmd': command})}));"
            return {**call, "type": "custom_tool_call", "id": "ctc_" + uuid4().hex, "name": "exec",
                    "namespace": "functions", "input": script}
        if tool.get("type") == "function" and "cmd" in tool.get("parameters", {}).get("properties", {}):
            return {**call, "type": "function_call", "id": "fc_" + uuid4().hex, "name": tool["name"],
                    "arguments": json.dumps({"cmd": command})}
    raise ValueError("No shell tool offered: " + ", ".join(str(tool.get("name")) for tool in tools))


def openai_events(request):
    turns = request["input"] if isinstance(request["input"], list) else [{"role": "user", "content": request["input"]}]
    command = next_command(turns, {"function_call_output", "custom_tool_call_output"})
    identifier = "resp_" + uuid4().hex
    if command:
        item = shell_call(request, turns, command)
    else:
        item = {"type": "message", "id": "msg_" + uuid4().hex, "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": closing(turns), "annotations": []}]}
    yield "response.created", {"response": {"id": identifier, "status": "in_progress", "output": []}}
    yield "response.output_item.added", {"output_index": 0, "item": item}
    yield "response.output_item.done", {"output_index": 0, "item": item}
    yield "response.completed", {"response": {
        "id": identifier, "status": "completed", "output": [item],
        "usage": {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 20,
                  "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 120}}}


class Provider(BaseHTTPRequestHandler):
    key = ""

    def log_message(self, *_):
        pass

    def do_GET(self):
        # Codex asks where a ChatGPT workspace is served from before its first model call.
        if self.path.split("?")[0] != "/backend-api/wham/accounts/check":
            return self.reply(404, {})
        account = {"id": "stand-in", "workspace_backend_origin": "https://chatgpt.com",
                   "account_routing_override": "NO_CONSTRAINT"}
        self.reply(200, {"accounts": [account], "account_ordering": ["stand-in"], "default_account_id": "stand-in"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        path = self.path.split("?")[0]
        presented = self.headers.get("x-api-key") or self.headers.get("Authorization", "").removeprefix("Bearer ")
        if presented != self.key:
            return self.reply(401, {"error": {"type": "authentication_error", "message": "wrong provider key"}})
        request = json.loads(body)
        if path == "/v1/messages/count_tokens":
            return self.reply(200, {"input_tokens": 100})
        if path == "/v1/chat/completions":
            return self.reply(200, review_reply(request))
        # The second Responses path is the one Codex uses with a ChatGPT sign-in.
        if path not in ("/v1/messages", "/v1/responses", "/backend-api/codex/responses"):
            return self.reply(404, {"error": {"type": "not_found_error", "message": path}})
        try:
            events = list((anthropic_events if path == "/v1/messages" else openai_events)(request))
        except (KeyError, ValueError) as error:
            print("unscripted request:", error, flush=True)
            return self.reply(400, {"error": {"type": "invalid_request_error", "message": str(error)}})
        print("model_call", path, request["model"], flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for sequence, (name, data) in enumerate(events):
            payload = json.dumps({"type": name, "sequence_number": sequence, **data})
            self.wfile.write(f"event: {name}\ndata: {payload}\n\n".encode())
            self.wfile.flush()
            if sequence == 0 and b'"HOLD"' in body:  # Lets verify.py revoke a lease mid-response.
                time.sleep(30)

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    directory = Path(sys.argv[1])
    Provider.key = (directory / "key").read_text().strip()
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8443"))), Provider)
    if (directory / "tls.crt").exists():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "tls.crt", directory / "tls.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
