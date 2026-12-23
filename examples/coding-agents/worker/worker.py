"""Run one coding harness on one assignment inside a leased Pod.

The Pod has no provider key and no route out except the coding proxy. This process
exchanges the Pod's identity for short-lived passports, fetches the assignment,
runs the harness, then checks and reviews its change and submits the patch.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

RELAY_PORT = 8081
CHECK_SECONDS = 300
OUTPUT_LIMIT = 4000
TRANSCRIPT_LIMIT = 5_000_000
# Connection-level headers, plus every place a harness could put a credential.
STRIPPED = {"host", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "content-length",
            "proxy-authorization", "proxy-connection", "proxy-authenticate", "authorization", "x-api-key", "cookie"}
REVISE = """The change you made did not pass the self-review. Reviewers can be wrong, so reproduce each
problem below, or trace it in the code, before you change anything. Fix the ones that are real. Rejecting
a finding is fine. Keep the change scoped to the original task.

{problems}

End your reply with one JSON block that has an entry for every number above:
```json
{{"verdicts": [{{"finding": 1, "verdict": "accepted or rejected", "reason": "one short sentence"}}]}}
```
"""


class Denied(Exception):
    """The control plane or proxy refused this Pod. Retrying cannot help."""


class Endpoint:
    """A fixed HTTPS origin verified against the operator's certificate."""

    def __init__(self, url, context):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("Expected an HTTPS origin")
        self.host, self.port, self.context = parts.hostname, parts.port or 443, context

    def connect(self, timeout):
        return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.context)

    def call(self, method, path, token, body=None, timeout=60):
        connection = self.connect(timeout)
        try:
            connection.request(method, path, body=body, headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json"})
            response = connection.getresponse()
            data = response.read()
        finally:
            connection.close()
        if response.status in (401, 403, 404, 409, 422):
            raise Denied(f"{method} {path} returned HTTP {response.status}")
        if response.status >= 300:
            raise OSError(f"{method} {path} returned HTTP {response.status}")
        return data


class Passport:
    """Exchange the projected Pod identity for passports, and replace each before it expires."""

    def __init__(self, control, assertion_file, run_id):
        self.control, self.assertion_file, self.run_id = control, Path(assertion_file), run_id
        self.lock, self.value, self.renew_at = threading.Lock(), None, 0

    def assertion(self):
        return self.assertion_file.read_text().strip()

    def token(self):
        with self.lock:
            if time.monotonic() >= self.renew_at:
                reply = json.loads(self.control.call(
                    "POST", "/v1/passports/exchange", self.assertion(), json.dumps({"run_id": self.run_id}), 15))
                self.value = reply["access_token"]
                self.renew_at = time.monotonic() + reply["expires_in"] / 2
            return self.value


def retry(operation, seconds):
    deadline = time.monotonic() + seconds
    while True:
        try:
            return operation()
        except (OSError, http.client.HTTPException) as error:
            if time.monotonic() >= deadline:
                raise
            print("retrying:", error, flush=True)
            time.sleep(1)


def relay_handler(proxy, passport):
    class Relay(BaseHTTPRequestHandler):
        """Loopback endpoint for the harness. It adds a current passport to every request."""

        def log_message(self, *_):
            pass

        def refuse(self, error):
            self.send_error(403 if isinstance(error, Denied) else 502, "Lease relay: " + type(error).__name__)

        def do_POST(self):
            if not self.path.startswith("/model/") or not self.headers.get("Content-Length", "").isdigit():
                return self.send_error(404)
            body = self.rfile.read(int(self.headers["Content-Length"]))
            headers = {name: value for name, value in self.headers.items() if name.lower() not in STRIPPED}
            connection = proxy.connect(660)
            try:
                try:
                    headers["Authorization"] = "Bearer " + passport.token()
                    connection.request("POST", self.path, body=body, headers=headers)
                    response = connection.getresponse()
                except (Denied, OSError, http.client.HTTPException) as error:
                    return self.refuse(error)
                self.send_response(response.status)
                for name, value in response.getheaders():
                    if name.lower() not in STRIPPED | {"date", "server"}:
                        self.send_header(name, value)
                self.end_headers()
                try:
                    while chunk := response.read1(65536):
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except (OSError, http.client.HTTPException):
                    pass  # A broken stream reaches the harness as a closed connection.
            finally:
                connection.close()

        def do_CONNECT(self):
            """Carry the harness's own TLS connection. Neither this relay nor the proxy can read it."""
            try:
                token = passport.token()
                raw = socket.create_connection((proxy.host, proxy.port), timeout=30)
                upstream = proxy.context.wrap_socket(raw, server_hostname=proxy.host)
                upstream.sendall(f"CONNECT {self.path} HTTP/1.1\r\nHost: {self.path}\r\n"
                                 f"Proxy-Authorization: Bearer {token}\r\n\r\n".encode())
                head = b""
                while not head.endswith(b"\r\n\r\n") and len(head) < 8192 and (byte := upstream.recv(1)):
                    head += byte
            except (Denied, OSError) as error:
                return self.refuse(error)
            with upstream:
                if not head.startswith(b"HTTP/1.1 200 "):
                    return self.send_error(403, "Destination refused")
                self.send_response(200, "Connection established")
                self.end_headers()
                upstream.settimeout(None)
                try:
                    splice(self.connection, upstream)
                except OSError:
                    pass

    return Relay


def splice(client, upstream):
    while True:
        # TLS can hold decrypted bytes that select() cannot see.
        ready = [upstream] if upstream.pending() else select.select([client, upstream], [], [])[0]
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            (upstream if source is client else client).sendall(data)


class Health(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200 if self.path == "/healthz" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(address, handler):
    server = ThreadingHTTPServer(address, handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()


def execute(command, *, cwd, env, seconds, stdin="", log=None):
    """Run a command in its own process group and stop the whole group at the time limit."""
    began = time.monotonic()
    try:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True)
    except OSError as error:
        return {"code": 127, "timed_out": False, "stdout": "", "stderr": str(error), "seconds": 0}
    timed_out = False
    try:
        out, err = process.communicate(stdin, timeout=max(1, seconds))
    except subprocess.TimeoutExpired:
        timed_out = True
        stop_group(process.pid)
        out, err = process.communicate()
    stop_group(process.pid)
    if log is not None:
        log.append(out + err)
    return {"code": process.returncode, "timed_out": timed_out, "stdout": out, "stderr": err,
            "seconds": round(time.monotonic() - began, 1)}


def stop_group(group):
    try:
        os.killpg(group, signal.SIGKILL)
    except ProcessLookupError:
        pass


class Workspace:
    """The checkout the agent edits, tracked by a private Git directory the agent does not use."""

    def __init__(self, root):
        self.root = Path(root)
        self.repo, self.private, self.home = self.root / "repo", self.root / "baseline.git", self.root / "home"
        self.temp = self.root / "tmp"
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.home), "TMPDIR": str(self.temp),
                    "LANG": "C.UTF-8", "GIT_AUTHOR_NAME": "agent", "GIT_AUTHOR_EMAIL": "agent@localhost",
                    "GIT_COMMITTER_NAME": "agent", "GIT_COMMITTER_EMAIL": "agent@localhost"}

    def git(self, *args, cwd=None, binary=False):
        result = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null", *args],
                                cwd=cwd or self.repo, env=self.env, check=True, capture_output=True)
        return result.stdout if binary else result.stdout.decode().strip()

    def tracked(self, *args, **options):
        return self.git(f"--git-dir={self.private}", f"--work-tree={self.repo}", *args, **options)

    def prepare(self, source):
        for path in (self.repo, self.private, self.home, self.temp):
            shutil.rmtree(path, ignore_errors=True)
            path.mkdir(mode=0o700)
        subprocess.run(["tar", "-xzf", "-", "-C", str(self.repo)], input=source, check=True)
        self.git("init", "--quiet")
        self.git("add", "--all", "--force")
        self.git("commit", "--quiet", "--allow-empty", "--message", "Task baseline")
        self.base = self.git("rev-parse", "HEAD")
        shutil.copytree(self.repo / ".git", self.private, dirs_exist_ok=True)

    def snapshot(self):
        """Record the working tree whatever the agent did with its own Git history."""
        self.tracked("add", "--all")
        tree = self.tracked("write-tree")
        return self.tracked("commit-tree", tree, "-p", self.base, "-m", "Agent change")

    def patch(self, commit):
        return self.tracked("diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                            self.base, commit, binary=True)

    def checkout(self, commit):
        """A clean copy of the change, so caches from checks and reviews never enter the patch."""
        path = self.root / ("checkout-" + uuid4().hex[:8])
        self.git("clone", "--quiet", "--shared", "--no-checkout", str(self.private), str(path), cwd=self.root)
        self.git("checkout", "--quiet", "--detach", commit, cwd=path)
        return path


def provider_failed(report, output):
    """Tell a refused or rate-limited model call, such as a used-up plan, from a harness crash."""
    if report == "claude-json":
        try:
            return json.loads(output).get("api_error_status") is not None
        except (ValueError, AttributeError):
            return False
    return report == "codex-jsonl" and '"type":"turn.failed"' in output


def summarize(report, output, totals):
    """Read the harness's own report. An unknown format still yields its text."""
    if report == "claude-json":
        try:
            result = json.loads(output)
            usage = result.get("usage", {})
            for ours, theirs in [("input_tokens", "input_tokens"), ("output_tokens", "output_tokens"),
                                 ("cache_read_tokens", "cache_read_input_tokens"),
                                 ("cache_write_tokens", "cache_creation_input_tokens")]:
                totals[ours] = totals.get(ours, 0) + usage.get(theirs, 0)
            totals["cost_usd"] = result.get("total_cost_usd")  # Already covers the resumed session.
            return result.get("result", "")
        except (ValueError, AttributeError):
            return output[-OUTPUT_LIMIT:]
    if report == "codex-jsonl":
        text = ""
        for line in output.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            item = event.get("item", {})
            if item.get("type") == "agent_message":
                text = item.get("text", "")
            if event.get("type") == "turn.completed":  # Codex reports session totals.
                usage = event["usage"]
                cached = usage.get("cached_input_tokens", 0)
                totals.update(input_tokens=usage["input_tokens"] - cached, output_tokens=usage["output_tokens"],
                              cache_read_tokens=cached, cache_write_tokens=usage.get("cache_write_input_tokens", 0))
        return text
    return output[-OUTPUT_LIMIT:]


def run_checks(workspace, commit, commands, env):
    results = []
    for command in commands:
        path = workspace.checkout(commit)
        try:
            result = execute(["bash", "-c", command], cwd=path, env=env, seconds=CHECK_SECONDS)
        finally:
            shutil.rmtree(path, ignore_errors=True)
        results.append({"command": command, "passed": result["code"] == 0 and not result["timed_out"],
                        "seconds": result["seconds"], "output": (result["stdout"] + result["stderr"])[-OUTPUT_LIMIT:]})
    return results


def parse_findings(findings):
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    return [{"file": str(item.get("file", "")), "line": item.get("line"), "message": str(item["message"]),
             "severity": "advice" if item.get("severity") == "advice" else "blocking"} for item in findings]


def run_reviewers(workspace, commit, reviewers, env, remaining):
    results = []
    for reviewer in reviewers:
        path = workspace.checkout(commit)
        patch_file = workspace.temp / "review.patch"
        patch_file.write_bytes(workspace.patch(commit))
        try:
            result = execute(["bash", "-c", reviewer["command"]], cwd=path, seconds=min(remaining(), 900), env={
                **env, "REVIEW_BASE": workspace.base, "REVIEW_HEAD": commit, "REVIEW_PATCH": str(patch_file)})
        finally:
            shutil.rmtree(path, ignore_errors=True)
        entry = {"name": reviewer["name"], "seconds": result["seconds"], "findings": []}
        try:
            if result["code"] != 0 or result["timed_out"]:
                raise ValueError("timed out" if result["timed_out"] else f"exit {result['code']}")
            reply = json.loads(result["stdout"])
            entry["findings"] = parse_findings(reply["findings"])
            if "report" in reply:  # The tool's own output, kept as it is.
                entry["report"] = reply["report"]
            blocking = any(item["severity"] == "blocking" for item in entry["findings"])
            entry["status"] = "findings" if blocking else "passed"
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            # A reviewer that did not finish is never counted as an approval.
            entry.update(status="error", error=f"{error}: {(result['stderr'] or result['stdout'])[-1000:]}")
        results.append(entry)
    return results


def problems(checks, reviews):
    """Everything the agent must answer: failed checks first, then blocking findings."""
    found = [{"source": check["command"], "message": "This check failed:\n" + check["output"][-1500:]}
             for check in checks if not check["passed"]]
    for review in reviews:
        found += [{"source": review["name"], "message": f"{item['file']}:{item['line'] or '?'} {item['message']}"}
                  for item in review["findings"] if item["severity"] == "blocking"]
    return found


def record_verdicts(found, reply):
    """Pair each problem with the agent's answer. One it did not answer stays "unanswered"."""
    answers = {}
    for block in re.findall(r"```json\s*(\{.*?\})\s*```", reply, re.DOTALL):
        try:
            answers.update({item["finding"]: item for item in json.loads(block)["verdicts"]})
        except (ValueError, KeyError, TypeError):
            continue
    verdicts = []
    for number, problem in enumerate(found, 1):
        answer = answers.get(number, {})
        verdict = answer.get("verdict")
        verdicts.append({**problem, "verdict": verdict if verdict in ("accepted", "rejected") else "unanswered",
                         "reason": str(answer.get("reason", ""))[:1000]})
    return verdicts


def harness_environment(workspace, assignment, session, credential):
    harness = assignment["harness"]
    values = {"relay": f"http://127.0.0.1:{RELAY_PORT}", "model": harness["model"], "session": session}

    def fill(text):
        for name, value in values.items():
            text = text.replace("{" + name + "}", value)
        return text

    access = harness[assignment["auth"]]
    env = {**workspace.env, **{k: fill(v) for k, v in {**harness["env"], **access.get("env", {})}.items()}}
    files = {name: fill(text) for name, text in access.get("files", {}).items()}
    if credential is not None:
        if "credential_env" in access:
            env[access["credential_env"]] = credential
        else:
            files[access["credential_file"]] = credential
    for name, text in files.items():
        path = workspace.home / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)
    return env, [fill(part) for part in harness["command"]], [fill(part) for part in harness["resume"]]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def perform(workspace, assignment, credential):
    """Implement, check, review and revise. Any stop still returns the change made so far."""
    began = time.monotonic()
    limit = assignment["wall_seconds"]

    def remaining():
        return limit - (time.monotonic() - began)

    session = str(uuid4())
    env, command, resume = harness_environment(workspace, assignment, session, credential)
    prompt, transcript, usage, rounds = assignment["prompt"], [], {}, 0
    # Reviewers get the review model but not the harness's settings or sign-in.
    review_env = {**workspace.env, "REVIEW_MODEL_URL": f"http://127.0.0.1:{RELAY_PORT}/model/review/v1",
                  "REVIEW_MODEL": assignment["review_model"], "REVIEW_MODEL_KEY": "held-by-the-proxy"}
    first, found, verdicts, phases = None, [], [], []
    summary, reviews, reason, review = "", [], "finished", "off"

    @contextmanager
    def phase(name):
        phases.append({"phase": name, "started": utc_now()})
        try:
            yield
        finally:
            phases[-1]["ended"] = utc_now()

    while True:
        with phase("revision" if rounds else "coding"):
            result = execute(command, cwd=workspace.repo, env=env, seconds=remaining(), stdin=prompt, log=transcript)
        out_of_time = result["timed_out"] or remaining() <= 0
        stopped_during = phases[-1]["phase"] if out_of_time else None
        reply = summarize(assignment["harness"]["report"], result["stdout"], usage)
        summary = reply or summary
        if found:
            verdicts.append(record_verdicts(found, reply))
        commit = workspace.snapshot()
        first = first or commit
        with phase("checks"):  # These run even after a timeout, so an unfinished change is still measured.
            checks = run_checks(workspace, commit, assignment["checks"], workspace.env)
        if out_of_time:
            reason = "timeout"
            break
        if provider_failed(assignment["harness"]["report"], result["stdout"]):
            reason = "provider_error"
            break
        if result["code"] != 0:
            reason = "crash"
            break
        if not assignment["review_rounds"]:
            break
        last = rounds == assignment["review_rounds"]
        if last and not assignment["final_review"]:
            review = "revised"  # The findings were answered, but nobody looked at the answer.
            break
        if assignment["reviewers"] and remaining() > 0:
            with phase("review"):
                reviews = run_reviewers(workspace, commit, assignment["reviewers"], review_env, remaining)
            statuses = {entry["status"] for entry in reviews}
            review = next(status for status in ("error", "findings", "passed") if status in statuses)
        if remaining() <= 0:
            reason, stopped_during = "timeout", phases[-1]["phase"]
            break
        found = problems(checks, reviews)
        if not found or last:
            break
        rounds += 1
        command, prompt = resume, REVISE.format(problems="\n".join(
            f"{number}. [{item['source']}] {item['message']}" for number, item in enumerate(found, 1)))
    return {"stop_reason": reason, "stopped_during": stopped_during, "phases": phases,
            "patch_base64": base64.b64encode(workspace.patch(commit)).decode(),
            "first_patch_base64": base64.b64encode(workspace.patch(first)).decode(),
            "summary": summary[-OUTPUT_LIMIT:], "checks": checks, "review": review, "reviews": reviews,
            "revisions": rounds, "verdicts": verdicts, "usage": usage,
            "agent_seconds": round(time.monotonic() - began, 1),
            "transcript_tail": "\n".join(transcript)[-TRANSCRIPT_LIMIT:]}


def wait_for_credential(path, seconds=300):
    """The dispatcher writes a subscription sign-in straight into this Pod. The proxy never sees it."""
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() >= deadline:
            raise OSError("The subscription credential was not delivered")
        time.sleep(0.5)
    value = path.read_text()
    path.unlink()
    return value.strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ca", required=True, help="PEM certificates of the gateway and the proxy")
    context = ssl.create_default_context(cadata=parser.parse_args().ca)
    control = Endpoint(os.environ["PASSPORT_URL"], context)
    proxy = Endpoint(os.environ["GUARDRAIL_PROXY_URL"], context)
    passport = Passport(control, os.environ["AGENT_ASSERTION_FILE"], os.environ["AGENT_RUN_ID"])
    serve(("0.0.0.0", int(os.environ["PORT"])), Health)
    serve(("127.0.0.1", RELAY_PORT), relay_handler(proxy, passport))
    workspace = Workspace(os.environ.get("WORKSPACE", "/workspace"))
    saved = workspace.root / "result.json"

    assignment = json.loads(retry(lambda: proxy.call("GET", "/v1/assignment", passport.token()), 120))
    if not saved.exists():  # A restarted container submits the result it already has.
        try:
            source = retry(lambda: proxy.call("GET", "/v1/source", passport.token(), timeout=120), 120)
            workspace.prepare(source)
            credential = None
            if assignment["auth"] == "subscription":
                credential = wait_for_credential(workspace.root / "credential")
            result = perform(workspace, assignment, credential)
        except (OSError, subprocess.CalledProcessError, http.client.HTTPException) as error:
            result = {"stop_reason": "infrastructure", "patch_base64": "", "error": f"{type(error).__name__}: {error}"}
        partial = saved.with_suffix(".partial")
        partial.write_text(json.dumps(result))
        partial.rename(saved)
    body = saved.read_bytes()
    # The control plane keeps the digest in its audit record. The proxy holds the content for pickup.
    digest = json.dumps({"sha256": hashlib.sha256(body).hexdigest()})
    path = f"/v1/tenants/{assignment['tenant']}/agents/{assignment['key']}/result"
    retry(lambda: control.call("PUT", path, passport.assertion(), digest), 120)
    retry(lambda: proxy.call("PUT", "/v1/result", passport.token(), body, 120), 120)
    print("result submitted:", json.loads(body)["stop_reason"], flush=True)


if __name__ == "__main__":
    # The kernel ignores SIGTERM for process 1 unless it is handled, which would slow revocation.
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    try:
        main()
    except (Denied, OSError, http.client.HTTPException) as failure:
        print("worker stopped:", failure, flush=True)
    # Exiting would restart the container. The lease decides when this Pod ends.
    signal.pause()
