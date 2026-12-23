#!/usr/bin/env python3
"""Start leased coding agents on a task and collect their changes."""

import argparse
import base64
import csv
import fcntl
import io
import json
import os
import re
import secrets
import signal
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, nullcontext
from pathlib import Path

import httpx

import cluster
from cluster import PROXY, SANDBOX, STATE, TENANT, kube

PROMPT = """{task}

Work in the current directory, which is a checkout of the repository.
- Read the code involved before you change anything.
- Keep the change scoped to the task. No drive-by refactors.
- Run the repository's tests. Never skip or disable one.
- There is no network access, so use only what is already installed.
- Leave your changes in the working tree. Somebody else reviews and merges them.
Finish with a short summary of the change and the commands you ran.
"""
# Startup, final checks and pickup happen outside the agent's own time limit.
LEASE_MARGIN_SECONDS = 1800
MOST_RESTARTS = 3
SIGN_IN = STATE / "sign-in"
SCORESHEET = ("task_id lane vendor config run_id pr_url tests_pass(0/1) merged_without_rework(0/1) "
              "code_quality_score(0-1) human_messages human_minutes wall_minutes agent_hours inference_usd "
              "platform_usd total_usd governance_notes notes").split()
print_lock = threading.Lock()


def say(key, text):
    with print_lock:
        print(f"[{key}] {text}", flush=True)


def git(repo, *args, env=None, data=None):
    result = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True,
                            env={**os.environ, **(env or {})})
    if result.returncode:
        raise RuntimeError(f"git {args[0]} failed: {result.stderr.decode().strip()}")
    return result.stdout.decode().strip()


def export_source(repo, commit):
    """Pack the exact tree of a commit. Uncommitted files, history and remotes stay behind."""
    with tempfile.TemporaryDirectory() as temporary:
        tree = Path(temporary) / "tree"
        tree.mkdir()
        index = {"GIT_INDEX_FILE": str(Path(temporary) / "index")}
        git(repo, "read-tree", commit, env=index)
        git(repo, "checkout-index", "--all", f"--prefix={tree}/", env=index)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path in sorted(tree.iterdir()):
                archive.add(path, arcname=path.name)
        return buffer.getvalue()


def create_branch(repo, base, patch, name, message):
    """Commit the patch on a new branch without touching the caller's checkout or index."""
    with tempfile.TemporaryDirectory() as temporary:
        index = {"GIT_INDEX_FILE": str(Path(temporary) / "index")}
        git(repo, "read-tree", base, env=index)
        git(repo, "apply", "--cached", "--whitespace=nowarn", "-", env=index, data=patch)
        tree = git(repo, "write-tree", env=index)
    git(repo, "branch", name, git(repo, "commit-tree", tree, "-p", base, "-m", message))


class Subscription:
    """A sign-in made with the vendor's own CLI, copied straight into one Pod at a time."""

    def __init__(self, name, access):
        self.name, self.access = name, access
        if variable := access.get("credential_env"):
            self.path, self.value = None, os.environ.get(variable, "")
            hint = f"Run `claude setup-token` and set {variable}."
        else:
            relative = Path(access["credential_file"])
            self.path = SIGN_IN / name / relative.name
            self.value = self.path.read_text() if self.path.exists() else ""
            hint = (f"Run `mkdir -p {self.path.parent} && {relative.parent.name.strip('.').upper()}_HOME="
                    f"{self.path.parent} codex login -c cli_auth_credentials_store='\"file\"'`.")
        if not self.value:
            raise SystemExit(f"No subscription sign-in for {name}. {hint}")

    @contextmanager
    def exclusive(self):
        """A sign-in file that refreshes itself is valid for one run at a time."""
        if self.path is None:
            yield
            return
        with self.path.with_suffix(".lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.value = self.path.read_text()
            yield

    def deliver(self, pod):
        deadline = time.monotonic() + 240
        while True:
            try:
                kube("wait", "--for=create", "--timeout=60s", "pod/" + pod)
                kube("wait", "--for=condition=Ready", "--timeout=120s", "pod/" + pod)
                return kube("exec", "-i", pod, "-c", "agent", "--", "sh", "-c",
                            "umask 077; cat > /workspace/.credential && mv /workspace/.credential /workspace/credential",
                            payload=self.value)
            except subprocess.CalledProcessError:
                if time.monotonic() > deadline:
                    raise RuntimeError("The Pod never became ready for the sign-in") from None
                time.sleep(2)

    def keep_refreshed(self, pod):
        if self.path is None:
            return
        try:
            value = kube("exec", pod, "-c", "agent", "--", "cat", f"/workspace/home/{self.access['credential_file']}")
            json.loads(value)
        except (subprocess.CalledProcessError, ValueError):
            print(f"Could not read back the {self.name} sign-in. Sign in again if the next run is refused.")
            return
        self.value += value
        partial = self.path.with_suffix(".partial")
        partial.touch(mode=0o600)
        partial.write_text(value)
        partial.replace(self.path)

    def leaked(self, text):
        values = [self.value] if self.path is None else re.findall(r'"([^"\s]{20,})"', self.value)
        return any(value in text for value in values)


def restarts(pod):
    count = kube("get", "pod/" + pod, "--ignore-not-found", "-o", "jsonpath={.status.containerStatuses[0].restartCount}")
    return int(count or 0)


def last_words(pod):
    try:
        return kube("logs", pod, "-c", "agent", "--previous", "--tail=3")[-500:]
    except subprocess.CalledProcessError:
        return "no log"


class Factory:
    def __init__(self, gateway, proxy):
        self.addresses = {"gateway": gateway, "proxy": proxy}
        self.tls = {"gateway": ssl.create_default_context(cafile=str(STATE / "tls.crt")),
                    "proxy": ssl.create_default_context(cafile=str(STATE / f"{PROXY}.crt"))}
        self.tokens = {"gateway": (STATE / "manager").read_text(), "proxy": (STATE / "dispatch").read_text()}
        self.lock = threading.Lock()
        self.stopping = threading.Event()

    def call(self, target, method, path, **options):
        """Every call here is idempotent, so a dropped port-forward is safe to retry."""
        for attempt in range(5):
            try:
                with self.lock:
                    address = self.addresses[target]()
                with httpx.Client(base_url=address, verify=self.tls[target], trust_env=False, timeout=120) as client:
                    response = client.request(method, path, headers={
                        "Authorization": "Bearer " + self.tokens[target]}, **options)
                if response.status_code < 500:
                    return response
                problem = f"HTTP {response.status_code}"
            except (httpx.TransportError, OSError) as error:
                problem = str(error)
            time.sleep(attempt + 1)
        raise RuntimeError(f"{method} {path} failed: {problem}")

    def expect(self, *args, **options):
        response = self.call(*args, **options)
        if response.status_code >= 300:
            raise RuntimeError(f"{args[1]} {args[2]} returned HTTP {response.status_code}: {response.text[:300]}")
        return response

    def lease(self, key):
        return f"/v1/tenants/{TENANT}/agents/{key}"

    def assign(self, key, assignment, source):
        self.expect("proxy", "PUT", f"/dispatch/{key}", json=assignment)
        self.expect("proxy", "PUT", f"/dispatch/{key}/source", content=source)

    def reserve(self, key, profile, seconds):
        return self.expect("gateway", "PUT", self.lease(key), json={
            "ttl_seconds": seconds, "guardrail_proxy_key": "reserved", "sandbox_policy": SANDBOX,
            "runtime_profile": profile}).json()

    def revoke(self, key):
        self.expect("gateway", "DELETE", self.lease(key))

    def wait(self, key, pod):
        status, polls = None, 0
        while not self.stopping.is_set():
            response = self.expect("proxy", "GET", f"/dispatch/{key}/result")
            if response.status_code == 200:
                return response.json()
            if polls % 5 == 0:
                current = self.expect("gateway", "GET", self.lease(key)).json()["status"]
                if current != status:
                    status = current
                    say(key, f"lease {status}")
                if status in ("expired", "terminating", "terminated"):
                    return {"stop_reason": "lease_ended", "patch_base64": ""}
                if restarts(pod) >= MOST_RESTARTS:
                    return {"stop_reason": "infrastructure", "patch_base64": "",
                            "error": "The agent's container keeps restarting: " + last_words(pod)}
            polls += 1
            self.stopping.wait(2)
        raise RuntimeError("Interrupted, so its lease was revoked")


@contextmanager
def connected():
    if not (STATE / "manager").exists():
        raise SystemExit("The factory is not running. Start it with `factory.py up`.")
    with cluster.forward("acp-fastapi-gateway", 8443) as gateway, cluster.forward(PROXY, 8080) as proxy:
        yield Factory(gateway, proxy)


def load_task(args):
    task = json.loads(Path(args.task).read_text()) if args.task else {}
    if args.prompt:
        task["prompt"] = args.prompt
    if not task.get("prompt", "").strip():
        raise SystemExit("Give the task with --prompt or --task FILE.")
    unknown = set(task) - {"id", "lane", "prompt", "base", "checks"}
    if unknown:
        raise SystemExit("Unknown task fields: " + ", ".join(sorted(unknown)))
    task["checks"] = task.get("checks", []) + args.check
    slug = re.sub(r"[^a-z0-9]+", "-", str(task.get("id") or " ".join(task["prompt"].split()[:5])).lower())
    return {**task, "id": task.get("id") or slug.strip("-")[:30], "slug": slug.strip("-")[:30].strip("-") or "task"}


def dispatch(factory, name, harness, auth, task, repo, base, source, options):
    """Run one harness on the task under its own lease and store what it produced."""
    key = f"{task['slug']}-{name}-{secrets.token_hex(3)}"
    subscription = Subscription(name, harness["subscription"]) if auth == "subscription" else None
    assignment = {"harness": harness, "auth": auth, "prompt": PROMPT.format(task=task["prompt"]),
                  "checks": task["checks"], "reviewers": options["reviewers"],
                  "review_rounds": options["review_rounds"], "final_review": options["final_review"],
                  "review_model": options["review_model"],
                  "wall_seconds": options["wall_seconds"]}
    with subscription.exclusive() if subscription else nullcontext():
        began, lease = time.monotonic(), None
        try:
            factory.assign(key, assignment, source)
            lease = factory.reserve(key, name, options["wall_seconds"] + LEASE_MARGIN_SECONDS)
            say(key, f"leased until {lease['expires_at']}")
            if subscription:
                subscription.deliver("acp-" + lease["id"])
            result = factory.wait(key, "acp-" + lease["id"])
        finally:
            if lease:
                if subscription:
                    subscription.keep_refreshed("acp-" + lease["id"])
                factory.revoke(key)
            factory.call("proxy", "DELETE", f"/dispatch/{key}")
    seconds = time.monotonic() - began
    patch, first = (base64.b64decode(result.pop(field, "")) for field in ("patch_base64", "first_patch_base64"))
    if subscription and any(map(subscription.leaked, (json.dumps(result), patch.decode(errors="replace"),
                                                      first.decode(errors="replace")))):
        raise RuntimeError("The result contained your subscription sign-in, so it was discarded. Sign out and in again.")
    return store(key, name, harness, auth, task, repo, base, result, patch, first, lease, seconds, options["out"])


def store(key, name, harness, auth, task, repo, base, result, patch, first, lease, seconds, out):
    folder = out / key
    folder.mkdir(parents=True)
    (folder / "transcript.txt").write_text(result.pop("transcript_tail", ""))
    (folder / "change.patch").write_bytes(patch)
    # What the agent had before any self-review, so both versions can be graded.
    (folder / "first.patch").write_bytes(first)
    record = {"key": key, "run_id": lease["id"], "task_id": task["id"], "harness": name, "model": harness["model"],
              "auth": auth, "base": base, "lease_seconds": round(seconds, 1), "branch": None, **result}
    if patch:
        branch = f"factory/{key}"
        create_branch(repo, base, patch, branch, f"{task['id']}: change by {name}\n\n{result.get('summary', '')}")
        record["branch"] = branch
    (folder / "result.json").write_text(json.dumps(record, indent=2) + "\n")
    checks = result.get("checks", [])
    usage = result.get("usage", {})
    notes = [f"stop={result['stop_reason']}", f"review={result.get('review', 'off')}",
             f"revisions={result.get('revisions', 0)}", f"auth={auth}",
             *(f"{field}={value}" for field, value in usage.items() if field != "cost_usd")]
    row = {"task_id": task["id"], "lane": task.get("lane", ""), "vendor": "in-house",
           "config": f"{name}/{harness['model']}", "run_id": lease["id"], "human_messages": 0,
           "tests_pass(0/1)": int(all(check["passed"] for check in checks)) if checks else "",
           "wall_minutes": round(seconds / 60, 1), "agent_hours": round(seconds / 3600, 3),
           "inference_usd": "" if usage.get("cost_usd") is None else round(usage["cost_usd"], 4),
           "notes": " ".join(notes)}
    with (out / "scoresheet.csv").open("a+", newline="") as sheet:
        fcntl.flock(sheet, fcntl.LOCK_EX)
        writer = csv.DictWriter(sheet, SCORESHEET)
        if sheet.tell() == 0:
            writer.writeheader()
        writer.writerow(row)
    say(key, f"{result['stop_reason']}; checks {sum(c['passed'] for c in checks)}/{len(checks)}; "
             f"review {result.get('review', 'off')}; branch {record['branch'] or 'none'}"
             + (f"; {result['error']}" if "error" in result else ""))
    return record


def run(args):
    definitions = cluster.harnesses()
    names = args.harness.split(",") if args.harness else list(definitions)
    auth = dict.fromkeys(names, "api_key")
    for item in args.auth:
        name, _, mode = item.partition("=")
        if name not in auth or mode not in ("api_key", "subscription"):
            raise SystemExit("Use --auth HARNESS=api_key or --auth HARNESS=subscription.")
        auth[name] = mode
    if unknown := set(names) - set(definitions):
        raise SystemExit("Unknown harness: " + ", ".join(sorted(unknown)))
    models = dict(item.partition("=")[::2] for item in args.model)
    for name in names:
        model = models.pop(name, definitions[name]["models"][0])
        if model not in definitions[name]["models"]:
            raise SystemExit(f"{model} is not listed for {name} in harnesses.json.")
        definitions[name]["model"] = model
    if models:
        raise SystemExit("Use --model HARNESS=MODEL with a harness in this run.")
    task, repo = load_task(args), Path(args.repo).resolve()
    base = git(repo, "rev-parse", f"{args.base or task.get('base', 'HEAD')}^{{commit}}")
    options = {"reviewers": json.loads(Path(args.reviewers).read_text()) if args.reviewers else [],
               "review_model": (cluster.review_model() or {}).get("model", ""),
               "review_rounds": args.review_rounds, "final_review": args.final_review,
               "wall_seconds": args.wall_minutes * 60,
               "out": Path(args.out).resolve()}
    source, failed = export_source(repo, base), False
    with connected() as factory, ThreadPoolExecutor(len(names)) as pool:
        jobs = {name: pool.submit(dispatch, factory, name, definitions[name], auth[name], task, repo, base, source,
                                  options) for name in names}
        for name, job in jobs.items():
            try:
                while not job.done():
                    try:
                        wait([job])
                    except KeyboardInterrupt:
                        print("Stopping. Leases are being revoked.", flush=True)
                        factory.stopping.set()
                failed |= job.result()["stop_reason"] != "finished"
            except (RuntimeError, SystemExit, subprocess.CalledProcessError) as error:
                failed = True
                say(name, f"failed: {error}")
    print(f"Results are in {options['out']}")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("up", help="create the cluster and build the images")
    start.add_argument("--scripted", action="store_true", help="use the scripted model instead of real providers")
    commands.add_parser("down", help="delete the cluster and its credentials")
    work = commands.add_parser("run", help="give one task to one or more agents")
    work.add_argument("--repo", default=".", help="local Git repository")
    work.add_argument("--base", help="commit to start from (default: the task's base, or HEAD)")
    work.add_argument("--task", help="JSON file with id, lane, prompt, base and checks")
    work.add_argument("--prompt", help="task text")
    work.add_argument("--check", action="append", default=[], help="command that must pass; repeatable")
    work.add_argument("--harness", help="comma-separated names from harnesses.json (default: all)")
    work.add_argument("--auth", action="append", default=[], metavar="HARNESS=MODE", help="api_key or subscription")
    work.add_argument("--model", action="append", default=[], metavar="HARNESS=MODEL",
                      help="a model listed in harnesses.json (default: the first)")
    work.add_argument("--reviewers", help="JSON list of self-review commands")
    work.add_argument("--review-rounds", type=int, default=3, choices=range(0, 11), metavar="N",
                      help="most revisions after failed checks or findings; 0 turns self-review off")
    work.add_argument("--no-final-review", dest="final_review", action="store_false",
                      help="do not review again after the last allowed revision")
    work.add_argument("--wall-minutes", type=int, default=45, choices=range(1, 721), metavar="MIN")
    work.add_argument("--out", default=str(STATE / "runs"))
    args = parser.parse_args()
    if args.command == "run":
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        return run(args)
    cluster.require_tools()
    cluster.up(args.scripted) if args.command == "up" else cluster.down()
    return 0


if __name__ == "__main__":
    sys.exit(main())
