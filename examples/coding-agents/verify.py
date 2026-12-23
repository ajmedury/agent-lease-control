#!/usr/bin/env python3
"""Check a factory started with `factory.py up --scripted`: the workflow, subscription sign-in and lease guarantees."""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL = {"claude-code": "claude-opus-5-6", "codex": "gpt-6.1-sol"}
SCRIPT = {
    # The first change is right but undocumented. The second answers the review finding.
    "SCRIPT_FIRST": "sed -i 's|    return sum|    if not values:\\n        return 0.0\\n    return sum|' calc.py",
    "SCRIPT_REVISE": "sed -i 's|^def mean.*|&\\n"
                     "    \"\"\"The mean of the values, or 0.0 when there are none.\"\"\"|' calc.py",
}
PROMPT = "mean([]) raises ZeroDivisionError. Return 0.0 for an empty list."
CHECK = "python3 -m unittest"


def passed(text):
    print("PASS", text, flush=True)


def sample_repo(directory):
    repo = Path(directory) / "sample"
    repo.mkdir()
    for name in ("calc.py", "test_calc.py"):
        (repo / name).write_text((HERE / "demo" / name).read_text())
    identity = ["-c", "user.name=demo", "-c", "user.email=demo@localhost"]
    for command in (["init", "--quiet"], ["add", "."], [*identity, "commit", "--quiet", "-m", "Sample"],
                    ["config", "user.name", "demo"], ["config", "user.email", "demo@localhost"]):
        subprocess.run(["git", "-C", str(repo), *command], check=True)
    return repo


def verify_workflow(repo, out):
    """Both real CLIs implement, get a finding, revise and pass, each under its own lease."""
    subprocess.run([sys.executable, HERE / "factory.py", "run", "--repo", repo, "--prompt", PROMPT, "--check", CHECK,
                    "--reviewers", HERE / "reviewers.json", "--out", out / "runs", "--wall-minutes", "5"], check=True)
    records = [json.loads(path.read_text()) for path in (out / "runs").glob("*/result.json")]
    assert {record["harness"] for record in records} == set(MODEL), records
    for record in records:
        folder = out / "runs" / record["key"]
        assert record["stop_reason"] == "finished" and record["review"] == "passed", record
        assert record["revisions"] == 1 and all(check["passed"] for check in record["checks"]), record
        assert record["usage"]["input_tokens"] > 0, record
        assert [item["phase"] for item in record["phases"]] == [
            "coding", "checks", "review", "revision", "checks", "review"], record["phases"]
        assert [item["verdict"] for item in record["verdicts"][0]] == ["accepted"], record["verdicts"]
        assert "when there are none" not in (folder / "first.patch").read_text()
        assert "when there are none" in (folder / "change.patch").read_text()
        changed = subprocess.run(["git", "-C", repo, "diff", "--name-only", "HEAD", record["branch"]],
                                 check=True, capture_output=True, text=True).stdout.split()
        assert changed == ["calc.py"], changed
        passed(f"{record['harness']} implemented, was sent back once by Open Code Review, and passed")
    assert not subprocess.run(["git", "-C", repo, "status", "--porcelain"], capture_output=True).stdout
    assert len((out / "runs" / "scoresheet.csv").read_text().splitlines()) == 1 + len(MODEL)
    passed("changes landed on new branches, the checkout is untouched, and the scoresheet has one row per agent")


def fake_token(**claims):
    """An unsigned token with the shape Codex reads its account from."""
    parts = [{"alg": "none"}, {"exp": int(time.time()) + 86400, **claims}]
    return ".".join([*(base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=") for part in parts), "x"])


def verify_subscription(repo, out):
    """Run both CLIs on their own sign-in through the tunnel. The sign-ins are stand-ins, and so is the model."""
    import cluster
    import factory

    definitions, base = cluster.harnesses(), factory.git(repo, "rev-parse", "HEAD")
    key = (cluster.STATE / "provider-key").read_text()
    for name, item in definitions.items():
        item["model"] = MODEL[name]
        # Only this check has to trust the stand-in's certificate.
        access = item["subscription"]
        access["files"] = {**access.get("files", {}),
                           "stand-in.crt": (cluster.STATE / f"{cluster.PROVIDER}.crt").read_text()}
        access["env"] |= dict.fromkeys(("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"), "/workspace/home/stand-in.crt")
    # The stand-in model cannot read compressed requests.
    definitions["codex"]["subscription"]["files"][".codex/config.toml"] += (
        "\n[features]\nenable_request_compression = false\n")
    os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = key
    factory.SIGN_IN = out / "sign-in"
    (factory.SIGN_IN / "codex").mkdir(parents=True)
    account = {"https://api.openai.com/auth": {"chatgpt_account_id": "stand-in", "chatgpt_plan_type": "plus"}}
    (factory.SIGN_IN / "codex/auth.json").write_text(json.dumps({
        "auth_mode": "chatgpt", "OPENAI_API_KEY": None,
        "last_refresh": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tokens": {"id_token": fake_token(email="demo@localhost", **account), "access_token": key,
                   "refresh_token": "stand-in-refresh-token", "account_id": "stand-in"}}))
    task = {"id": "subscription", "slug": "subscription", "prompt": PROMPT, "checks": [CHECK]}
    options = {"reviewers": [], "review_rounds": 0, "final_review": True, "review_model": "",
               "wall_seconds": 120, "out": out / "plans"}
    leaky = {**definitions["claude-code"], "report": "text", "command": ["sh", "-c", "echo $CLAUDE_CODE_OAUTH_TOKEN"]}
    source = factory.export_source(repo, base)
    with factory.connected() as control, ThreadPoolExecutor() as pool:
        def start(name, harness):
            return pool.submit(factory.dispatch, control, name, harness, "subscription", task, repo, base, source,
                               options)

        jobs, leak = {name: start(name, item) for name, item in definitions.items()}, start("claude-code", leaky)
        for name, job in jobs.items():
            record = job.result()
            transcript = (out / "plans" / record["key"] / "transcript.txt").read_text()
            assert record["stop_reason"] == "finished" and record["checks"][0]["passed"], (record, transcript[-3000:])
            opened = kube_logs(cluster).count(f"tunnel_open run={record['key']}")
            assert opened, "The harness did not use the tunnel"
            passed(f"{name} ran on its own (stand-in) sign-in, through the leased tunnel")
        try:
            leak.result()
            raise AssertionError("A result that contained the sign-in was kept")
        except RuntimeError as error:
            assert "discarded" in str(error), error
        passed("a result that contains the sign-in is discarded")


def kube_logs(cluster):
    return cluster.kube("logs", f"deployment/{cluster.PROXY}")


PROBE = r"""
import json, os, socket, sys, urllib.request, urllib.error
def model(name):
    body = json.dumps({"model": name, "max_tokens": 1, "messages": [{"role": "user", "content": "x"}]}).encode()
    request = urllib.request.Request("http://127.0.0.1:8081/model/anthropic/v1/messages", body,
                                     {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return reply.status
    except urllib.error.HTTPError as error:
        return error.code
def reach(host, port):
    try:
        socket.create_connection((host, port), 4).close()
        return True
    except OSError:
        return False
token = json.load(urllib.request.urlopen(urllib.request.Request(
    os.environ["PASSPORT_URL"] + "/v1/passports/exchange", json.dumps({"run_id": os.environ["AGENT_RUN_ID"]}).encode(),
    {"Content-Type": "application/json", "Authorization": "Bearer " + open(os.environ["AGENT_ASSERTION_FILE"]).read()}),
    context=__import__("ssl").create_default_context(cadata=sys.argv[1])))["access_token"]
print(json.dumps({"allowed": model("claude-opus-5-6"), "other_model": model("claude-haiku-5-5"),
    "provider": reach(sys.argv[2], 8443), "internet": reach("1.1.1.1", 443), "env": dict(os.environ), "token": token}))
"""


def idle_harness():
    from cluster import harnesses

    return {**harnesses()["claude-code"], "model": MODEL["claude-code"], "command": ["sleep", "600"], "report": "text"}


def verify_guarantees(repo):
    """Probe a leased Pod from inside, then take its passport out and show that revocation ends it."""
    import httpx

    from cluster import NAMESPACE, PROVIDER, PROXY, STATE, kube
    from factory import connected, export_source

    key = f"verify-lease-{int(time.time())}"
    assignment = {"harness": idle_harness(), "auth": "api_key", "prompt": "idle", "checks": [], "reviewers": [],
                  "review_rounds": 0, "final_review": True, "review_model": "", "wall_seconds": 600}
    with connected() as factory:
        factory.assign(key, assignment, export_source(repo, "HEAD"))
        lease = factory.reserve(key, "claude-code", 1200)
        pod = "acp-" + lease["id"]
        try:
            trusted = (STATE / "tls.crt").read_text()
            for _ in range(60):
                try:
                    seen = json.loads(kube("exec", pod, "-c", "agent", "--", "python3", "-c", PROBE, trusted,
                                           f"{PROVIDER}.{NAMESPACE}.svc").splitlines()[-1])
                    if seen["allowed"] == 200:
                        break
                except (subprocess.CalledProcessError, IndexError):
                    pass
                time.sleep(1)
            else:
                raise AssertionError("The leased Pod never made a model call")
            assert seen["other_model"] == 403, seen["other_model"]
            passed("the Pod can call its pinned model and no other")
            assert not seen["provider"] and not seen["internet"]
            passed("the Pod cannot reach the model provider or the internet directly")
            provider_key = (STATE / "provider-key").read_text()
            manifest = kube("get", "pod/" + pod, "-o", "json")
            assert provider_key not in json.dumps(seen["env"]) and provider_key not in manifest
            passed("the provider key is absent from the Pod")

            address = factory.addresses["proxy"]()
            with httpx.Client(base_url=address, verify=factory.tls["proxy"], trust_env=False, timeout=30,
                              headers={"Authorization": "Bearer " + seen["token"]}) as client:
                body = {"model": MODEL["claude-code"], "max_tokens": 1, "messages": [{"role": "user", "content": "HOLD"}]}
                with client.stream("POST", "/model/anthropic/v1/messages", json=body) as stream:
                    assert stream.status_code == 200
                    chunks = stream.iter_raw()
                    next(chunks)
                    factory.revoke(key)
                    began = time.monotonic()
                    try:
                        list(chunks)
                        raise AssertionError("An open response completed normally after revocation")
                    except httpx.RemoteProtocolError:
                        pass
                    elapsed = time.monotonic() - began
                    assert elapsed < 10, elapsed
                passed(f"revoking the lease cut an open model response after {elapsed:.1f}s")
                assert client.post("/model/anthropic/v1/messages", json=body).status_code == 403
                passed("the Pod's unexpired passport is refused after revocation")
        finally:
            factory.revoke(key)
            factory.call("proxy", "DELETE", f"/dispatch/{key}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", choices=["workflow", "subscription", "guarantees"])
    only = parser.parse_args().only
    with tempfile.TemporaryDirectory() as directory:
        repo = sample_repo(directory)
        checks = {"workflow": lambda: verify_workflow(repo, Path(directory)),
                  "subscription": lambda: verify_subscription(repo, Path(directory)),
                  "guarantees": lambda: verify_guarantees(repo)}
        for name in [only] if only else checks:
            checks[name]()


if __name__ == "__main__":
    main()
