"""Combined fresh-start HUD lane. All workload requests cross the actual gateway and TLS broker."""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import time
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from config import DOMAIN, PROFILE, SANDBOX, TENANT
from hud_cluster import (
    ALIAS,
    BROKER,
    DENIED,
    TIMEOUT,
    KEY,
    PROVIDER,
    QUERY,
    ROOT,
    configure as configure,
    profile as profile,
)
from smoke import decode, wait_for

FINDING = json.loads((ROOT / "test/meeting-hud/finding.json").read_text())
SEARCH = {"query_id": QUERY, "max_results": 3}
TRACE = re.compile(r"mode=lifecycle-chat operation=(chat|web_search) request_id=([0-9a-f]{32}) status=(\d{3})$")
CORRELATION = ("session_epoch", "work_id", "attempt", "topic_revision", "evidence_revision")


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def envelope(key, attempt, search=None, expired=False):
    start = int(time.time() * 1000) / 1000 - (10 if expired else 0.020)
    packet = {
        "schema": "meeting-hud.investigation.v1",
        "synthetic": True,
        "session_epoch": "fresh-hud",
        "work_id": "friday-" + uuid4().hex,
        "attempt": attempt,
        "topic_revision": 2,
        "evidence_revision": 3,
        "topic": "What is Friday's deliverable?",
        "excerpts": FINDING["citations"],
        "issued_at": stamp(start),
        "deadline_at": stamp(start + 8),
    }
    if search is not None:
        packet["public_search"] = search
    encoded = base64.urlsafe_b64encode(json.dumps(packet).encode()).rstrip(b"=")
    signature = hmac.new(key, packet["schema"].encode() + b":" + encoded, hashlib.sha256).hexdigest()
    return packet, {"packet": encoded.decode(), "signature": signature}


def admitted(packet, result, now, revisions, *, cancelled=False, displayed=False):
    deadline = datetime.fromisoformat(packet["deadline_at"].replace("Z", "+00:00")).timestamp()
    return (
        result["disposition"] == "finding"
        and now < deadline
        and not cancelled
        and not displayed
        and all(result[name] == packet[name] for name in CORRELATION)
        and all(revisions.get(item["segment_id"]) == item["revision"] for item in result["citations"])
    )


def verify(directory, kube, port_forward, diagnose, *, bedrock=None):
    tls = ssl.create_default_context(cafile=str(directory / "tls.crt"))
    manager = (directory / "manager").read_text()
    key = (directory / "hud-signing").read_bytes()
    root = f"https://127.0.0.1:{os.environ.get('PILOT_FIXTURE_PORT', '18443')}"
    path = f"/v1/tenants/{TENANT}/agents/{KEY}"
    public = serialization.load_pem_private_key((directory / "signing.key").read_bytes(), None).public_key()
    with httpx.Client(
        base_url=root, verify=tls, headers={"Authorization": "Bearer " + manager}, trust_env=False, timeout=12
    ) as api:
        wait_for(lambda: api.get(path).status_code == 404)
        created = api.put(
            path,
            json={
                "ttl_seconds": 1500,
                "guardrail_proxy_key": "reserved",
                "sandbox_policy": SANDBOX,
                "runtime_profile": PROFILE,
            },
        )
        assert created.status_code == 201, created.status_code
        run = created.json()["id"]
        pod = "acp-" + run
        route_host = {"Host": run + "." + DOMAIN}

        def ready():
            reply = api.get(path)
            return reply.status_code == 200 and reply.json()["status"] == "ready"

        def identity():
            spec = json.loads(kube("get", "pod/" + pod, "-o", "json"))
            assert spec["spec"]["containers"][0]["image"] == os.environ["PILOT_HUD_RUNTIME_IMAGE"]
            assert spec["spec"]["automountServiceAccountToken"] is False
            assert any(
                m["mountPath"] == "/run/agent-passport" and m["readOnly"]
                for m in spec["spec"]["containers"][0]["volumeMounts"]
            )
            token = kube("exec", pod, "-c", "agent", "--", "cat", "/run/agent-passport/passport")
            head, body, sig = token.split(".")
            public.verify(decode(sig), (head + "." + body).encode(), padding.PKCS1v15(), hashes.SHA256())
            claims = json.loads(decode(body))
            assert json.loads(decode(head))["typ"] == "agent-passport+jwt"
            assert claims["pod_uid"] == spec["metadata"]["uid"] and claims["run_id"] == run
            assert claims["iat"] <= time.time() < claims["exp"]
            return token, claims

        def logs(name):
            return kube("logs", "pod/" + name, *(["-c", "agent"] if name == pod else [])).splitlines()

        def decisions():
            return [m.groups() for line in logs(BROKER) if (m := TRACE.search(line))]

        def attempts():
            dispatched = [line.split()[1] for line in logs(BROKER) if line.startswith("chat_dispatch_attempt ")]
            received = [line.split()[1] for line in logs(PROVIDER) if line.startswith("dispatch_attempt ")]
            assert received == dispatched
            return dispatched

        def counts():
            return (
                sum(op == "web_search" for op, _, _ in decisions()),
                sum(
                    map(
                        int,
                        kube(
                            "exec", BROKER, "--", "cat", "/tmp/search-count", "/tmp/search-timeouts"
                        ).splitlines(),
                    )
                ),
                len(attempts()),
            )

        def delta(before, expected):
            actual = tuple(new - old for old, new in zip(before, counts()))
            assert actual == expected, (
                f"search POST/adapter entry/model attempt delta {actual}, expected {expected}"
            )
            return f"search POSTs={actual[0]}, adapter entries={actual[1]}, model attempts={actual[2]}"

        def deliver(packet, signed_bytes):
            response = api.post(
                "/v1/investigations",
                headers={**route_host, "Content-Type": "application/json"},
                content=signed_bytes,
            )
            received = time.time()
            return packet, response, received

        def prepare(attempt, search=None, expired=False):
            packet, signed = envelope(key, attempt, search, expired)
            return packet, json.dumps(signed, separators=(",", ":")).encode()

        def send(attempt, *, search=None, expired=False):
            return deliver(*prepare(attempt, search, expired))

        def validate_result(packet, res):
            if res.status_code != 200:
                try:
                    code = res.json().get("error", res.json().get("code"))
                except (ValueError, AttributeError):
                    code = None
                safe_codes = {
                    "invalid_request",
                    "broker_denied",
                    "broker_timeout",
                    "invalid_finding",
                    "broker_unavailable",
                    "passport_unavailable",
                    "gesture_deadline",
                    "broker_failed",
                    "not_found",
                    "upstream_unavailable",
                    "upstream_timeout",
                    "unavailable",
                }
                raise AssertionError(
                    f"assignment HTTP {res.status_code} ({code if code in safe_codes else 'unknown'})"
                )
            result = res.json()
            assert result.get("disposition") == "finding" and result.get("citations") == FINDING["citations"]
            assert all(packet[k] == result[k] for k in CORRELATION)
            return result

        def finding(attempt, search=None):
            before = counts()
            packet, res, observed = send(attempt, search=search)
            result = validate_result(packet, res)
            delta(before, (1, 1, 1) if search else (0, 0, 1))
            trace = attempts()[-1]
            assert ("chat", trace, "200") in decisions()
            assert any(
                f"work_id={packet['work_id']} " in line and f"broker_request_id={trace}" in line
                for line in logs(pod)
            )
            return packet, result, observed

        def model_with_mounted_passport(attempt, search=None):
            before = identity()
            finding(attempt, search)
            after = identity()
            records = [line.split() for line in logs(BROKER) if line.startswith("chat_dispatch_attempt ")]
            _, trace, issuance = records[-1]
            assert trace == attempts()[-1]
            for token, claims in (before, after):
                if hashlib.sha256(claims["jti"].encode()).hexdigest() == issuance:
                    return token, claims
            raise AssertionError("provider dispatch did not use a witnessed Pod-mounted passport")

        def search_failure(name, attempt, expected, statuses, *, search=SEARCH, expired=False, broker_status=None):
            before = counts()
            old = set(decisions())
            began = time.monotonic()
            packet, reply, _ = send(attempt, search=search, expired=expired)
            duration = time.monotonic() - began
            assert reply.status_code in statuses, f"{name} HTTP {reply.status_code}"
            if name == "ambiguous timeout":
                # Runtime can stop waiting before the broker finishes reporting its own timeout.
                result = reply.json()
                error = result.get("error")
                assert error == "broker_timeout" and all(packet[k] == result.get(k) for k in CORRELATION), (
                    f"ambiguous timeout returned a different outcome after {duration:.3f}s "
                    f"(Runtime gesture_deadline={error == 'gesture_deadline'})"
                )
                wait_for(lambda: len(set(decisions()) - old) == 1, 8)
            if broker_status:
                new = set(decisions()) - old
                assert len(new) == 1
                op, trace, status = new.pop()
                assert op == "web_search" and status == broker_status
                if broker_status == "403":
                    assert any(f"search_request_id={trace} " in line for line in logs(pod))
            broker_result = f", broker HTTP {broker_status}" if broker_status else ""
            print(
                f"PASS {name}: assignment HTTP {reply.status_code}{broker_result}; {delta(before, expected)}",
                flush=True,
            )

        def direct_tests(client, token, claims, label):
            before = counts()
            for operation, endpoint, payload in [
                (
                    "chat",
                    f"/model/{ALIAS}/chat/completions",
                    {"messages": [{"role": "user", "content": "synthetic"}]},
                ),
                ("web_search", "/tools/web-search/v1", SEARCH),
            ]:
                res = client.post(
                    endpoint,
                    json=payload,
                    headers={
                        "Authorization": "Bearer " + token,
                        "X-Broker-Deadline-Ms": str(int(time.time() * 1000) + 7900),
                    },
                )
                trace = res.headers.get("X-Request-ID")
                assert res.status_code == 403 and claims["exp"] > time.time(), (
                    f"{label} {operation} HTTP {res.status_code}"
                )
                assert (operation, trace, "403") in decisions()
            print(
                f"PASS {label}: two expected correlated unexpired-passport 403s, counters {delta(before, (1, 0, 0))}",
                flush=True,
            )

        wait_for(ready, 150)
        first_token, first = identity()
        if bedrock:
            from live_bedrock import verify_once
            verify_once(bedrock, directory, api, path, pod, kube, port_forward, identity, send, diagnose, first_token, first)
            return
        try:
            packet, result, arrived = finding(1)
        except Exception as exc:
            diagnose(
                pod,
                str(exc)
                if isinstance(exc, AssertionError) and str(exc).startswith("assignment HTTP ")
                else type(exc).__name__,
            )
            raise AssertionError("first authenticated HUD assignment failed on its only attempt") from None
        print("Real Runtime and TLS Guardrail Proxy first assignment passed on one attempt", flush=True)
        revisions = {"seg-41": 1, "seg-42": 3, "seg-99": 1}
        assert admitted(packet, result, arrived, revisions)
        print("HUD on-time display=True; provider attempts +1", flush=True)
        for attempt, name, changes, cancelled, expected in [
            (2, "relevant correction", {"seg-42": 4}, False, False),
            (3, "unrelated edit", {"seg-99": 2}, False, True),
            (4, "expiry", {}, False, False),
        ]:
            packet, result, observed = finding(attempt)
            if name == "expiry":
                boundary = datetime.fromisoformat(packet["deadline_at"].replace("Z", "+00:00")).timestamp()
                time.sleep(max(0, boundary - time.time()))
                observed = time.time()
            display = admitted(packet, result, observed, {**revisions, **changes}, cancelled=cancelled)
            assert display == expected
            print(f"HUD display {name}={display}; provider attempts +1", flush=True)
        # Runtime treats each POST as a delivery. Meeting HUD owns once-only display for a work attempt.
        before = counts()
        packet, wire = prepare(14)
        work_key = tuple(packet[k] for k in CORRELATION)
        displayed = set()
        duplicate_displays = []
        for _ in range(2):
            _, response, arrived = deliver(packet, wire)
            result = validate_result(packet, response)
            assert admitted(packet, result, arrived, revisions), "duplicate arrived too late to exercise fencing"
            show = admitted(packet, result, arrived, revisions, displayed=work_key in displayed)
            if show:
                displayed.add(work_key)
            duplicate_displays.append(show)
        assert duplicate_displays == [True, False]
        delta(before, (0, 0, 2))
        print("HUD duplicate deliveries: two model attempts, one display", flush=True)

        # Hold the model response until the product has cancelled this exact in-flight work attempt.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            control_port = listener.getsockname()[1]
        with (
            port_forward("pod/" + PROVIDER, f"{control_port}:18081"),
            httpx.Client(base_url=f"http://127.0.0.1:{control_port}", trust_env=False) as hold,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            before = counts()
            assert hold.post("/arm").status_code == 204
            packet, wire = prepare(5)
            cancelled = set()
            pending = executor.submit(deliver, packet, wire)
            try:
                assert hold.get("/entered", timeout=6).status_code == 200, "provider hold was never entered"
                assert not pending.done(), "cancellation must precede the Runtime response"
                cancelled.add(tuple(packet[k] for k in CORRELATION))
            finally:
                assert hold.post("/release").status_code == 204
            _, response, arrived = pending.result()
            result = validate_result(packet, response)
            assert admitted(packet, result, arrived, revisions), "expiry masked cancellation"
            assert not admitted(
                packet, result, arrived, revisions, cancelled=tuple(result[k] for k in CORRELATION) in cancelled
            )
            delta(before, (0, 0, 1))
        print("HUD cancelled in flight: one model attempt, timely result suppressed", flush=True)
        finding(6, SEARCH)
        print("PASS search allowed: search POSTs=1, adapter entries=1, model attempts=1", flush=True)
        search_failure(
            "Dogwood denial", 7, (1, 0, 0), {502}, search={**SEARCH, "query_id": DENIED}, broker_status="403"
        )
        search_failure("malformed assignment", 8, (0, 0, 0), {422}, search={**SEARCH, "max_results": 6})
        search_failure("expired assignment", 9, (0, 0, 0), {504}, expired=True)

        search_failure("ambiguous timeout", 10, (1, 1, 0), {504}, search={**SEARCH, "query_id": TIMEOUT})

        # Observe signed renewal on the same Pod before the original expiry.
        def renewed():
            token, claims = identity()
            assert time.time() < first["exp"], "renewal first observed after initial expiry"
            if claims["jti"] != first["jti"]:
                assert claims["pod_uid"] == first["pod_uid"] and claims["grant_id"] == first["grant_id"]
                assert claims["exp"] > first["exp"]
                return True

        wait_for(renewed, 180)
        print(f"HUD observed renewed mount {first['exp'] - time.time():.2f}s before initial expiry", flush=True)
        remaining = max(0, first["exp"] + 0.05 - time.time())
        print(f"Waiting {remaining:.1f}s for the original passport to expire.", flush=True)
        time.sleep(remaining)
        retained, old = model_with_mounted_passport(11)
        assert (
            retained != first_token and old["pod_uid"] == first["pod_uid"] and old["grant_id"] == first["grant_id"]
        )
        print("HUD renewed passport authorized exactly one correlated post-expiry model dispatch", flush=True)
        # Port-forward is established before old credentials are fenced. All denial checks use TLS.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            local = listener.getsockname()[1]
        with (
            port_forward("pod/" + BROKER, f"{local}:8080"),
            httpx.Client(
                base_url=f"https://127.0.0.1:{local}",
                trust_env=False,
                verify=ssl.create_default_context(cafile=str(directory / f"{BROKER}.crt")),
            ) as client,
        ):
            before = counts()
            for credential, payload, expected in [
                ("invalid", SEARCH, 401),
                (retained, {**SEARCH, "query": "illegal"}, 422),
                (retained, {**SEARCH, "max_results": 6}, 422),
            ]:
                reply = client.post(
                    "/tools/web-search/v1",
                    json=payload,
                    headers={
                        "Authorization": "Bearer " + credential,
                        "X-Broker-Deadline-Ms": str(int(time.time() * 1000) + 7900),
                    },
                )
                assert reply.status_code == expected
            print(f"PASS malformed requests: expected HTTP 401/422/422; {delta(before, (3, 0, 0))}", flush=True)
            kube("delete", "pod/" + pod, "--grace-period=1", "--timeout=45s")
            direct_tests(client, retained, old, "replaced Pod")
            wait_for(ready, 140)
            current_token, current = model_with_mounted_passport(12, SEARCH)
            assert current["pod_uid"] != old["pod_uid"] and current["grant_id"] != old["grant_id"]
            assert api.delete(path).status_code == 202
            direct_tests(client, current_token, current, "revoked run")
            before = counts()
            assert send(13)[1].status_code == 404
            delta(before, (0, 0, 0))
    print("HUD four display outcomes, duplicate/cancellation fences and recording search cases passed", flush=True)
