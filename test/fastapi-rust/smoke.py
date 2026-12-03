"""Shared public API acceptance assertions for real-service and cluster runs."""

import base64
import hmac
import json
import os
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from config import DOMAIN, PROFILE, SANDBOX, TENANT


def wait_for(fn, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
        except httpx.TransportError:
            pass
        time.sleep(0.3)
    raise AssertionError(f"condition did not converge within {seconds}s")


def decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def assert_first_ingress(request, expected_path, diagnose=None):
    """Check one post-readiness request and report only safe failure details."""
    def fail(reason):
        if diagnose is not None:
            diagnose(reason)
        raise AssertionError(f"first private ingress after ready failed: {reason}") from None

    try:
        response = request()
    except httpx.HTTPError as exc:
        fail(type(exc).__name__)
    if response.status_code != 200:
        fail(response.status_code)
    try:
        payload = response.json()
    except ValueError:
        fail("200 (malformed JSON)")
    if (not isinstance(payload, dict) or set(payload) != {"path", "authorized"}
            or payload["path"] != expected_path or payload["authorized"] is not False):
        fail("200 (unexpected worker payload)")


def smoke(directory, pod_token, replace, restart, outage, cleanup, *, key="worker", overlap=None,
          check_passports=None, before_ready=None, diagnose_ingress=None, hosted_probe=None):
    manager = (directory / "manager").read_text()
    broker = (directory / "broker").read_text()
    other = (directory / "other").read_text()
    path = f"/v1/tenants/{TENANT}/agents/{key}"
    spec = {"ttl_seconds": 360, "guardrail_proxy_key": "reserved",
            "sandbox_policy": SANDBOX, "runtime_profile": PROFILE}
    tls = ssl.create_default_context(cafile=str(directory / "tls.crt"))
    with httpx.Client(base_url=f"https://127.0.0.1:{os.environ.get('PILOT_FIXTURE_PORT', '18443')}", verify=tls, timeout=15, trust_env=False) as api:
        def invoke(method, route, token=manager, **options):
            headers = {**options.pop("headers", {}), "Authorization": f"Bearer {token}"}
            return api.request(method, route, headers=headers, **options)

        def state():
            return invoke("GET", path).json()

        def ready():
            row = state()
            return row if row.get("status") == "ready" else None

        def exchange(assertion, run_id):
            return invoke("POST", "/v1/passports/exchange", assertion, json={"run_id": run_id})

        def signed(response):
            assert response.status_code == 200, response.text
            encoded, claims, signature = response.json()["access_token"].split(".")
            header = json.loads(decode(encoded))
            jwk = api.get("/.well-known/jwks.json").json()["keys"][0]
            assert header == {"alg": "RS256", "typ": "agent-passport+jwt", "kid": jwk["kid"]}
            rsa.RSAPublicNumbers(int.from_bytes(decode(jwk["e"]), "big"),
                                 int.from_bytes(decode(jwk["n"]), "big")).public_key().verify(
                decode(signature), f"{encoded}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
            return json.loads(decode(claims))

        wait_for(lambda: api.get("/.well-known/jwks.json").status_code == 200)
        policy_path = f"/v1/tenants/{TENANT}/policies/tools/versions/"
        artifact = {"engine": "dogwood", "media_type": "text/plain", "content": "valid policy π\n"}
        assert invoke("PUT", policy_path + "1", other, json=artifact).status_code == 404
        assert invoke("PUT", policy_path + "2", json=artifact).status_code == 409
        assert invoke("PUT", policy_path + "1", json={**artifact, "content": "invalid\n"}).status_code == 422
        assert invoke("PUT", policy_path + "1", json={**artifact, "content": "outage\n"}).status_code == 503
        publish = invoke("PUT", policy_path + "1", json=artifact)
        assert publish.status_code == 201, publish.text
        assert publish.json()["sha256"] == sha256(artifact["content"].encode()).hexdigest()
        assert invoke("PUT", policy_path + "1", json=artifact).json() == publish.json()
        assert invoke("PUT", policy_path + "1", json={**artifact, "content": "valid diff"}).status_code == 409
        second = invoke("PUT", policy_path + "2", json={**artifact, "content": "valid revision 2"})
        assert second.status_code == 201 and second.json()["id"] == publish.json()["id"]
        assert invoke("GET", policy_path + "1").json() == publish.json()
        first_page = invoke("GET", policy_path.rstrip("/") + "?limit=1").json()
        assert first_page["items"][0]["version"] == 1 and "content" not in first_page["items"][0]
        assert invoke("GET", policy_path.rstrip("/") + "?cursor=" + first_page["next_cursor"]).json()["items"][0]["version"] == 2
        network = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                   "spec": {"podSelector": {"matchLabels": {"fixture": "none"}, "matchExpressions": [
                                {"key": "agent-control-plane.io/run", "operator": "Exists"}]},
                            "policyTypes": ["Ingress"], "ingress": []}}
        network_path = f"/v1/tenants/{TENANT}/policies/network/versions/1"
        network_artifact = {"engine": "openshift", "media_type": "application/json", "content": json.dumps(network)}
        assert invoke("PUT", network_path, json={**network_artifact, "content": "{}"}).status_code == 422
        opened = invoke("PUT", network_path, json=network_artifact)
        assert opened.status_code == 201, opened.text

        proxies = f"/v1/tenants/{TENANT}/guardrail-proxies"
        proxy_path = proxies + "/shared"
        proxy_spec = {"ttl_seconds": 900, "policy": {"key": "tools", "version": 1}}
        created = invoke("PUT", proxy_path, json=proxy_spec)
        assert created.status_code == 201, created.text
        assert invoke("PUT", proxies + "/over-limit", json={**proxy_spec, "ttl_seconds": 901}).status_code == 422
        assert invoke("GET", proxies + "/over-limit").status_code == 404
        proxy_id = created.json()["id"]
        replayed_proxy = invoke("PUT", proxy_path, json=proxy_spec)
        assert replayed_proxy.status_code == 200
        assert replayed_proxy.json()["expires_at"] == created.json()["expires_at"]
        assert replayed_proxy.json()["id"] == proxy_id
        assert invoke("PUT", proxy_path, json={**proxy_spec, "ttl_seconds": 899}).status_code == 409
        assert invoke("GET", proxy_path, other).status_code == 404
        assert invoke("DELETE", proxy_path, other).status_code == 404
        assert invoke("GET", proxies).json()["items"][0]["id"] == proxy_id
        expiring_path = proxies + "/short"
        assert invoke("PUT", expiring_path, json={**proxy_spec, "ttl_seconds": 4}).status_code == 201
        race_proxy, race_worker = proxies + "/race", path + "-race"
        assert invoke("PUT", race_proxy, json=proxy_spec).status_code == 201
        with ThreadPoolExecutor(max_workers=2) as pool:
            attach = pool.submit(invoke, "PUT", race_worker, json={**spec, "guardrail_proxy_key": "race"})
            delete = pool.submit(invoke, "DELETE", race_proxy)
            attached, deleted = attach.result(), delete.result()
        assert (attached.status_code, deleted.status_code) in {(201, 409), (422, 202)}
        if attached.status_code == 201:
            assert invoke("DELETE", race_worker).status_code == 202
            assert invoke("DELETE", race_proxy).status_code == 202
        # Keep the inventory assertion scoped to this smoke's primary ID.
        spec["guardrail_proxy_key"] = "shared"
        subject = f"lifecycle.{TENANT}.{proxy_id}"
        signature = hmac.digest((directory / "dynamic-broker").read_bytes(), subject.encode(), "sha256")
        broker = subject + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")
        assert invoke("PUT", path, other, json=spec).status_code == 404
        assert invoke("PUT", path + "-denied", json={**spec, "session_key": "other"}).status_code == 422
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(lambda _: invoke("PUT", path, json=spec), range(4)))
        assert sorted(reply.status_code for reply in replies) == [200, 200, 200, 201], [r.text for r in replies]
        identity = {(reply.json()["id"], reply.json()["expires_at"]) for reply in replies}
        assert len(identity) == 1
        run_id, deadline = identity.pop()
        assert invoke("PUT", path, json={**spec, "ttl_seconds": 361}).status_code == 409
        host = f"{run_id}.{DOMAIN}"
        ingress = lambda token=manager: invoke("GET", "/worker?x=1", token, headers={"Host": host})
        if before_ready:
            before_ready(run_id, state, ingress)
        assert wait_for(ready)["endpoint"] == f"https://{host}"
        assert_first_ingress(ingress, "/worker?x=1",
                             (lambda reason: diagnose_ingress(run_id, reason)) if diagnose_ingress else None)
        assert ingress(other).status_code == 404
        inventory = invoke("GET", path.rsplit("/", 1)[0] + "?limit=1").json()
        assert inventory["items"][0]["id"] == run_id

        peer_path = path + "-peer"
        peer = invoke("PUT", peer_path, json=spec)
        assert peer.status_code == 201 and peer.json()["proxy_id"] == proxy_id
        assert invoke("DELETE", proxy_path).status_code == 409
        pod = "acp-" + run_id
        old_token = pod_token(pod)
        before = signed(exchange(old_token, run_id))
        if check_passports is not None:
            check_passports(invoke, old_token, pod, before)
        grant_path = "/v1/grants/" + before["grant_id"]
        grant = invoke("GET", grant_path, broker)
        assert grant.status_code == 200 and grant.json()["pod_uid"] == before["pod_uid"]
        if hosted_probe is not None:
            hosted_probe(api, invoke, broker, before, 200)
        pin = grant.json()["broker_policy"]
        artifact = invoke("GET", f'/v1/policies/{pin["id"]}/versions/{pin["version"]}', broker).json()
        assert pin["sha256"] == sha256(artifact["content"].encode()).hexdigest()
        sandbox = state()["sandbox_policy"]
        sandbox_key = (directory / "sandbox-gateway").read_text()
        version_path = f'/v1/policies/{sandbox["id"]}/versions/'
        assert invoke("GET", version_path + "1", broker).status_code == 404
        assert invoke("GET", version_path + "1", other).status_code == 404
        assert invoke("GET", version_path + "3", sandbox_key).status_code == 404
        for version in (1, 2):
            artifact = invoke("GET", version_path + str(version), sandbox_key)
            assert artifact.status_code == 200
            data = artifact.json()
            assert data["version"] == version and "tenant_id" not in data
            assert data["sha256"] == sha256(data["content"].encode()).hexdigest()
            if version == 1:
                assert data["sha256"] == sandbox["sha256"]
        result = lambda assertion, digest="a": invoke("PUT", path + "/result", assertion,
                                                     json={"sha256": digest * 64})
        if overlap:
            overlap()
        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(lambda _: result(old_token).status_code, range(2)))
        assert statuses == [204, 204], statuses
        assert result(old_token).status_code == 204
        assert result(old_token, "b").status_code == 409

        restart()
        assert wait_for(ready)["id"] == run_id
        assert invoke("PUT", path + "-draining", json=spec).status_code == 503
        replay = invoke("PUT", path, json=spec)
        assert replay.status_code == 200 and replay.json()["expires_at"] == deadline
        replayed = invoke("PUT", proxy_path, json=proxy_spec)
        assert replayed.status_code == 200 and replayed.json()["id"] == proxy_id
        assert replayed.json()["expires_at"] == created.json()["expires_at"]
        print("Operator TTL cap rejected new work and preserved worker/proxy replays after tightening", flush=True)
        assert invoke("GET", grant_path, broker).status_code == 200

        def denied_during_outage():
            assert invoke("GET", grant_path, broker).status_code == 503
            assert ingress().status_code == 503
            assert invoke("PUT", path, json=spec).status_code == 503
        outage(denied_during_outage)
        assert wait_for(ready)["id"] == run_id
        replace(pod)
        wait_for(lambda: invoke("GET", grant_path, broker).status_code == 404)
        assert wait_for(ready)["id"] == run_id
        current_token = pod_token(pod)
        after = signed(exchange(current_token, run_id))
        assert after["pod_uid"] != before["pod_uid"] and after["grant_id"] != before["grant_id"]
        if hosted_probe is not None:
            hosted_probe(api, invoke, broker, before, 404)
            hosted_probe(api, invoke, broker, after, 200)
        assert result(old_token).status_code in (401, 403, 404)
        assert result(current_token, "c").status_code == 204

        assert invoke("DELETE", path).status_code == 202
        assert ingress().status_code == 404
        assert invoke("GET", "/v1/grants/" + after["grant_id"], broker).status_code == 404
        if hosted_probe is not None:
            hosted_probe(api, invoke, broker, after, 404)
        assert result(current_token).status_code == 404
        wait_for(lambda: state().get("status") == "terminated")
        cleanup(pod)
        wait_for(lambda: invoke("GET", expiring_path).json().get("status") == "expired")
        assert invoke("DELETE", proxy_path).status_code == 409
        assert invoke("DELETE", peer_path).status_code == 202
        assert invoke("DELETE", proxy_path).status_code == 202
        wait_for(lambda: invoke("GET", proxy_path).json().get("status") == "terminated")
        assert invoke("GET", f'/v1/policies/{pin["id"]}/versions/{pin["version"]}', broker).status_code == 404
        wait_for(lambda: invoke("GET", peer_path).json().get("status") == "terminated")
        cleanup("acp-" + peer.json()["id"])
        final = invoke("PUT", path, json=spec)
        assert final.status_code == 200 and final.json()["id"] == run_id and final.json()["expires_at"] == deadline
    print("leased-worker HTTP, passport, restart, outage, replacement and cleanup checks passed")
