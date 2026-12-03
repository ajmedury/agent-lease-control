"""Booking Walk over FastAPI/Rust and DynamoDB using the pinned Booking Bot client."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError
from uuid import uuid4

import httpx

from config import BROKER, PROFILE, SANDBOX, TENANT
from smoke import wait_for

CLIENT_REVISION = "f1362210d855a1f60ebef42b07ec292dedec8595"
LINK = "https://booking.example.test/cafe"


def configure(directory, lifecycle, gateway, root):
    lifecycle["booking"] = {"venues": {"cafe": LINK}}
    gateway["booking"] = True
    (directory / "booking-inbox").write_text(secrets.token_urlsafe(32))
    gateway["identities"].append({"name": "booking-inbox", "tenants": [TENANT],
                                  "roles": ["booking-inbox"], "token_file": str(root / "booking-inbox")})
    gateway["identities"][0]["roles"].append("booking-resolver")


@contextmanager
def denied(owner, key, expected):
    try:
        yield
    except HTTPError as error:
        assert error.code == expected, error.code
    else:
        raise AssertionError(f"Booking {key} unexpectedly accepted {owner.customer_id}")


def verify(directory, restart, *, handoff_seconds=25, require_live_handoff=False):
    checkout = Path(os.environ["BOOKING_BOT_SOURCE"]).resolve()
    assert subprocess.check_output(["git", "-C", checkout, "rev-parse", "HEAD"], text=True).strip() == CLIENT_REVISION
    assert not subprocess.check_output(["git", "-C", checkout, "status", "--porcelain", "--", "walk_client.py"], text=True)
    sys.path.insert(0, str(checkout))
    from walk_client import CustomerSession, WalkClient

    port = os.environ.get("PILOT_FIXTURE_PORT", "18443")
    origin = f"https://127.0.0.1:{port}"
    owner = CustomerSession(TENANT, "customer-one")
    other = CustomerSession(TENANT, "customer-two")
    key = "booking-walk"
    manager = (directory / "manager").read_text()
    client = WalkClient(origin, TENANT, manager_token=manager, inbox_token=(directory / "booking-inbox").read_text(),
                        ca_file=str(directory / "tls.crt"))
    start = datetime.now(timezone.utc) + timedelta(seconds=10)
    visits = [{"at": (start + timedelta(seconds=offset)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
               "input": {"visit_date": (start.date() + timedelta(days=index+2)).isoformat(),
                         "visit_time":"19:30", "party_size":2}}
              for index, offset in enumerate((0, 5, handoff_seconds + 3, handoff_seconds + 125))]
    args = dict(venue="cafe", occurrences=visits, execution_window_seconds=3, handoff_seconds=handoff_seconds)
    path = f"/v1/tenants/{TENANT}/scheduled-jobs/{key}"
    tls = ssl.create_default_context(cafile=str(directory / "tls.crt"))
    with httpx.Client(base_url=origin, verify=tls, trust_env=False, timeout=5,
                      headers={"Authorization": f"Bearer {manager}"}) as ops:
        wait_for(lambda: ops.get(path).status_code == 404)
        accepted = client.schedule(owner, key, **args)
        assert client.handoffs(owner, key) == []
        first = wait_for(lambda: client.handoffs(owner, key), 25)
        assert len(first) == 1 and first[0]["provider_url"] == LINK
        with denied(other, key, 404):
            client.handoffs(other, key)
        assert ops.get(path + "/handoffs", headers={"X-Booking-Customer": owner.customer_id}).status_code == 404
        restart()
        wait_for(lambda: ops.get(path).status_code == 200)
        assert client.schedule(owner, key, **args)["id"] == accepted["id"]
        if require_live_handoff:
            assert client.handoffs(owner, key) == first
            with denied(other, key, 404):
                client.handoffs(other, key)
        # The held occurrences remain unstarted during silence and after expiry.
        before_expiry = start + timedelta(seconds=9)
        if before_expiry > datetime.now(timezone.utc):
            time.sleep((before_expiry - datetime.now(timezone.utc)).total_seconds())
            assert client.handoffs(owner, key) == first
        time.sleep(max(0, (start + timedelta(seconds=handoff_seconds + 7) - datetime.now(timezone.utc)).total_seconds()))
        assert client.handoffs(owner, key) == []
        rows = ops.get(path + "/executions").json()["items"]
        assert rows[0]["id"] == first[0]["execution_id"]
        assert rows[0]["handoff_published_at"] == first[0]["published_at"]
        assert [row["state"] for row in rows] == ["needs_user_action", "scheduled", "scheduled", "scheduled"]
        resolution = {"outcome":"no_reservation","evidence_ref":"synthetic-terminal",
                      "evidence_kind":"provider_terminal_no_reservation"}
        endpoint = path + f"/executions/{rows[0]['id']}/resolution"
        if require_live_handoff:
            inbox = (directory / "booking-inbox").read_text()
            assert ops.post(endpoint, json=resolution, headers={"Authorization": f"Bearer {inbox}"}).status_code == 404
        assert ops.post(endpoint, json=resolution).status_code == 200
        assert ops.post(endpoint, json=resolution).status_code == 200
        assert ops.post(endpoint, json={**resolution,"evidence_ref":"other"}).status_code == 409
        rows = ops.get(path + "/executions").json()["items"]
        assert [row["state"] for row in rows] == ["no_reservation", "missed", "missed", "scheduled"]
        assert ops.delete(path).status_code == 202
    print("Pinned Booking Bot client verified one handoff across restart, customer isolation, expiry hold and manager resolution")


def verify_quota(directory):
    """Exercise the published quota contract against concurrent DynamoDB writes."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    port = os.environ.get("PILOT_FIXTURE_PORT", "18443")
    origin = f"https://127.0.0.1:{port}"
    prefix = f"/v1/tenants/{TENANT}/scheduled-jobs/"
    manager = (directory / "manager").read_text()
    start = datetime.now(timezone.utc) + timedelta(minutes=5)
    spec = {
        "mode": "walk", "venue": "cafe", "customer_id": "quota-customer",
        "execution_window_seconds": 3, "handoff_seconds": 25,
        "occurrences": [{
            "at": start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "input": {"visit_date": (start.date() + timedelta(days=2)).isoformat(),
                      "visit_time": "19:30", "party_size": 2},
        }],
    }
    tls = ssl.create_default_context(cafile=str(directory / "tls.crt"))

    def assert_error(response, code):
        assert response.status_code == 409, response.status_code
        assert response.json() == {"code": code, "request_id": response.headers["X-Request-Id"]}

    with httpx.Client(base_url=origin, verify=tls, trust_env=False, timeout=10,
                      headers={"Authorization": f"Bearer {manager}"}) as ops:
        wait_for(lambda: ops.get(prefix + "quota-0").status_code == 404)
        # With only Walk enabled these are normal public resource keys.
        root = f"/v1/tenants/{TENANT}"
        key = str(uuid4())
        policy_path = root + f"/policies/{BROKER['key']}/versions/{BROKER['version']}"
        policy = {"engine": "dogwood", "media_type": "text/plain", "content": "valid fixture policy"}
        assert ops.put(policy_path, json=policy).status_code == 201
        proxy = root + "/guardrail-proxies/booking-proxy-" + key
        assert ops.put(proxy, json={"policy": BROKER, "ttl_seconds": 240}).status_code == 201
        worker = root + "/agents/booking-agent-" + key
        body = {"runtime_profile": PROFILE, "guardrail_proxy_key": "booking-proxy-" + key,
                "sandbox_policy": SANDBOX, "ttl_seconds": 60}
        assert ops.put(worker, json=body).status_code == 201
        assert ops.put(worker, json=body).status_code == 200
        assert ops.delete(worker).status_code == 202
        assert ops.delete(proxy).status_code == 202
        print("Walk-only tenant retained ordinary Booking-shaped worker and proxy keys")
        initial = ops.put(prefix + "quota-0", json=spec)
        assert initial.status_code == 201, initial.status_code
        original_rows = ops.get(prefix + "quota-0/executions")
        assert original_rows.status_code == 200
        original_ids = [row["id"] for row in original_rows.json()["items"]]
        for index in range(1, 14):
            seeded = ops.put(prefix + f"quota-{index}", json=spec)
            assert seeded.status_code == 201, seeded.status_code

        start_together = Barrier(4)

        def admit(index):
            start_together.wait(timeout=10)
            return ops.put(prefix + f"quota-{index}", json=spec)

        with ThreadPoolExecutor(max_workers=4) as contestants:
            concurrent = list(contestants.map(admit, range(14, 18)))
        assert sorted(reply.status_code for reply in concurrent) == [201, 201, 409, 409]
        for reply in concurrent:
            if reply.status_code == 409:
                assert_error(reply, "schedule_quota")
        assert_error(ops.put(prefix + "quota-overflow", json=spec), "schedule_quota")
        assert ops.get(prefix + "quota-overflow").status_code == 404

        replay = ops.put(prefix + "quota-0", json=spec)
        assert replay.status_code == 200 and replay.json()["id"] == initial.json()["id"]
        rows = ops.get(prefix + "quota-0/executions")
        assert rows.status_code == 200
        assert [row["id"] for row in rows.json()["items"]] == original_ids
        assert_error(ops.put(prefix + "quota-0", json={**spec, "customer_id": "different"}), "conflict")
        for index in range(18):
            assert ops.delete(prefix + f"quota-{index}").status_code in (202, 404)
    print("Booking API verified concurrent quota, identical replay and incompatible replay")
