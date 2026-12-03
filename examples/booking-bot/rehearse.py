"""Exercise the real Walk API with disposable customer sessions."""

from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from threading import Thread
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

from booking_slice import LINK, configure
from config import TENANT, credentials, inputs, write_config
from fixture import ISSUER, Kubernetes
from walk_client import CustomerSession, WalkClient


ENDPOINT = "http://store:8000"
ORIGIN = "https://127.0.0.1:8443"
BINARY = "/usr/local/bin/acp-pilot-lifecycle"


def wait_for(probe, message, *, seconds=30):
    until = monotonic() + seconds
    while monotonic() < until:
        try:
            result = probe()
            if result:
                return result
        except (URLError, TimeoutError):
            pass
        sleep(0.25)
    raise RuntimeError(message)


@contextmanager
def server(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as http:
        Thread(target=http.serve_forever, daemon=True).start()
        try:
            yield http.server_port
        finally:
            http.shutdown()


def store_is_listening():
    try:
        with urlopen(ENDPOINT, timeout=2):
            return True
    except HTTPError:
        return True


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


@contextmanager
def control_plane(directory, env):
    with ExitStack() as scope:
        for command in ([BINARY, str(directory / "lifecycle.json")],
                        [sys.executable, "/app/server.py"]):
            process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL)
            scope.callback(stop, process)
        yield


def authenticated_lookup(client, key, sessions):
    class Inbox(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            session = sessions.get(self.headers.get("Authorization"))
            if session is None:
                self.send_error(401)
                return
            try:
                handoff_id = str(UUID(self.path.removeprefix("/handoffs/")))
            except ValueError:
                self.send_error(404)
                return
            try:
                # Walk exposes a list by schedule key. This product endpoint
                # selects the exact execution ID without adding an ACP route.
                items = client.handoffs(session, key)
            except HTTPError as error:
                self.send_error(error.code)
                return
            matches = [item for item in items if item["execution_id"] == handoff_id]
            if len(matches) != 1:
                # A successful upstream response for B must fail the demo even
                # if a local ID filter would otherwise hide the error.
                self.send_error(502)
                return
            body = json.dumps(matches[0]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Inbox


def run(directory):
    wait_for(store_is_listening, "DynamoDB Local did not start")
    table = "booking-" + uuid4().hex
    store_id = subprocess.check_output(
        [BINARY, "bootstrap-local", ENDPOINT, table], text=True, timeout=30
    ).strip()
    credentials(directory)
    with server(Kubernetes) as kube_port:
        kubeconfig = directory / "kubeconfig"
        kubeconfig.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{kube_port}"}}],
            "users": [{"name": "fixture", "user": {}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
        }))
        lifecycle, gateway = inputs("fixture-profile-uid", ISSUER, ENDPOINT, table,
                                    directory, directory / "pilot.sock", store_id)
        configure(directory, lifecycle, gateway, directory)
        write_config(directory, lifecycle, gateway)
        env = {**os.environ, "KUBECONFIG": str(kubeconfig),
               "PILOT_GATEWAY_CONFIG": str(directory / "gateway.json")}
        client = WalkClient(ORIGIN, TENANT, manager_token=(directory / "manager").read_text(),
                            inbox_token=(directory / "booking-inbox").read_text(),
                            ca_file=str(directory / "tls.crt"))
        owner = CustomerSession(TENANT, "customer-" + uuid4().hex)
        other = CustomerSession(TENANT, "customer-" + uuid4().hex)
        owner_token, other_token = ("Bearer " + secrets.token_urlsafe(32) for _ in range(2))
        key = "walk-" + uuid4().hex

        def read_ready(session):
            try:
                return (client.handoffs(session, key),)
            except HTTPError as error:
                if error.code == 404:
                    return ([],)
                if error.code != 503:
                    raise

        with control_plane(directory, env):
            wait_for(lambda: read_ready(owner), "Control plane did not become ready")
            release = datetime.now(timezone.utc) + timedelta(seconds=4)
            client.schedule(owner, key, venue="cafe", occurrences=[{
                "at": release.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "input": {"visit_date": (release.date() + timedelta(days=2)).isoformat(),
                          "visit_time": "19:30", "party_size": 2},
            }], execution_window_seconds=15, handoff_seconds=120)
            assert client.handoffs(owner, key) == [], "Handoff appeared before release"
            before = wait_for(lambda: client.handoffs(owner, key), "No handoff published")
            assert len(before) == 1 and before[0]["provider_url"] == LINK
            handoff_id = str(UUID(before[0]["execution_id"]))
            print(f"Before restart: handoff={handoff_id} count=1")
            if os.environ.get("BOOKING_DEMO_FAIL") == "1":
                raise RuntimeError("Intentional failure after publication")

        with control_plane(directory, env):
            after, = wait_for(lambda: read_ready(owner), "Control plane did not recover")
            assert after == before, "Customer A did not receive the original single handoff"
            print(f"After restart:  handoff={handoff_id} count={len(after)}")
            sessions = {owner_token: owner, other_token: other}
            with server(authenticated_lookup(client, key, sessions)) as port:
                url = f"http://127.0.0.1:{port}/handoffs/{handoff_id}"
                with urlopen(Request(url, headers={"Authorization": owner_token}), timeout=10) as response:
                    assert response.status == 200 and json.load(response) == before[0]
                try:
                    urlopen(Request(url, headers={"Authorization": other_token}), timeout=10).close()
                except HTTPError as error:
                    assert error.code == 404, f"Customer B received HTTP {error.code}"
                    print("Customer B:     HTTP 404 for the same handoff")
                else:
                    raise AssertionError("Customer B could read customer A's handoff")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temporary:
        run(Path(temporary))
