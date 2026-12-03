"""Real Rust and FastAPI over UDS/HTTPS, real DynamoDB Local, simulated Kubernetes."""

import base64
import json
import os
import subprocess
import ssl
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from config import DOMAIN, EXCHANGE, NAMESPACE, PROFILE, SANDBOX, TENANT, credentials, inputs, profile, write_config
from smoke import smoke, wait_for

ROOT = Path(__file__).resolve().parents[2]
ISSUER = "https://kubernetes.fixture"
SA_UID = str(uuid4())


class Kubernetes(BaseHTTPRequestHandler):
    objects = {}
    tokens = {}
    lock = threading.Lock()
    lost = False
    hold_pod = False
    pod_started = threading.Event()
    resume_pod = threading.Event()
    pod_written = threading.Event()
    hold_delete = False
    dynamic_hud = False
    block_worker_service = True
    worker_service_reads = {}
    terminating_seen = threading.Event()
    review_barrier = None
    hold_renewal_review = None
    session_admission = None
    hold_session_write = None
    hold_receipt_cleanup = False
    hold_fence_close = False
    receipt_cleanup_attempted = threading.Event()

    def parse_request(self):
        if not super().parse_request():
            return False
        parsed = urlsplit(self.path)
        self.dry_run = parsed.query == "dryRun=All"
        self.path = parsed.path
        return True

    def log_request(self, code="-", size="-"):
        if os.environ.get("PILOT_FIXTURE_TRACE") == "1":
            print(self.command, self.path, code, flush=True)

    def log_message(self, *_):
        pass

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def missing(self, status=404):
        self.reply(status, {"apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "code": status, "reason": "NotFound" if status == 404 else "Conflict"})

    def body(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))

    def do_GET(self):
        with self.lock:
            name = self.path.rsplit("/", 1)[-1]
            if "/agentprofiles/" in self.path and name in (PROFILE, PROFILE + "-other"):
                document = profile()
                document["spec"]["port"] = self.server.server_port
                uid = "fixture-profile-uid" if name == PROFILE else "fixture-profile-other-uid"
                return self.reply(200, {**document, "metadata": {"name": name, "uid": uid}})
            if self.path.endswith("/serviceaccounts/leased-worker") and not self.dynamic_hud:
                return self.reply(200, {"apiVersion": "v1", "kind": "ServiceAccount",
                                        "metadata": {"name": "leased-worker", "uid": SA_UID}})
            if "/endpoints/" in self.path:
                pod = self.objects.get(self.path.replace("/endpoints/", "/pods/"))
                service = self.objects.get(self.path.replace("/endpoints/", "/services/"))
                if pod and service and (pod["metadata"]["labels"].get("agent-control-plane.io/bound") == "true"
                                          or "agent-control-plane.io/instance" in pod["metadata"]["labels"]):
                    return self.reply(200, {"apiVersion": "v1", "kind": "Endpoints",
                        "metadata": {"name": pod["metadata"]["name"]},
                        "subsets": [{"addresses": [{"ip": "10.0.0.1", "targetRef": {"kind": "Pod",
                            "name": pod["metadata"]["name"], "uid": pod["metadata"]["uid"]}}]}]})
            if self.path in self.objects:
                resource = self.objects[self.path]
                if resource["kind"] == "Service" and "agent-control-plane.io/run" in resource["metadata"]["labels"]:
                    name = resource["metadata"]["name"]
                    self.worker_service_reads[name] = self.worker_service_reads.get(name, 0) + 1
                    resource = {**resource, "spec": {**resource["spec"], "clusterIP":
                                "127.0.0.2" if self.block_worker_service else "127.0.0.1"}}
                if resource["kind"] == "Pod" and resource["metadata"].get("deletionTimestamp"):
                    self.terminating_seen.set()
                return self.reply(200, resource)
            return self.missing()

    def do_POST(self):
        data = self.body()
        if self.dry_run:
            return self.reply(201, data)
        if self.path.endswith("/serviceaccounts/leased-worker/token"):
            bound = data["spec"]["boundObjectRef"]
            assert bound["apiVersion"] == "v1" and bound["kind"] == "Pod"
            assert data["spec"]["audiences"] == [EXCHANGE]
            with self.lock:
                namespace = self.path.split("/namespaces/", 1)[1].split("/", 1)[0]
                worker = self.objects.get(self.pod_path(bound["name"], namespace))
                if not worker or worker["metadata"]["uid"] != bound["uid"]:
                    return self.missing()
            token = self.pod_token(bound["name"], namespace)
            return self.reply(201, {**data, "status": {"token": token,
                               "expirationTimestamp": (datetime.now(timezone.utc) + timedelta(seconds=600)).isoformat()}})
        held = data["kind"] == "Pod" and type(self).hold_pod
        if held:
            type(self).hold_pod = False
            self.pod_started.set()
            assert self.resume_pod.wait(30)
        if data["kind"] == "TokenReview" and (gate := type(self).hold_renewal_review):
            type(self).hold_renewal_review = None
            gate[0].set()
            assert gate[1].wait(10)
        if data["kind"] == "TokenReview" and (barrier := self.review_barrier):
            if barrier.wait(10) == 0:
                type(self).review_barrier = None
        with self.lock:
            if self.path.endswith("/tokenreviews"):
                namespace, uid = self.tokens.get(data["spec"]["token"], (NAMESPACE, None))
                account = self.objects.get(f"/api/v1/namespaces/{namespace}/serviceaccounts/leased-worker", {})
                sa_uid = account.get("metadata", {}).get("uid", SA_UID)
                return self.reply(201, {**data, "status": {
                    "authenticated": bool(uid), "audiences": [EXCHANGE],
                    "user": {"username": f"system:serviceaccount:{namespace}:leased-worker",
                             "uid": sa_uid, "extra": {"authentication.kubernetes.io/pod-uid": [uid]}}
                    if uid else {},
                }})
            meta = data["metadata"]
            key = f"{self.path}/{meta['name']}"
            if key in self.objects:
                return self.missing(409)
            meta.update(uid=str(uuid4()), resourceVersion="1", generation=1)
            if "/namespaces/" in self.path:
                meta["namespace"] = self.path.split("/namespaces/", 1)[1].split("/", 1)[0]
            if data["kind"] == "Pod":
                data["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
            if data["kind"] == "Service":
                data["spec"]["clusterIP"] = "127.0.0.1"
            self.objects[key] = data
            if held:
                self.pod_written.set()
            if data["kind"] == "AgentRun" and not type(self).lost:
                type(self).lost = True
                return self.reply(500, {"apiVersion": "v1", "kind": "Status",
                                        "status": "Failure", "code": 500, "reason": "InternalError"})
            return self.reply(201, data)

    def patch_session(self, patch):
        import httpx

        def merge(value, delta):
            for key, change in delta.items():
                if change is None:
                    value.pop(key, None)
                elif isinstance(change, dict):
                    merge(value.setdefault(key, {}), change)
                else:
                    value[key] = change

        path = self.path.removesuffix("/status")
        version = patch["metadata"]["resourceVersion"]
        with self.lock:
            old = deepcopy(self.objects.get(path))
        if not old:
            return self.missing()
        if old["metadata"]["resourceVersion"] != version:
            return self.missing(409)
        updated = deepcopy(old)
        merge(updated, patch)
        if self.path.endswith("/status"):
            if type(self).hold_fence_close and "closed" in patch["status"].get("runFences", {}).values():
                return self.missing(503)
            if type(self).hold_receipt_cleanup and any(value is None for value in patch["status"].get("receipts", {}).values()):
                self.receipt_cleanup_attempted.set()
                return self.missing(503)
            if "writeIntent" in patch["status"] and (gate := type(self).hold_session_write):
                type(self).hold_session_write = None
                gate[0].set()
                assert gate[1].wait(20)
            endpoint, ca, writer = self.session_admission
            uid = str(uuid4())
            try:
                with httpx.Client(verify=ca, trust_env=False, timeout=10) as client:
                    reply = client.post(endpoint, json={"apiVersion":"admission.k8s.io/v1", "kind":"AdmissionReview",
                        "request":{"uid":uid, "operation":"UPDATE", "subResource":"status", "namespace":NAMESPACE,
                            "name":old["metadata"]["name"], "userInfo":{"username":writer},
                            "resource":{"group":"agent-control-plane.io", "version":"v1alpha1", "resource":"tenantsessions"},
                            "oldObject":old, "object":updated}})
                if reply.status_code != 200:
                    return self.missing(500)
                decision = reply.json()["response"]
                if decision["uid"] != uid or type(decision["allowed"]) is not bool:
                    return self.missing(500)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                return self.missing(500)
            if not decision["allowed"]:
                # Kubernetes v1.32.2 ToStatusErr defaults missing or low codes to 400.
                status = decision.get("status") or {}
                code = max(400, status.get("code", 0))
                return self.reply(code, {"apiVersion": "v1", "kind": "Status", "status": "Failure",
                                         "reason": status.get("reason", ""), "code": code})
        with self.lock:
            current = self.objects.get(path)
            if not current or current["metadata"]["resourceVersion"] != version:
                return self.missing(409)
            updated["metadata"]["resourceVersion"] = str(int(version) + 1)
            self.objects[path] = updated
            return self.reply(200, updated)

    def do_PATCH(self):
        patch = self.body()
        if "/tenantsessions/" in self.path and self.session_admission:
            return self.patch_session(patch)
        with self.lock:
            resource = self.objects.get(self.path.removesuffix("/status"))
            if not resource:
                return self.missing()
            meta = resource["metadata"]
            if meta["resourceVersion"] != patch["metadata"]["resourceVersion"]:
                return self.missing(409)
            meta["resourceVersion"] = str(int(meta["resourceVersion"]) + 1)
            for key in ("spec", "status", "data"):
                if key in patch:
                    resource.setdefault(key, {}).update(patch[key])
            if "labels" in patch["metadata"]:
                meta.setdefault("labels", {}).update(patch["metadata"]["labels"])
            if "annotations" in patch["metadata"]:
                meta.setdefault("annotations", {}).update(patch["metadata"]["annotations"])
            return self.reply(200, resource)

    def do_PUT(self):
        replacement = self.body()
        with self.lock:
            current = self.objects.get(self.path)
            if not current:
                return self.missing()
            old = current["metadata"]
            if old["resourceVersion"] != replacement["metadata"].get("resourceVersion"):
                return self.missing(409)
            replacement["metadata"].update(uid=old["uid"], namespace=old["namespace"],
                                           resourceVersion=str(int(old["resourceVersion"]) + 1))
            self.objects[self.path] = replacement
            return self.reply(200, replacement)

    def do_DELETE(self):
        options = self.body()
        with self.lock:
            resource = self.objects.get(self.path)
            if not resource:
                return self.missing()
            if options["preconditions"]["uid"] != resource["metadata"]["uid"]:
                return self.missing(409)
            if resource["kind"] == "Pod" and self.hold_delete:
                resource["metadata"]["deletionTimestamp"] = "2026-11-29T00:00:00Z"
            else:
                del self.objects[self.path]
                if resource["kind"] == "Namespace":
                    scope = f"/namespaces/{resource['metadata']['name']}/"
                    for key in [key for key in self.objects if scope in key]:
                        del self.objects[key]
            return self.reply(200, resource)

    @classmethod
    def pod_path(cls, pod, namespace=NAMESPACE):
        return f"/api/v1/namespaces/{namespace}/pods/{pod}"

    @classmethod
    def pod_token(cls, pod, namespace=NAMESPACE):
        with cls.lock:
            uid = cls.objects[cls.pod_path(pod, namespace)]["metadata"]["uid"]
            claims = base64.urlsafe_b64encode(json.dumps(
                {"iss": ISSUER, "exp": int(time.time()) + 600}).encode()).decode().rstrip("=")
            token = f"{uuid4().hex}.{claims}.fixture"
            cls.tokens[token] = (namespace, uid)
            return token

    @classmethod
    def replace(cls, pod):
        with cls.lock:
            del cls.objects[cls.pod_path(pod)]

    @classmethod
    def cleanup(cls, pod):
        with cls.lock:
            assert len([key for key in cls.objects if key.endswith("/agentruns/" + pod)]) == 1
            assert not [key for key in cls.objects if key.endswith("/" + pod) and "/agentruns/" not in key]


def run_gateway():
    import httpx
    import asyncio

    sys.path.insert(0, str(ROOT / "pilot/gateway"))
    from server import build, serve_gateway

    def worker(request):
        return httpx.Response(200, json={"path": request.url.raw_path.decode(),
                                         "authorized": "authorization" in request.headers},
                              request=request, stream=httpx.ByteStream(
                                  json.dumps({"path": request.url.raw_path.decode(),
                                              "authorized": "authorization" in request.headers}).encode()))

    app, config = build(httpx.MockTransport(worker))
    asyncio.run(serve_gateway(app, config, host="127.0.0.1",
        port=int(os.environ.get("PILOT_FIXTURE_PORT", "18443"))))



def revoke_in_flight(directory):
    import httpx

    tls = ssl.create_default_context(cafile=str(directory / "tls.crt"))
    port = os.environ.get("PILOT_FIXTURE_PORT", "18443")
    manager = {"Authorization": "Bearer " + (directory / "manager").read_text()}
    path = f"/v1/tenants/{TENANT}/agents/racing"
    Kubernetes.hold_pod = True
    Kubernetes.hold_delete = True
    with httpx.Client(base_url=f"https://127.0.0.1:{port}", verify=tls, headers=manager,
                      trust_env=False, timeout=10) as api:
        create = wait_for(lambda: create_when_open(api, path))
        run_id = create.json()["id"]
        pod = "acp-" + run_id
        assert Kubernetes.pod_started.wait(20), "Pod submission did not start"
        assert api.delete(path).status_code == 202
        try:
            host = {"Host": f"{run_id}.{DOMAIN}"}
            assert api.get("/worker", headers=host).status_code == 404
        finally:
            Kubernetes.resume_pod.set()
        assert Kubernetes.pod_written.wait(20), "held Pod submission did not persist"
        assert Kubernetes.terminating_seen.wait(20), "reconciler never observed a terminating Pod"
        with Kubernetes.lock:
            assert any(key.endswith("/networkpolicies/" + pod) for key in Kubernetes.objects)
            del Kubernetes.objects[Kubernetes.pod_path(pod)]
            Kubernetes.hold_delete = False
        assert api.get("/worker", headers=host).status_code == 404
        wait_for(lambda: api.get(path).json().get("status") == "terminated")
        Kubernetes.cleanup(pod)
        assert api.get("/worker", headers=host).status_code == 404
    print("revocation during a Kubernetes Pod write withdrew the route and removed the late Pod")


def create_when_open(api, path):
    response = api.put(path, json={"ttl_seconds": 120, "guardrail_proxy_key": "reserved",
                                  "sandbox_policy": SANDBOX, "runtime_profile": PROFILE})
    return response if response.status_code in (200, 201) else None



def main():
    with tempfile.TemporaryDirectory() as temporary, ExitStack() as scope:
        directory = Path(temporary)
        kubernetes = ThreadingHTTPServer(("127.0.0.1", 0), Kubernetes)
        scope.callback(kubernetes.server_close)
        threading.Thread(target=kubernetes.serve_forever, daemon=True).start()
        scope.callback(kubernetes.shutdown)
        kubeconfig = directory / "kubeconfig"
        kubeconfig.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{kubernetes.server_port}"}}],
            "users": [{"name": "fixture", "user": {}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
        }))
        binary = os.environ["PILOT_RUST_BINARY"]
        endpoint = os.environ["PILOT_DYNAMODB_ENDPOINT"]
        table = os.environ["PILOT_DYNAMODB_TABLE"]
        identity = subprocess.check_output([binary, "bootstrap-local", endpoint, table], text=True).strip()
        lifecycle, gateway = inputs("fixture-profile-uid", ISSUER, os.environ["PILOT_DYNAMODB_ENDPOINT"],
                                    os.environ["PILOT_DYNAMODB_TABLE"], directory, directory / "pilot.sock",
                                    identity)
        credentials(directory)
        from passport_slice import configure, check_passports
        renewal_test = os.environ.get("PILOT_TEST_RENEWAL") == "1"
        warm_test = os.environ.get("PILOT_TEST_WARM") == "1"
        booking_test = os.environ.get("PILOT_TEST_BOOKING") == "1"
        broker_test = os.environ.get("PILOT_TEST_DOGWOOD_BROKER") == "1"
        dynamic_hud = os.environ.get("PILOT_TEST_HUD_PLACEMENT") == "1"
        product_test = os.environ.get("PILOT_TEST_HUD_PRODUCT") == "1" or dynamic_hud
        if product_test:
            import hud_product_slice
            hud_product_slice.configure(directory, lifecycle, gateway)
            if dynamic_hud:
                import hud_dynamic_placement
                hud_dynamic_placement.configure(directory, lifecycle, gateway, Kubernetes)
        elif warm_test:
            import warm_slice
            warm_slice.configure(directory,lifecycle,gateway)
        elif broker_test:
            import lifecycle_broker
            lifecycle_broker.configure(directory, lifecycle, gateway)
        elif booking_test:
            import booking_slice
            booking_slice.configure(directory, lifecycle, gateway, directory)
        elif renewal_test:
            import renewal_slice
            renewal_slice.configure(directory, lifecycle, gateway)
        else:
            configure(directory, lifecycle, gateway)
        session_test = os.environ.get("PILOT_TEST_SESSION_PLACEMENT") == "1"
        if session_test:
            from session_placement import configure as configure_session, configure_admission, verify as verify_session
            scopes = configure_session(lifecycle, gateway, Kubernetes)
            configure_admission(lifecycle, gateway, Kubernetes, os.environ.get("PILOT_FIXTURE_PORT", "18443"),
                                ssl.create_default_context(cafile=str(directory / "tls.crt")))
        if not (product_test or session_test or renewal_test or booking_test or broker_test or warm_test):
            import api_parity
            api_parity.configure(lifecycle)
        write_config(directory, lifecycle, gateway)
        env = {**os.environ, "KUBECONFIG": str(kubeconfig), "PYTHONDONTWRITEBYTECODE": "1",
               "PILOT_GATEWAY_CONFIG": str(directory / "gateway.json")}
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(name, None)

        def launch(args):
            process = subprocess.Popen(args, env=env)
            scope.callback(process.wait, timeout=10)
            scope.callback(process.terminate)
            return process

        process = launch([binary, str(directory / "lifecycle.json")])
        peer_config = directory / "peer.json"
        peer_config.write_text(json.dumps({**lifecycle, "socket": str(directory / "peer.sock")}))
        peer = None if product_test or session_test or renewal_test or warm_test else launch([binary, str(peer_config)])
        launch([sys.executable, __file__, "gateway"])

        def restart():
            nonlocal process
            if peer is not None:
                peer.terminate()
                peer.wait(timeout=10)
            process.terminate()
            process.wait(timeout=10)
            write_config(directory, lifecycle if product_test else {**lifecycle, "accept_new": False, "max_ttl_seconds": 60}, gateway)
            process = launch([binary, str(directory / "lifecycle.json")])

        if product_test:
            hud_product_slice.verify(directory, restart, Kubernetes if dynamic_hud else None)
            return

        if warm_test:
            warm_slice.verify(directory,Kubernetes,restart)
            return

        if broker_test:
            lifecycle_broker.verify(directory, gateway, Kubernetes)
            return

        if session_test:
            verify_session(directory, Kubernetes, scopes, restart)
            return

        if booking_test:
            booking_slice.verify_quota(directory)
            booking_slice.verify(directory, restart)
            return

        if renewal_test:
            renewal_slice.verify(directory, Kubernetes)
            return

        def outage(check):
            container = os.environ["PILOT_DYNAMODB_CONTAINER"]
            subprocess.run(["docker", "stop", "-t", "1", container], check=True, capture_output=True)
            try:
                check()
            finally:
                subprocess.run(["docker", "start", container], check=True, capture_output=True)

        def overlap():
            Kubernetes.review_barrier = threading.Barrier(2)

        def before_ready(run_id, state, ingress):
            import httpx

            name = "acp-" + run_id
            with httpx.Client(base_url=f"http://127.0.0.1:{kubernetes.server_port}", trust_env=False) as client:
                endpoint = f"/api/v1/namespaces/{NAMESPACE}/endpoints/{name}"
                wait_for(lambda: client.get(endpoint).status_code == 200)
            # Let reconciliation process the Service while its address is unreachable.
            wait_for(lambda: Kubernetes.worker_service_reads.get(name, 0) >= 3)
            assert state()["status"] == "pending"
            assert state()["endpoint"] is None
            assert ingress().status_code == 404
            Kubernetes.block_worker_service = False
            print("Unreachable worker Service kept a ready Pod pending and private ingress closed")

        def network_object():
            return deepcopy(Kubernetes.objects.get(
                f"/apis/networking.k8s.io/v1/namespaces/{NAMESPACE}/networkpolicies/acp-tenant-assignment"))

        def pod_object(name):
            return deepcopy(Kubernetes.objects.get(Kubernetes.pod_path(name)))

        api_parity.verify(directory, network_object, pod_object)
        smoke(directory, Kubernetes.pod_token, Kubernetes.replace, restart, outage,
              Kubernetes.cleanup, overlap=overlap, before_ready=before_ready,
              check_passports=lambda invoke, token, pod, claims: check_passports(
                  directory, gateway, invoke, token, pod, claims))
        assert Kubernetes.lost
        process.terminate()
        process.wait(timeout=10)
        write_config(directory, lifecycle, gateway)
        process = launch([binary, str(directory / "lifecycle.json")])
        revoke_in_flight(directory)
        for key in ("worker", "racing"):
            inspected = json.loads(subprocess.check_output(
                [binary, "inspect-local", endpoint, table, identity, TENANT, key], text=True))
            row, audit = inspected["row"], inspected["audit"]
            assert row["cleaned"] and row["closed"] and row["binding"] is None
            assert len(audit) == row["version"]
            assert all(event["run_id"] == row["resource"]["id"] for event in audit)
            assert all(set(event) <= {"run_id", "event", "at", "requestId", "caller", "jti",
                                     "pod_uid", "grant_id"} for event in audit)
            names = [event["event"] for event in audit]
            assert names[0] == "reserved" and names[-1] == "cleanup_completed"
            assert names.count("reserved") == 1
            grants = [event["grant_id"] for event in audit if event["event"] == "pod_bound"]
            if key == "worker":
                assert len(grants) == len(set(grants)) == 2
                assert names.count("passport_issued") == names.count("result_recorded") == 2
            else:
                assert not grants
        print("Persistent audit verified for both runs")
        process.terminate()
        process.wait(timeout=10)


if __name__ == "__main__":
    (run_gateway if sys.argv[1:] == ["gateway"] else main)()
