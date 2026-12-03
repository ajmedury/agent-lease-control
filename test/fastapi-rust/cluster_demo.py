"""Deploy and exercise the pilot on the disposable cluster selected by the runner."""

import json
import os
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID, uuid4

from live_session import ingress_diagnostics
from passport_slice import POLICY_BROKERS, configure_standalone
from config import NAMESPACE, credentials, inputs, profile, write_config
from smoke import wait_for
import httpx

ROOT = Path(__file__).resolve().parents[2]
CONTEXT = os.environ["PILOT_KUBE_CONTEXT"]
KUBECONFIG = os.environ["KUBECONFIG"]
OVERLAY = "deploy/model-platform/environments/fastapi-rust-local"


def kubectl(*args, payload=None):
    return subprocess.run(
        ["kubectl", "--kubeconfig", KUBECONFIG, "--context", CONTEXT, *args],
        check=True, input=payload, stdout=subprocess.PIPE, text=True, cwd=ROOT,
    ).stdout.strip()


def kube(*args, **kwargs):
    return kubectl("-n", NAMESPACE, *args, **kwargs)


@contextmanager
def port_forward(name, ports):
    with tempfile.TemporaryFile(mode="w+") as log:
        process = subprocess.Popen(
            ["kubectl", "--kubeconfig", KUBECONFIG, "--context", CONTEXT, "-n",
             NAMESPACE, "port-forward", name, ports], cwd=ROOT, stdout=log, stderr=log,
        )
        try:
            try:
                def listening():
                    log.seek(0)
                    if process.poll() is not None:
                        raise RuntimeError(log.read())
                    return "Forwarding from 127.0.0.1:" in log.read()
                wait_for(listening, 30)
            except BaseException:
                log.seek(0)
                print(log.read())
                raise
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def apply_config(directory, lifecycle, gateway, *, lifecycle_only=False):
    hosted_files = ["hosted.key"] if gateway.get("litellm") else []
    write_config(directory, lifecycle, gateway)
    secrets = [
        ("acp-rust-lifecycle", ["lifecycle.json", "internal", "dynamic-broker", "validate-policy",
                                *(["renewal.der"] if lifecycle.get("renewal") else [])]),
        ("acp-fastapi-gateway", ["gateway.json", "internal", "dynamic-broker", "broker", "manager", "other", "sandbox-gateway",
                                "signing.key", "tls.crt", "tls.key", *POLICY_BROKERS, *hosted_files,
                                *(["booking-inbox"] if gateway.get("booking") else [])]),
    ]
    for name, files in (secrets[:1] if lifecycle_only else secrets):
        manifest = kube("create", "secret", "generic", name, "--dry-run=client", "-o", "json",
                        *(f"--from-file={directory / filename}" for filename in files))
        kube("apply", "-f", "-", payload=manifest)


def main():
    import live_hud
    import live_renewal

    table = "runtime-proxy-" + uuid4().hex
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        kubectl("apply", "-k", OVERLAY)
        kubectl("wait", "--for=condition=Established", "--timeout=30s",
                "crd/agentruns.agent-control-plane.io", "crd/agentprofiles.agent-control-plane.io",
                "crd/tenantsessions.agent-control-plane.io")
        worker_profile = profile()
        live_hud.profile(worker_profile)
        kubectl("apply", "-f", "-", payload=json.dumps(worker_profile))
        uid = kubectl("get", "agentprofile/acp-rust-fixture", "-o", "jsonpath={.metadata.uid}")
        issuer = json.loads(kubectl("get", "--raw", "/.well-known/openid-configuration"))["issuer"]
        kube("rollout", "status", "statefulset/dynamodb", "--timeout=120s")
        endpoint = f"http://dynamodb.{NAMESPACE}.svc:8000"
        job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "bootstrap-store"},
               "spec": {"backoffLimit": 0, "template": {
                   "metadata": {"labels": {"app": "acp-rust-pilot"}},
                   "spec": {"automountServiceAccountToken": False, "restartPolicy": "Never",
                            "containers": [{"name": "bootstrap", "image": "acp-rust-lifecycle:dev",
                                            "imagePullPolicy": "Never",
                                            "command": ["acp-pilot-lifecycle", "bootstrap-local", endpoint, table]}]}}}}
        kube("create", "-f", "-", payload=json.dumps(job))
        kube("wait", "--for=condition=Complete", "--timeout=120s", "job/bootstrap-store")
        store_identity = kube("logs", "job/bootstrap-store")
        kube("delete", "job/bootstrap-store", "--wait=true")
        print(f"Bootstrapped and pinned disposable DynamoDB table {table}, store {UUID(store_identity)}", flush=True)
        lifecycle, gateway = inputs(uid, issuer, f"http://dynamodb.{NAMESPACE}.svc:8000", table,
                                    Path("/etc/pilot"), Path("/run/pilot/lifecycle.sock"), store_identity)
        credentials(directory)
        configure_standalone(lifecycle, gateway, Path("/etc/pilot"))
        live_renewal.configure(directory, lifecycle, gateway, kube)
        lifecycle["renewal"]["ingress_image"] = "acp-fastapi-gateway:dev"
        live_hud.configure(directory, lifecycle, gateway, kube)
        apply_config(directory, lifecycle, gateway)
        kube("rollout", "status", "deployment/acp-rust-pilot", "--timeout=120s")
        port = os.environ.get("PILOT_FIXTURE_PORT", "18443")
        with port_forward("service/acp-fastapi-gateway", f"{port}:8443"):
            live_hud.verify(directory, kube, port_forward, lambda pod, reason:
                            ingress_diagnostics(kubectl, NAMESPACE, pod, reason))
        claim = "persistentvolumeclaim/data-dynamodb-0"
        volume = kube("get", claim, "-o", "jsonpath={.spec.volumeName}")
        assert volume
        kube("delete", "deployment/acp-rust-pilot", "statefulset/dynamodb", "--timeout=90s")
        kube("delete", claim, "--timeout=90s")
        wait_for(lambda: not kubectl("get", f"pv/{volume}", "-o", "name", "--ignore-not-found"), 90)
        print("Runtime and Guardrail Proxy demo passed; disposable store removed.")


if __name__ == "__main__":
    main()
