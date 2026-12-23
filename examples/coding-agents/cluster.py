"""Create and delete the local kind cluster that runs leased coding agents."""

import base64
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
STATE = Path(os.environ.get("FACTORY_STATE", ROOT / ".factory"))
CLUSTER = os.environ.get("FACTORY_CLUSTER", "coding-agents")
KUBECONFIG = STATE / "kubeconfig"
KIND = os.environ.get("KIND_BIN", "kind")
CALICO = "https://raw.githubusercontent.com/projectcalico/calico/v3.30.3/manifests/calico.yaml"
PROXY, PROVIDER = "coding-proxy", "scripted-provider"
CERTIFICATE_DAYS = 30
ORIGINS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}
KEYS = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}

# The control plane's fixtures read these when they are imported.
os.environ["KUBECONFIG"] = str(KUBECONFIG)
os.environ["PILOT_KUBE_CONTEXT"] = f"kind-{CLUSTER}"
sys.path.insert(0, str(ROOT / "test/fastapi-rust"))
from cluster_demo import apply_config, kube, kubectl  # noqa: E402
from config import AUDIENCE, BROKER, GATEWAY, NAMESPACE, SANDBOX, TENANT, credentials, inputs  # noqa: E402
from live_hosted import public_jwk  # noqa: E402


def harnesses():
    return json.loads((HERE / "harnesses.json").read_text())


def review_model():
    """An OpenAI-compatible server for self-review tools, such as one on your own network."""
    path = STATE / "review-model.json"
    return json.loads(path.read_text()) if path.exists() else None


def run(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, **options)


def docker(*command, **options):
    return run("docker", *command, **options)


def certificate(name, *hosts):
    names = ",".join(["IP:127.0.0.1", *(f"DNS:{host}" for host in hosts)])
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", CERTIFICATE_DAYS, "-subj", f"/CN={hosts[0]}",
        "-addext", f"subjectAltName={names}", "-addext", "basicConstraints=critical,CA:FALSE",
        "-keyout", STATE / f"{name}.key", "-out", STATE / f"{name}.crt",
        capture_output=True)


def build(dockerfile, context, tag, *arguments):
    extra = shlex.split(os.environ.get("FACTORY_BUILD_ARGS", ""))
    if ca := os.environ.get("PILOT_BUILD_CA"):
        extra += ["--secret", f"id=build_ca,src={ca}"]
    docker("build", *extra, *arguments, "-f", dockerfile, "-t", tag, context)


def load(tag):
    """Load an image and return the digest reference the node knows it by."""
    node, reference = f"{CLUSTER}-control-plane", f"docker.io/library/{tag}"
    run(KIND, "load", "docker-image", "--name", CLUSTER, tag)
    listing = docker("exec", node, "ctr", "-n", "k8s.io", "images", "ls", capture_output=True, text=True).stdout
    digest = next(row.split()[2] for row in listing.splitlines() if row.split()[:1] == [reference])
    pinned = f"{reference.rsplit(':', 1)[0]}@{digest}"
    docker("exec", node, "ctr", "-n", "k8s.io", "images", "tag", "--force", reference, pinned, stdout=subprocess.DEVNULL)
    return pinned


def retag(tag, name):
    docker("exec", f"{CLUSTER}-control-plane", "ctr", "-n", "k8s.io", "images", "tag", "--force",
           f"docker.io/library/{tag}", f"docker.io/library/{name}", stdout=subprocess.DEVNULL)


def apply(*items):
    kube("apply", "-f", "-", payload=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(items)}))


def secret(name, files):
    return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name},
            "data": {key: base64.b64encode(value.encode()).decode() for key, value in files.items()}}


def service(name, port):
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
            "spec": {"selector": {"app": name}, "ports": [{"port": port}]}}


def deployment(name, image, port, *, labels=None, env=None, command=None):
    container = {
        "name": name, "image": image, "imagePullPolicy": "Never", "ports": [{"containerPort": port}],
        "env": [{"name": key, "value": value} for key, value in (env or {}).items()],
        "readinessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 1},
        "volumeMounts": [{"name": "config", "mountPath": "/run/config", "readOnly": True},
                         {"name": "state", "mountPath": "/state"}, {"name": "temporary", "mountPath": "/tmp"}],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]}},
        **({"command": command} if command else {}),
    }
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name}, "spec": {
        "replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": name}},
        "template": {"metadata": {"labels": {"app": name, **(labels or {})}}, "spec": {
            "automountServiceAccountToken": False, "containers": [container],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "fsGroup": 1000,
                                "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [{"name": "config", "secret": {"secretName": name}},
                        {"name": "state", "emptyDir": {}}, {"name": "temporary", "emptyDir": {}}]}}}}


def profile(name, image):
    trusted = (STATE / "tls.crt").read_text() + (STATE / f"{PROXY}.crt").read_text()
    return {"apiVersion": "agent-control-plane.io/v1alpha1", "kind": "AgentProfile", "metadata": {"name": name}, "spec": {
        "image": image, "workloadClass": "leased-worker", "inputContract": "http/v1", "resultContract": "sha256/v1",
        "policies": {"broker": BROKER, "sandbox": SANDBOX}, "port": 8080, "args": ["--ca", trusted],
        "workspace": {"sizeLimit": "4Gi"},
        "resources": {"requests": {"cpu": "250m", "memory": "512Mi"}, "limits": {"cpu": "2", "memory": "4Gi"}}}}


def policy(definitions):
    """Agents may call only the models listed in harnesses.json, and the review model if there is one."""
    allowed = {(item["provider"], model) for item in definitions.values() for model in item["models"]}
    if review := review_model():
        allowed.add(("review", review["model"]))
    return "\n".join(
        f'permit(principal, action == Broker::Action::"code", resource == Broker::Model::"{model}")\n'
        f'when {{ context.provider == "{provider}" }};'
        for provider, model in sorted(allowed))


def create_cluster():
    existing = run(KIND, "get", "clusters", capture_output=True, text=True).stdout.split()
    if CLUSTER in existing:
        run(KIND, "export", "kubeconfig", "--name", CLUSTER, "--kubeconfig", KUBECONFIG)
        if kubectl("get", "namespace", NAMESPACE, "--ignore-not-found", "-o", "name"):
            raise SystemExit("The factory is already up. Run `factory.py down` first to rebuild it.")
    else:
        settings = {"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4",
                    "networking": {"disableDefaultCNI": True, "podSubnet": "192.168.0.0/16"}}
        run(KIND, "create", "cluster", "--name", CLUSTER, "--kubeconfig", KUBECONFIG, "--config", "-",
            input=json.dumps(settings), text=True)
    # kind's default network does not isolate Pods in every version. Calico enforces the lease's egress policy.
    kubectl("apply", "-f", CALICO)
    run("kubectl", "-n", "kube-system", "rollout", "status", "daemonset/calico-node", "--timeout=900s")
    run("kubectl", "-n", "kube-system", "rollout", "status", "deployment/coredns", "--timeout=120s")


def bootstrap_store():
    kube("rollout", "status", "statefulset/dynamodb", "--timeout=300s")
    endpoint, table = f"http://dynamodb.{NAMESPACE}.svc:8000", "coding-agents"
    apply({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "bootstrap-store"}, "spec": {
        "backoffLimit": 0, "template": {"metadata": {"labels": {"app": "acp-rust-pilot"}}, "spec": {
            "automountServiceAccountToken": False, "restartPolicy": "Never", "containers": [{
                "name": "bootstrap", "image": "acp-rust-lifecycle:dev", "imagePullPolicy": "Never",
                "command": ["acp-pilot-lifecycle", "bootstrap-local", endpoint, table]}]}}}})
    kube("wait", "--for=condition=Complete", "--timeout=120s", "job/bootstrap-store")
    identity = kube("logs", "job/bootstrap-store")
    kube("delete", "job/bootstrap-store", "--wait=true")
    return endpoint, table, identity


def proxy_config(gateway, scripted):
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key((STATE / "signing.key").read_bytes(), password=None)
    files = {"api.crt": (STATE / "tls.crt").read_text(), "broker": (STATE / "broker").read_text(),
             "dispatch": (STATE / "dispatch").read_text(), "tls.crt": (STATE / f"{PROXY}.crt").read_text(),
             "tls.key": (STATE / f"{PROXY}.key").read_text(),
             "jwks.json": json.dumps({"keys": [public_jwk(key, gateway["kid"])]})}
    upstreams = {}
    for provider, origin in ORIGINS.items():
        value = (STATE / "provider-key").read_text() if scripted else os.environ.get(KEYS[provider])
        if value:
            files[f"{provider}.key"] = value
            upstreams[provider] = {"key_file": f"/run/config/{provider}.key",
                                   "origin": f"https://{PROVIDER}.{NAMESPACE}.svc:8443" if scripted else origin}
    if review := review_model():
        files["review.key"] = (
            (STATE / "provider-key").read_text() if scripted else os.environ.get("REVIEW_MODEL_KEY", "none"))
        upstreams["review"] = {"key_file": "/run/config/review.key", "origin": review["origin"],
                               "params": review["params"]}
    hosts = {host for item in harnesses().values() for host in item.get("subscription", {}).get("hosts", ())}
    config = {
        "state": "/state/runs", "dispatch_token_file": "/run/config/dispatch", "upstreams": upstreams,
        "tls_cert_file": "/run/config/tls.crt", "tls_key_file": "/run/config/tls.key",
        "tunnel_hosts": {host: {"host": f"{PROVIDER}.{NAMESPACE}.svc", "port": 8443} if scripted
                         else {"host": host, "port": 443} for host in sorted(hosts)},
        "admission": {"issuer": gateway["issuer"], "audience": AUDIENCE, "origin": f"https://{GATEWAY}:8443",
                      "caFile": "/run/config/api.crt", "keysFile": "/run/config/jwks.json",
                      "tokenFile": "/run/config/broker", "engineSocket": "/tmp/dogwood.sock"},
    }
    if scripted:
        files["upstream.crt"] = (STATE / f"{PROVIDER}.crt").read_text()
        config["upstream_ca_file"] = "/run/config/upstream.crt"
    return {**files, "config.json": json.dumps(config)}


def up(scripted=False):
    definitions = harnesses()
    if not scripted:
        for provider in sorted({item["provider"] for item in definitions.values()}):
            if not os.environ.get(KEYS[provider]):
                print(f"{KEYS[provider]} is not set. {provider} harnesses will need --auth NAME=subscription.")
    STATE.mkdir(mode=0o700, exist_ok=True)
    if scripted:
        review = {"origin": f"https://{PROVIDER}.{NAMESPACE}.svc:8443", "model": "scripted-reviewer"}
        params = {}
    else:
        review = {"origin": os.environ.get("REVIEW_MODEL_ORIGIN", "").rstrip("/"),
                  "model": os.environ.get("REVIEW_MODEL", "")}
        params = json.loads(os.environ.get("REVIEW_MODEL_PARAMS", "{}"))
    if all(review.values()):
        (STATE / "review-model.json").write_text(json.dumps({**review, "params": params}))
    else:
        print("REVIEW_MODEL_ORIGIN and REVIEW_MODEL are not both set, so self-review tools have no model.")
    create_cluster()

    for target, name in [("lifecycle", "acp-rust-lifecycle"), ("gateway", "acp-fastapi-gateway")]:
        build(ROOT / "pilot/Dockerfile", ROOT, f"{name}:factory", "--target", target)
        load(f"{name}:factory")
        retag(f"{name}:factory", f"{name}:dev")
    build(HERE / "proxy/Dockerfile", ROOT, f"{PROXY}:factory")
    proxy_image = load(f"{PROXY}:factory")
    base = ["--build-arg", f"BASE_IMAGE={os.environ['FACTORY_BASE_IMAGE']}"] if "FACTORY_BASE_IMAGE" in os.environ else []
    if "FACTORY_REVIEW_INSTALL" in os.environ:
        base += ["--build-arg", f"REVIEW_INSTALL={os.environ['FACTORY_REVIEW_INSTALL']}"]
    images = {}
    for name, item in definitions.items():
        build(HERE / "worker/Dockerfile", HERE / "worker", f"agent-{name}:factory", *base,
              "--build-arg", f"HARNESS_INSTALL={item['install']}")
        images[name] = load(f"agent-{name}:factory")

    kubectl("apply", "-k", "deploy/model-platform/environments/fastapi-rust-local")
    kubectl("wait", "--for=condition=Established", "--timeout=30s", "crd/agentprofiles.agent-control-plane.io",
            "crd/agentruns.agent-control-plane.io")
    kubectl("patch", "clusterrole/acp-rust-local-pilot", "--type=json", "-p", json.dumps([
        {"op": "replace", "path": "/rules/1/resourceNames", "value": list(definitions)}]))
    credentials(STATE)
    (STATE / "dispatch").write_text(secrets.token_urlsafe(32))
    (STATE / "provider-key").write_text("sk-" + secrets.token_urlsafe(24))
    certificate("tls", GATEWAY)
    certificate(PROXY, f"{PROXY}.{NAMESPACE}.svc")
    uids = {}
    for name, image in images.items():
        kubectl("apply", "-f", "-", payload=json.dumps(profile(name, image)))
        uids[name] = kubectl("get", f"agentprofile/{name}", "-o", "jsonpath={.metadata.uid}")

    issuer = json.loads(kubectl("get", "--raw", "/.well-known/openid-configuration"))["issuer"]
    endpoint, table, identity = bootstrap_store()
    primary, *others = uids
    lifecycle, gateway = inputs(uids[primary], issuer, endpoint, table, Path("/etc/pilot"),
                                Path("/run/pilot/lifecycle.sock"), identity)
    content = policy(definitions)
    digest = sha256(content.encode()).hexdigest()
    lifecycle["broker_policy"]["sha256"] = digest
    gateway["broker_policy"].update(sha256=digest, media_type="text/plain", content=content)
    lifecycle.update(profile=primary, runtime_profiles={name: uids[name] for name in others},
                     proxy_url=f"https://{PROXY}.{NAMESPACE}.svc:8080",
                     proxy_deadline=(datetime.now(timezone.utc) + timedelta(days=CERTIFICATE_DAYS)).isoformat())
    apply_config(STATE, lifecycle, gateway)

    if scripted:
        from verify import SCRIPT

        certificate(PROVIDER, f"{PROVIDER}.{NAMESPACE}.svc",
                    *(host for item in definitions.values() for host in item.get("subscription", {}).get("hosts", ())))
        apply(secret(PROVIDER, {"provider.py": (HERE / "demo/provider.py").read_text(),
                                "key": (STATE / "provider-key").read_text(),
                                "tls.crt": (STATE / f"{PROVIDER}.crt").read_text(),
                                "tls.key": (STATE / f"{PROVIDER}.key").read_text()}),
              service(PROVIDER, 8443),
              deployment(PROVIDER, proxy_image, 8443, env=SCRIPT,
                         command=["python", "/run/config/provider.py", "/run/config"]))
        kube("rollout", "status", f"deployment/{PROVIDER}", "--timeout=120s")
    kube("rollout", "status", "deployment/acp-rust-pilot", "--timeout=180s")
    apply(secret(PROXY, proxy_config(gateway, scripted)), service(PROXY, 8080),
          deployment(PROXY, proxy_image, 8080, env={"CODING_PROXY_CONFIG": "/run/config/config.json",
                                                    "PROXY_ID": lifecycle["proxy_id"]},
                     labels={"agent-control-plane.io/instance": lifecycle["proxy_id"]}))
    kube("rollout", "status", f"deployment/{PROXY}", "--timeout=120s")
    print(f"The factory is up with {', '.join(definitions)}. It is valid for {CERTIFICATE_DAYS} days.")


def down():
    run(KIND, "delete", "cluster", "--name", CLUSTER, "--kubeconfig", KUBECONFIG)
    # Subscription sign-ins outlive the cluster, so a rebuilt one can use them.
    for path in STATE.iterdir() if STATE.exists() else ():
        if path.is_file():
            path.unlink()


@contextmanager
def forward(name, port):
    """Forward a loopback port and restart kubectl when its connection drops."""
    log = STATE / f"forward-{name}-{os.getpid()}.log"
    process, local = None, None

    def address():
        nonlocal process, local
        if process is None or process.poll() is not None:
            with log.open("w") as output:
                process = subprocess.Popen(["kubectl", "-n", NAMESPACE, "port-forward", f"service/{name}",
                                            f"{local or ''}:{port}"], stdout=output, stderr=output)
            deadline = time.monotonic() + 30
            while "Forwarding from 127.0.0.1:" not in (text := log.read_text()):
                if process.poll() is not None or time.monotonic() > deadline:
                    raise OSError(f"Could not reach {name}: {text.strip()}")
                time.sleep(0.1)
            local = int(text.split("Forwarding from 127.0.0.1:")[1].split()[0])
        return f"https://127.0.0.1:{local}"

    try:
        yield address
    finally:
        if process is not None:
            process.terminate()
            process.wait(timeout=10)
        log.unlink(missing_ok=True)


def require_tools():
    missing = [tool for tool in ("docker", KIND, "kubectl", "openssl", "git") if not shutil.which(tool)]
    if missing:
        raise SystemExit("Install these first: " + ", ".join(missing))
