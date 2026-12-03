"""Generate disposable credentials and matching gateway/lifecycle settings."""

import json
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

TENANT = "rust-pilot"
NAMESPACE = "acp-rust-local"
PROFILE = "acp-rust-fixture"
DOMAIN = "agents.test"
GATEWAY = f"acp-fastapi-gateway.{NAMESPACE}.svc"
AUDIENCE = "urn:agent-runtime:guardrail-proxy:rust-fixture"
EXCHANGE = "urn:agent-control-plane:exchange:rust-fixture"
BROKER = {"key": "tools", "version": 1}
SANDBOX = {"key": "sandbox", "version": 1}
WORKER_IMAGE = "python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"


def inputs(profile_uid, issuer, endpoint, table, root, socket, store_identity):
    proxy = str(uuid4())

    def pin(engine):
        return {"id": str(uuid4()), "version": 1, "engine": engine, "sha256": "a" * 64}

    content = '{"allow":[]}'
    broker_pin = {**pin("dogwood"), "sha256": sha256(content.encode()).hexdigest()}
    sandbox_versions = []
    sandbox_id = str(uuid4())
    for version, text in enumerate(("allow: []\n", "allow: []\n# second version\n"), 1):
        sandbox_versions.append({"id": sandbox_id, "engine": "openshell", "version": version,
                                 "sha256": sha256(text.encode()).hexdigest(), "content": text,
                                 "media_type": "application/yaml", "tenant_id": TENANT})
    sandbox_pin = {key: sandbox_versions[0][key] for key in ("id", "engine", "version", "sha256")}
    openshift = {"podSelector": {"matchLabels": {"fixture": "none"}, "matchExpressions": [
        {"key": "agent-control-plane.io/run", "operator": "Exists"}]},
                 "policyTypes": ["Ingress"], "ingress": []}
    proxy_code = ("import os; from http.server import HTTPServer, SimpleHTTPRequestHandler; "
                  "HTTPServer(('0.0.0.0',int(os.environ['PORT'])), SimpleHTTPRequestHandler).serve_forever()")
    lifecycle = {
        "policy_validators": {"dogwood": str(root / "validate-policy"), "openshift": [openshift]},
        "dynamic_proxy": {"image": WORKER_IMAGE, "command": ["python"], "args": ["-B", "-c", proxy_code],
                          "broker_key_file": str(root / "dynamic-broker")},
        "tenant": TENANT, "namespace": NAMESPACE, "profile": PROFILE, "profile_uid": profile_uid,
        "service_account": "leased-worker", "exchange_audience": EXCHANGE,
        "kubernetes_issuer": issuer, "cluster_id": "rust-fixture", "audience": AUDIENCE,
        "agent_domain": DOMAIN, "proxy_key": "reserved", "proxy_id": proxy,
        "proxy_deadline": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "broker_selector": BROKER, "sandbox_selector": SANDBOX,
        "broker_policy": broker_pin, "sandbox_policy": sandbox_pin,
        "proxy_url": f"http://fixture-broker.{NAMESPACE}.svc:8080", "proxy_namespace": NAMESPACE,
        "proxy_port": 8080, "passport_url": f"https://{GATEWAY}:8443",
        "gateway_namespace": NAMESPACE, "accept_new": True,
        "dynamo_endpoint": endpoint, "dynamo_table": table, "dynamo_store_identity": store_identity,
        "socket": str(socket), "internal_token_file": str(root / "internal"),
    }
    gateway = {
        "tenant": TENANT, "namespace": NAMESPACE, "agent_domain": DOMAIN, "proxy_id": proxy,
        "broker_policy": {**broker_pin, "content": content, "media_type": "application/json", "tenant_id": TENANT},
        "sandbox_policies": sandbox_versions, "dynamic_broker_key_file": str(root / "dynamic-broker"),
        "audience": AUDIENCE, "issuer": f"https://{GATEWAY}:8443", "kid": "rust-fixture",
        "socket": str(socket), "internal_token_file": str(root / "internal"),
        "signing_key_file": str(root / "signing.key"), "broker_token_file": str(root / "broker"),
        "tls_cert_file": str(root / "tls.crt"), "tls_key_file": str(root / "tls.key"),
        "identities": [
            {"name": "fixture-manager", "tenants": [TENANT], "roles": ["manager", "agent-invoker", "policy-publisher", "tenant-operator"],
             "agents": ["*"], "token_file": str(root / "manager")},
            {"name": "sandbox-gateway", "tenants": [TENANT], "roles": ["gateway"],
             "token_file": str(root / "sandbox-gateway")},
            {"name": "other", "tenants": ["another"], "roles": ["manager", "agent-invoker"],
             "agents": ["*"], "token_file": str(root / "other")},
        ],
    }
    return lifecycle, gateway


def credentials(directory):
    for name in ("internal", "broker", "manager", "other", "sandbox-gateway", "dynamic-broker",
                 "standalone-broker", "wrong-tenant-broker", "wrong-audience-broker", "wrong-role-broker"):
        (directory / name).write_text(secrets.token_urlsafe(32))
    validator = directory / "validate-policy"
    validator.write_text("""#!/bin/sh
IFS= read -r policy
case "$policy" in
    valid*) exit 0 ;;
    outage*) exit 1 ;;
    *) exit 2 ;;
esac
""")
    validator.chmod(0o755)
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-out", str(directory / "signing.key")], check=True, capture_output=True)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={GATEWAY}", "-addext", f"subjectAltName=IP:127.0.0.1,DNS:{GATEWAY},DNS:*.{DOMAIN}",
        "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.crt"),
    ], check=True, capture_output=True)


def write_config(directory, lifecycle, gateway):
    (directory / "lifecycle.json").write_text(json.dumps(lifecycle))
    (directory / "gateway.json").write_text(json.dumps(gateway))


def profile():
    worker = """import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Worker(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "authorized": bool(self.headers.get("Authorization"))}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
ThreadingHTTPServer(("0.0.0.0", int(os.environ["PORT"])), Worker).serve_forever()
"""
    return {"apiVersion": "agent-control-plane.io/v1alpha1", "kind": "AgentProfile",
            "metadata": {"name": PROFILE}, "spec": {
                "image": WORKER_IMAGE, "workloadClass": "leased-worker", "inputContract": "http/v1",
                "resultContract": "sha256/v1", "policies": {"broker": BROKER, "sandbox": SANDBOX},
                "port": 8080, "command": ["python"], "args": ["-B", "-c", worker],
                "resources": {"limits": {"cpu": "250m", "memory": "128Mi"}},
            }}
