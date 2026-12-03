"""Install the genuine Runtime, lifecycle-chat broker and isolated recording provider in kind."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess

from cryptography.hazmat.primitives import serialization
from config import AUDIENCE, GATEWAY, NAMESPACE, TENANT, WORKER_IMAGE
from live_hosted import public_jwk

ROOT = Path(__file__).resolve().parents[2]
BROKER = "hud-broker"
PROVIDER = "hud-provider"
QUERY = "agentcore-web-search-overview"
DENIED = "denied-catalog-query"
TIMEOUT = "fixture-delayed-query"
ALIAS = "synthetic-meeting-hud"
KEY = "hud-worker"


def host(name):
    return f"{name}.{NAMESPACE}.svc"


def profile(resource, *, bedrock=False):
    resource["spec"].update(
        image=os.environ["PILOT_HUD_RUNTIME_IMAGE"],
        command=["/usr/bin/env"],
        args=[
            f"MEETING_HUD_MODEL_ALIAS={ALIAS}",
            *(
                ["MEETING_HUD_WEB_SEARCH_ENABLED=false", "MEETING_HUD_MAX_TOKENS=256"]
                if bedrock
                else ["MEETING_HUD_WEB_SEARCH_ENABLED=true"]
            ),
            "MEETING_HUD_SIGNING_KEY_FILE=/run/meeting-hud/assignment.key",
            "MEETING_HUD_BROKER_CA_FILE=/run/meeting-hud/broker.crt",
            "python",
            "/app/meeting_hud.py",
        ],
    )


def configure(directory, lifecycle, gateway, kube, *, bedrock=None):
    # Operator-owned per-worker material. The broker credential and TLS private keys are separate.
    lifecycle["renewal"]["runtime_secret"] = "hud-runtime"
    lifecycle["proxy_url"] = f"https://{host(BROKER)}:8080"
    policy = (
        f'permit(principal == Broker::Agent::"{TENANT}/{KEY}", action == Broker::Action::"chat", '
        f'resource == Broker::Model::"{ALIAS}") when {{ context.argumentCount == 2 && context.maxTokens <= 128 }};\n'
        f'permit(principal == Broker::Agent::"{TENANT}/{KEY}", action == Broker::Action::"web_search", '
        f'resource == Broker::WebSearchQuery::"{QUERY}") when {{ context.maxResults <= 3 }};'
    )
    policy += (
        f'\npermit(principal == Broker::Agent::"{TENANT}/{KEY}", action == Broker::Action::"web_search", '
        f'resource == Broker::WebSearchQuery::"{TIMEOUT}") when {{ context.maxResults <= 3 }};'
    )
    if bedrock:
        policy = (
            f'permit(principal == Broker::Agent::"{TENANT}/{KEY}", action == Broker::Action::"chat", '
            f'resource == Broker::Model::"{ALIAS}") when {{ context.argumentCount == 2 && context.maxTokens == 256 }};'
        )
    digest = hashlib.sha256(policy.encode()).hexdigest()
    lifecycle["broker_policy"]["sha256"] = digest
    gateway["broker_policy"].update(sha256=digest, media_type="text/plain", content=policy)
    directory.joinpath("hud-signing").write_text(secrets.token_hex(32))
    provider_key = bedrock.alias_key() if bedrock else "sk-" + secrets.token_urlsafe(24)
    for name in [BROKER, PROVIDER]:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                f"/CN={name}",
                "-addext",
                f"subjectAltName=DNS:{host(name)},IP:127.0.0.1",
                "-keyout",
                str(directory / f"{name}.key"),
                "-out",
                str(directory / f"{name}.crt"),
            ],
            check=True,
            capture_output=True,
        )
    key = serialization.load_pem_private_key((directory / "signing.key").read_bytes(), password=None)
    config = {
        "mode": "lifecycle-chat",
        "allowedTools": [],
        "maxTokens": 256 if bedrock else 128,
        "providerTimeoutMs": 5000 if bedrock else 3500,
        "webSearch": {
            "enabled": True,
            "agentCoreEnabled": False,
            "catalog": {
                q: {
                    "query": "synthetic delayed search" if q == TIMEOUT else "synthetic AgentCore overview",
                    "domains": ["docs.aws.amazon.com"],
                }
                for q in (QUERY, DENIED, TIMEOUT)
            },
        },
        "litellm": {
            "enabled": True,
            "endpoint": f"https://{host(PROVIDER)}:8443/v1/chat/completions",
            "caFile": "/run/lifecycle/provider.crt",
            "tenants": {TENANT: {"team": "synthetic", "aliases": [ALIAS]}},
            "virtualKeyFiles": {TENANT: {ALIAS: "/run/lifecycle/provider.key"}},
        },
        "admission": {
            "issuer": gateway["issuer"],
            "audience": AUDIENCE,
            "origin": f"https://{GATEWAY}:8443",
            "caFile": "/run/lifecycle/api.crt",
            "keysFile": "/run/lifecycle/jwks.json",
            "tokenFile": "/run/lifecycle/broker",
            "engineSocket": "/tmp/dogwood.sock",
        },
    }

    if bedrock:
        config.pop("webSearch")

    def apply(kind, name, **fields):
        kube(
            "apply",
            "-f",
            "-",
            payload=json.dumps({"apiVersion": "v1", "kind": kind, "metadata": {"name": name}, **fields}),
        )

    def secret(name, files):
        apply("Secret", name, data={k: base64.b64encode(v.encode()).decode() for k, v in files.items()})

    secret(
        "hud-runtime",
        {
            "assignment.key": (directory / "hud-signing").read_text(),
            "broker.crt": (directory / f"{BROKER}.crt").read_text(),
        },
    )
    broker_files = {
        "api.crt": (directory / "tls.crt").read_text(),
        "provider.crt": (directory / f"{PROVIDER}.crt").read_text(),
        "provider.key": provider_key,
        "broker": (directory / "broker").read_text(),
        "jwks.json": json.dumps({"keys": [public_jwk(key, gateway["kid"])]}),
    }
    if not bedrock:
        broker_files["serve_recording.py"] = Path(__file__).with_name("hud_broker_observer.py").read_text()
        broker_files["pinned_recording.py"] = Path(__file__).with_name("pinned_recording.py").read_text()
    for name, port in [(BROKER, 8080), (PROVIDER, 8443)]:
        files = (
            broker_files
            if name == BROKER
            else {"provider.py": (ROOT / "test/meeting-hud/orbstack-bridge.py").read_text()}
            if bedrock
            else {
                "provider.key": provider_key,
                "provider.py": Path(__file__).with_name("hud_provider.py").read_text(),
            }
        )
        secret(
            name,
            {
                **files,
                "tls.crt": (directory / f"{name}.crt").read_text(),
                "tls.key": (directory / f"{name}.key").read_text(),
            },
        )
        apply("Service", name, spec={"selector": {"app": name}, "ports": [{"port": port}]})
    pod_spec = {"automountServiceAccountToken": False, "restartPolicy": "Never"}

    def pod(name, image, command, volume, port, env, labels):
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "labels": {"app": name, **labels}},
            "spec": {
                **pod_spec,
                "containers": [
                    {
                        "name": name,
                        "image": image,
                        "command": command,
                        "env": env,
                        "readinessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 1},
                        "volumeMounts": [{"name": "fixture", "mountPath": volume, "readOnly": True}],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "runAsNonRoot": True,
                            "runAsUser": 1000,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    }
                ],
                "volumes": [{"name": "fixture", "secret": {"secretName": name}}],
            },
        }

    provider = pod(PROVIDER, WORKER_IMAGE, ["python", "/fixture/provider.py"], "/fixture", 8443, [], {})
    if bedrock:
        provider["spec"]["containers"][0]["env"] = [
            {"name": "SMOKE_GATEWAY_HOST", "value": bedrock.gateway_host},
            {"name": "SMOKE_GATEWAY_TIMEOUT_SECONDS", "value": "6"},
        ]
    env = {
        "BROKER_LIFECYCLE_CONFIG": json.dumps(config),
        "BROKER_SECRETS": "/run/lifecycle",
        "PROXY_ID": lifecycle["proxy_id"],
        "MEETING_HUD_DISPOSABLE_FIXTURE": "0" if bedrock else "1",
        "MEETING_HUD_SEARCH_OUTCOME": "success",
    }
    broker = pod(
        BROKER,
        os.environ["PILOT_HUD_BROKER_IMAGE"],
        ["/usr/local/bin/lifecycle-broker"],
        "/run/lifecycle",
        8080,
        [{"name": k, "value": v} for k, v in env.items()],
        {"agent-control-plane.io/instance": lifecycle["proxy_id"]},
    )
    for item in [provider, broker]:
        kube("apply", "-f", "-", payload=json.dumps(item))
        kube("wait", "--for=condition=Ready", "pod/" + item["metadata"]["name"], "--timeout=100s")
    # The recording provider cannot contact any external service. Only this broker can send it traffic.
    kube(
        "apply",
        "-f",
        "-",
        payload=json.dumps(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": PROVIDER},
                "spec": {
                    "podSelector": {"matchLabels": {"app": PROVIDER}},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [
                        {"from": [{"podSelector": {"matchLabels": {"app": BROKER}}}], "ports": [{"port": 8443}]}
                    ],
                    "egress": bedrock.bridge_egress() if bedrock else [],
                },
            }
        ),
    )
