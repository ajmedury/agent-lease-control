"""Run the dedicated, HTTPS-only pilot gateway."""

import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
from uuid import UUID

import httpx
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from access import Invoker, install_access
from app import Manager, create_app
from aws_access import AwsSigner, broker_server


def build(upstream_transport=None):
    config = json.loads(Path(os.environ["PILOT_GATEWAY_CONFIG"]).read_text())
    token = Path(config["internal_token_file"]).read_text().strip()
    lifecycle = httpx.AsyncClient(base_url="http://lifecycle",
        transport=httpx.AsyncHTTPTransport(uds=config["socket"]), trust_env=False)
    # Service addresses can be reassigned. Resolve each call's binding and
    # open a fresh connection to its Service.
    upstream = httpx.AsyncClient(timeout=10.0, trust_env=False, transport=upstream_transport,
                                 limits=httpx.Limits(max_keepalive_connections=0))
    managers = {}
    invokers = {}
    for entry in config["identities"]:
        credential = Path(entry["token_file"]).read_text().strip()
        if not credential or credential in managers:
            raise ValueError("Empty or repeated identity credential")
        manager = Manager(entry["name"], frozenset(entry["tenants"]), frozenset(entry["roles"]))
        managers[credential] = manager
        invokers[credential] = Invoker(manager, frozenset(entry.get("agents", [])), entry.get("grant_audience"))
    key = serialization.load_pem_private_key(Path(config["signing_key_file"]).read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("A 2048-bit or larger RSA key is required")
    warm = None
    @asynccontextmanager
    async def lifespan(_):
        async with lifecycle, upstream:
            pump = asyncio.create_task(warm.pump()) if warm else None
            try:
                yield
            finally:
                if pump:
                    pump.cancel()
                    await asyncio.gather(pump, return_exceptions=True)

    app = create_app(config["tenant"], managers, token, lifecycle, lifespan=lifespan, booking=config.get("booking", False))
    if "warm_sessions" in config:
        from warm_gateway import install
        warm = install(app, config["warm_sessions"], managers, token, lifecycle, config["tenant"])
    if "hud_enrollment_file" in config:
        from hud_product import install as install_hud_product
        install_hud_product(app, config["hud_enrollment_file"], config["tenant"], token, lifecycle, warm)
    dynamic_key = Path(config["dynamic_broker_key_file"]).read_bytes() if config.get("dynamic_broker_key_file") else None
    if dynamic_key is not None and len(dynamic_key) < 32:
        raise ValueError("Dynamic broker key must contain at least 32 bytes")
    install_access(app, tenant=config["tenant"], namespace=config["namespace"], domain=config["agent_domain"],
        internal_token=token, lifecycle=lifecycle, upstream=upstream, invokers=invokers,
        broker_token=Path(config["broker_token_file"]).read_text().strip(), proxy_id=UUID(config["proxy_id"]),
        audience=config["audience"], issuer=config["issuer"], kid=config["kid"], signing_key=key,
        broker_policy=config["broker_policy"], sandbox_policies=tuple(config.get("sandbox_policies", ())), dynamic_broker_key=dynamic_key,
        standalone_enabled=config.get("standalone_enabled", False),
        retained_keys=tuple(config.get("retained_passport_keys", ())),
        aws_signer=AwsSigner(config["aws_broker"]) if "aws_broker" in config else None,
        session_namespaces=tuple(config.get("session_namespaces", ())),
        session_write_admission=config.get("session_write_admission", False),
        hosted_config=config.get("litellm"))
    return app, config


async def serve_gateway(app, config, *, host="0.0.0.0", port=8443):
    gateway = uvicorn.Server(uvicorn.Config(app, host=host, port=port,
        ssl_certfile=config["tls_cert_file"], ssl_keyfile=config["tls_key_file"],
        proxy_headers=False, access_log=False))
    servers = [gateway]
    if "aws_broker" in config:
        servers.append(broker_server(config["aws_broker"], config["socket"],
            Path(config["internal_token_file"]).read_text().strip()))
    if config.get("booking_dispatch_socket"):
        from booking import dispatch_server
        servers.append(dispatch_server(config))
    async with asyncio.TaskGroup() as group:
        tasks = [group.create_task(server.serve()) for server in servers]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for server in servers:
            server.should_exit = True


if __name__ == "__main__":
    app, config = build()
    asyncio.run(serve_gateway(app, config))
