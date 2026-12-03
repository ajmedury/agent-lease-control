import base64
import json
import unittest

import httpx

from app import Manager, create_app


def worker_response():
    pin = {
        "id": "8a681e34-94cf-4908-ab61-8f20ad652963",
        "version": 1,
        "engine": "dogwood",
        "sha256": "a" * 64,
    }
    return {
        "id": "4f001bda-8141-40d6-a37e-bcfba5f839d8",
        "tenant_id": "acme",
        "key": "worker",
        "kind": "agents",
        "desired": "active",
        "status": "pending",
        "reason": "awaiting_reconciliation",
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "expires_at": "2026-01-01T00:01:00.000Z",
        "endpoint": None,
        "broker_policy": pin,
        "sandbox_policy": {**pin, "engine": "openshell"},
        "proxy_id": "81b0a566-090b-4e90-8375-7139f60e9f4c",
        "spec": {
            "ttl_seconds": 60,
            "guardrail_proxy_key": "proxy",
            "sandbox_policy": {"key": "sandbox", "version": 1},
            "runtime_profile": "worker-v1",
        },
    }


class GatewayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls = []

        def backend(request):
            self.calls.append(request)
            if self.unavailable:
                raise httpx.ConnectError("lifecycle unavailable", request=request)
            return httpx.Response(201, json=self.result)

        self.unavailable = False
        self.result = worker_response()
        lifecycle = httpx.AsyncClient(
            base_url="http://lifecycle", transport=httpx.MockTransport(backend),
        )
        self.addAsyncCleanup(lifecycle.aclose)
        app = create_app(
            "acme",
            {
                "manager": Manager("fixture", frozenset({"acme"}), frozenset({"manager"})),
                "invoker": Manager("other", frozenset({"acme"}), frozenset({"agent-invoker"})),
            },
            "internal-token-" * 3,
            lifecycle,
        )
        self.api = httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="https://api")
        self.addAsyncCleanup(self.api.aclose)

    async def test_forwards_only_authenticated_context(self):
        raw = b'{ "runtime_profile": "worker-v1" }'
        response = await self.api.put(
            "/v1/tenants/acme/agents/worker", headers={"Authorization": "Bearer manager"},
            content=raw,
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json(), self.result)
        self.assertEqual(len(self.calls), 1)
        request = self.calls[0]
        self.assertEqual(request.headers["authorization"], "Bearer " + "internal-token-" * 3)
        self.assertEqual(json.loads(request.content), {
            "tenant": "acme", "caller": "fixture", "roles": ["manager"], "key": "worker",
            "request_id": response.headers["x-request-id"], "method": "PUT",
            "body_base64": base64.b64encode(raw).decode("ascii"),
        })

    async def test_denials_do_not_call_lifecycle(self):
        path = "/v1/tenants/acme/agents/worker"
        for target, headers, expected in [
            (path, {}, 401),
            (path, {"Authorization": "Bearer invoker"}, 404),
            (path.replace("acme", "other"), {"Authorization": "Bearer manager"}, 404),
            (path, {"Authorization": "Bearer manager", "X-ACP-Tenant": "other"}, 400),
        ]:
            with self.subTest(target=target, expected=expected):
                self.assertEqual((await self.api.get(target, headers=headers)).status_code, expected)
        self.assertEqual(self.calls, [])

    async def test_backend_outage_fails_closed(self):
        self.unavailable = True
        response = await self.api.put(
            "/v1/tenants/acme/agents/worker", headers={"Authorization": "Bearer manager"},
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "unavailable")
        self.assertEqual(len(self.calls), 1)


    async def test_rejects_invalid_or_misrouted_success_without_leaking_fields(self):
        for changes in [
            {"tenant_id": "other"},
            {"key": "other"},
            {"id": None},
            {"expires_at": "yesterday"},
            {"binding": {"token": "internal-secret"}},
            {"spec": {**worker_response()["spec"], "internal": "internal-secret"}},
            {"broker_policy": {**worker_response()["broker_policy"], "version": "1"}},
        ]:
            with self.subTest(changes=changes):
                self.result = {**worker_response(), **changes}
                response = await self.api.put(
                    "/v1/tenants/acme/agents/worker",
                    headers={"Authorization": "Bearer manager"},
                )
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json(), {
                    "code": "unavailable", "request_id": response.headers["x-request-id"],
                })
