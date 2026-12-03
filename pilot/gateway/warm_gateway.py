"""Opt-in durable Meeting HUD semantic work. Only an authenticated authority issues desktop credentials."""

import asyncio
import base64
from copy import deepcopy
import hashlib
import hmac
from ipaddress import ip_address
import json
import logging
import secrets
import time
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
import h11
import httpx

from live_transcript import LIVE_FIELDS, SOURCE, check_live_text, publish
from managed_http import read_reply
from managed_transport import BindingChanged, deliver_assignment
from warm_state import (
    ACTIVE,
    ROLES,
    Denial,
    encode,
    enqueue,
    finish,
    identity,
    number,
    permitted,
    receipt,
    refresh,
    validated_result,
)


def current_ms():
    return time.time_ns() // 1_000_000


def credential(request):
    auth = request.headers.getlist("authorization")
    if len(auth) != 1 or not auth[0].startswith("Bearer ") or len(auth[0]) > 4096:
        raise Denial(401, "unauthenticated")
    return hashlib.sha256(auth[0][7:].encode()).hexdigest()


def scope_of(row, role):
    return {
        **{k: row[k] for k in ("tenant", "session", "epoch")},
        "role": role,
        "generation": row["roles"][role]["generation"],
    }


def live_slot(row, session, role, generation):
    slot = row.get("roles", {}).get(role, {}) if row else {}
    if (
        not row
        or row["closed"]
        or row["session"] != session
        or slot.get("generation") != generation
        or current_ms() >= slot["expires_ms"]
    ):
        raise Denial(403, "assignment_denied")
    return slot


async def read_body(request):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 32_768:
            raise Denial(413, "too_large")
        raw.extend(chunk)
    try:
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError
        encode(value)
        return value
    except (ValueError, UnicodeError, RecursionError):
        raise Denial(422, "invalid_request") from None


class Gateway:
    def __init__(self, tenant, rpc, capacities, alias, authorities):
        if (
            not identity(alias)
            or set(capacities) != set(ROLES)
            or any(type(c) is not int or not 1 <= c <= 8 for c in capacities.values())
            or not authorities
        ):
            raise ValueError("Invalid warm session configuration")
        self.tenant, self.rpc, self.capacities, self.alias, self.authorities = (
            tenant,
            rpc,
            capacities,
            alias,
            authorities,
        )
        self.wake = asyncio.Event()
        self.tasks = {}

    async def put(self, old, new, binding=None, link=None):
        await self.rpc(
            "commit",
            epoch=new["epoch"],
            previous=old,
            next=new,
            binding=binding,
            link=link,
        )

    async def product_credential(self, product, role):
        worker = product["roles"].get(role)
        if (
            product["tenant"] != self.tenant
            or product["closed"]
            or not worker
            or not worker["requested"]
            or not product.get("session_uid")
        ):
            raise Denial(403, "assignment_denied")
        scope = dict(
            tenant=self.tenant,
            session=product["session_uid"],
            epoch=product["epoch"],
            role=role,
            generation=worker["generation"],
        )
        execution = {
            "source": SOURCE,
            "execution_id": worker["execution_id"],
            "parent_execution_id": worker.get("parent_execution_id"),
        }
        run_key = f"hud-{product['handle']}-{role}"
        resolved = await self.rpc("resolve", run_key=run_key)
        expected = {
            **{k: scope[k] for k in ("tenant", "epoch", "role", "generation")},
            "session_uid": scope["session"],
            "execution_id": execution["execution_id"],
            "parent_execution_id": execution["parent_execution_id"],
        }
        if resolved.get("hud_execution") != expected:
            raise Denial(403, "assignment_denied")
        binding = resolved["binding"]
        token = next(iter(self.authorities))
        row = await self.rpc("read", epoch=scope["epoch"])
        slot = (row or {}).get("roles", {}).get(role, {})
        if (
            slot.get("generation") != scope["generation"]
            or slot.get("binding") != binding
        ):
            await self.assign(
                scope,
                {
                    "run_key": run_key,
                    "grant_id": binding["grant_id"],
                    "expires_ms": min(product["expires_ms"], resolved["expires_ms"]),
                    "evidence": {},
                },
                token,
                execution=execution,
            )
        elif any(slot.get(k) != v for k, v in execution.items()):
            raise Denial(403, "assignment_denied")
        return {
            **await self.operation(scope, "credential", {}, token),
            "scope": {**scope, **execution},
        }

    async def assign(self, scope, body, token, *, execution=None):
        if token not in self.authorities:
            raise Denial(403, "assignment_denied")
        expires = body.get("expires_ms")
        evidence = body.get("evidence")
        revision = body.get("evidence_version", 1)
        if (
            not {"expires_ms", "evidence", "run_key"}.issubset(body)
            or set(body)
            - {"expires_ms", "evidence", "run_key", "grant_id", "evidence_version"}
            or not number(revision)
            or revision < 1
            or not number(expires)
            or expires <= current_ms()
            or not identity(body["run_key"])
            or not isinstance(evidence, dict)
            or len(evidence) > 128
            or not all(identity(k) and number(v) and v > 0 for k, v in evidence.items())
        ):
            raise Denial(422, "invalid_assignment")
        bound = await self.rpc("resolve", run_key=body["run_key"])
        binding = bound["binding"]
        if bool(bound.get("hud_execution")) != bool(execution):
            raise Denial(403, "assignment_denied")
        if "grant_id" in body and body["grant_id"] != binding["grant_id"]:
            raise Denial(403, "assignment_denied")
        if expires > bound["expires_ms"]:
            raise Denial(422, "invalid_deadline")
        old = await self.rpc("read", epoch=scope["epoch"])
        new = (
            deepcopy(old)
            if old
            else {
                **{k: scope[k] for k in ("tenant", "session", "epoch")},
                "closed": False,
                "roles": {},
            }
        )
        if new["session"] != scope["session"] or new["closed"]:
            raise Denial(409, "closed_epoch")
        role, generation = scope["role"], scope["generation"]
        prior = new["roles"].get(role)
        if prior and generation == prior["generation"] and execution:
            if prior["binding"]["run_key"] != binding["run_key"] or any(
                prior.get(k) != v for k, v in execution.items()
            ):
                raise Denial(409, "conflict")
            if prior["binding"] == binding:
                return {
                    "generation": generation,
                    "grant_id": binding["grant_id"],
                    "evidence_version": prior["evidence_version"],
                }
            for record in prior["records"]:
                if record["state"] in ACTIVE | {"completed"}:
                    finish(record, "binding_changed")
            prior.update(binding=binding, expires_ms=expires)
            prior.pop("desktop", None)
            link = role
        elif prior and generation == prior["generation"]:
            if (
                prior["binding"] != binding
                or prior["expires_ms"] != expires
                or prior.get("source")
                or execution
            ):
                raise Denial(409, "conflict")
            expected = prior["evidence_version"] + (prior["evidence"] != evidence)
            if revision != expected:
                raise Denial(409, "stale_evidence_version")
            prior["evidence_version"] = revision
            prior["evidence"] = evidence
            refresh(prior, current_ms())
            link = None
        else:
            if generation != (prior["generation"] + 1 if prior else 1):
                raise Denial(409, "invalid_generation")
            if revision != 1:
                raise Denial(409, "stale_evidence_version")
            new["roles"][role] = {
                "evidence_version": revision,
                "generation": generation,
                "binding": binding,
                "evidence": evidence,
                "expires_ms": expires,
                **(execution or {}),
                "model_alias": self.alias,
                "ack": 0,
                "records": [],
            }
            link = role
        await self.put(old, new, binding, link)
        return {
            "generation": generation,
            "grant_id": binding["grant_id"],
            "evidence_version": revision,
        }

    async def operation(self, scope, action, body, token):
        for _ in range(6):
            old = await self.rpc("read", epoch=scope["epoch"])
            new = deepcopy(old)
            slot = live_slot(new, scope["session"], scope["role"], scope["generation"])
            now = current_ms()
            if action == "credential":
                if token not in self.authorities:
                    raise Denial(403, "assignment_denied")
            elif (
                not slot.get("desktop")
                or not hmac.compare_digest(slot["desktop"], token)
                or now >= slot["token_expiry"]
            ):
                raise Denial(403, "assignment_denied")
            refresh(slot, now)
            if action == "credential" and not body:
                value = secrets.token_urlsafe(32)
                expires = min(now + 300_000, slot["expires_ms"])
                slot.update(
                    desktop=hashlib.sha256(value.encode()).hexdigest(),
                    token_expiry=expires,
                )
                result = {
                    "access_token": value,
                    "token_type": "Bearer",
                    "expires_ms": expires,
                }
            elif action == "publish":
                result = publish(new, slot, body, now)
            elif action == "work":
                result = enqueue(scope, slot, body, now, self.capacities[scope["role"]])
                if slot.get("source") and result["state"] in ACTIVE:
                    check_live_text(new, body)
                if result["state"] in ACTIVE:
                    try:
                        await self.rpc("binding", binding=slot["binding"])
                    except Denial as exc:
                        if exc.status == 404:
                            raise Denial(409, "not_ready") from None
                        raise
            elif (
                action == "reconnect"
                and set(body) == {"after"}
                and number(body["after"])
                and body["after"] <= slot["ack"]
            ):
                result = {
                    "entries": [
                        {
                            k: record[k]
                            for k in (
                                "id",
                                "trace_id",
                                "cursor",
                                "state",
                                "result",
                                "cancellation",
                            )
                            if k in record
                        }
                        for record in slot["records"]
                        if record["cursor"] > body["after"]
                    ]
                }
                slot["observed"] = max(slot.get("observed", 0), len(slot["records"]))
            elif (
                action == "ack"
                and set(body) == {"cursor"}
                and number(body["cursor"])
                and body["cursor"] <= slot.get("observed", 0)
                and all(
                    r["state"] not in ACTIVE for r in slot["records"][: body["cursor"]]
                )
            ):
                slot["ack"] = max(slot["ack"], body["cursor"])
                result = {"cursor": slot["ack"]}
            elif action == "cancel" and set(body) == {"id"} and identity(body["id"]):
                record = next(
                    (r for r in slot["records"] if r["id"] == body["id"]), None
                )
                if not record:
                    raise Denial(404, "unknown_work")
                if record["state"] in ACTIVE | {"completed"}:
                    had_dispatch = record["state"] == "delivered"
                    finish(record, "cancelled")
                    if had_dispatch:
                        record["cancel_requested"] = True
                result = receipt(record)
            else:
                raise Denial(422, "invalid_request")
            active_deadlines = [
                r["deadline_ms"]
                for r in slot["records"]
                if r["state"] in ACTIVE | {"completed"}
                and (
                    action == "reconnect"
                    or (action == "work" and r["id"] == body["id"])
                )
            ]
            try:
                await self.put(
                    old, new, None if action == "cancel" else slot["binding"]
                )
                self.wake.set()
                if any(deadline <= current_ms() for deadline in active_deadlines):
                    continue
                return result
            except Denial as exc:
                if exc.status != 409:
                    raise
        raise Denial(429, "backpressure")

    async def close(self, session, epoch, token):
        if token not in self.authorities:
            raise Denial(403, "assignment_denied")
        for _ in range(6):
            old = await self.rpc("read", epoch=epoch)
            if not old or old["session"] != session:
                raise Denial(404, "unknown_session")
            if old["closed"]:
                return {"closed": True}
            new = {**old, "closed": True, "roles": {}}
            try:
                await self.put(old, new)
                return {"closed": True}
            except Denial as exc:
                if exc.status != 409:
                    raise
        raise Denial(409, "conflict")

    async def pump(self):
        try:
            while True:
                self.wake.clear()
                try:
                    for epoch, role, work_id, kind in await self.rpc("pending"):
                        key = (epoch, role, work_id, kind)
                        if (
                            key in self.tasks
                            or sum(k[1] == role and k[3] == kind for k in self.tasks)
                            >= self.capacities[role]
                        ):
                            continue
                        self.tasks[key] = asyncio.create_task(
                            self.process(epoch, role, work_id, kind)
                        )
                    for k, t in list(self.tasks.items()):
                        if t.done():
                            del self.tasks[k]
                            try:
                                t.result()
                            except (Denial, httpx.HTTPError):
                                pass
                except (Denial, httpx.HTTPError):
                    pass
                try:
                    await asyncio.wait_for(self.wake.wait(), 0.3)
                except TimeoutError:
                    pass
        finally:
            for t in self.tasks.values():
                t.cancel()
            await asyncio.gather(*self.tasks.values(), return_exceptions=True)

    async def process(self, epoch, role, work_id, kind):
        cancelling = kind == "cancel"
        old = await self.rpc("read", epoch=epoch)
        if not old or old["closed"] or role not in old["roles"]:
            return
        new = deepcopy(old)
        slot = new["roles"][role]
        scope = scope_of(new, role)
        refresh(slot, current_ms())
        if kind == "expire":
            if old != new:
                await self.put(old, new)
            return
        if slot["expires_ms"] <= current_ms():
            return
        record = next((r for r in slot["records"] if r["id"] == work_id), None)
        if not record:
            return
        if cancelling:
            if not record.get("cancel_requested"):
                return
            record["cancel_requested"] = False
            message = {
                **scope,
                **{k: record[k] for k in ("id", "trace_id", "deadline_ms")},
                "version": 1,
                **{k: slot[k] for k in LIVE_FIELDS if k in slot},
            }
        else:
            if (
                record["state"] != "queued"
                or sum(r["state"] == "delivered" for r in slot["records"])
                >= self.capacities[role]
            ):
                return
            record["state"] = "delivered"
            message = record["work"]
        await self.put(old, new, slot["binding"])
        binding = slot["binding"]

        async def authorized():
            # Other roles share the epoch. A conditional-write conflict before the
            # first byte can be revalidated on this authenticated connection.
            while current_ms() < message["deadline_ms"]:
                current = await self.rpc("read", epoch=epoch)
                latest = live_slot(current, scope["session"], role, scope["generation"])
                check = next((r for r in latest["records"] if r["id"] == work_id), None)
                if (
                    not check
                    or check["state"] != ("cancelled" if cancelling else "delivered")
                    or latest["binding"] != binding
                    or (not cancelling and not permitted(latest, check["evidence"]))
                    or check["deadline_ms"] <= current_ms()
                ):
                    return False
                try:
                    await self.put(current, current, binding)
                    return True
                except Denial as exc:
                    if exc.status != 409:
                        raise
                await asyncio.sleep(0)
            return False

        try:
            result = await self.send(binding, message, authorized, cancelling)
            if cancelling:
                if not isinstance(result, dict):
                    raise ValueError("Invalid cancellation receipt")
                result = {
                    "cancelled_locally": result.get("cancelled_locally") is True,
                    "provider_stop_confirmed": False,
                }
            else:
                result = validated_result(message, result)
        except (
            OSError,
            BindingChanged,
            RuntimeError,
            Denial,
            ValueError,
            KeyError,
            TimeoutError,
            h11.ProtocolError,
        ) as error:
            logging.getLogger(__name__).warning(
                "Warm dispatch failed role=%s error=%s status=%s", role,
                type(error).__name__, error.status if isinstance(error, Denial) else "-",
            )
            result = None
        for _ in range(6):
            original = await self.rpc("read", epoch=epoch)
            updated = deepcopy(original)
            latest = live_slot(updated, scope["session"], role, scope["generation"])
            refresh(latest, current_ms())
            done = next((r for r in latest["records"] if r["id"] == record["id"]), None)
            if not done:
                return
            if cancelling:
                if done["state"] != "cancelled":
                    return
                done["cancellation"] = result or {
                    "cancelled_locally": False,
                    "provider_stop_confirmed": False,
                }
            else:
                if done["state"] != "delivered":
                    return
                finish(done, "completed" if result is not None else "failed")
                if result is not None:
                    done["result"] = result
            try:
                await self.put(original, updated, binding)
                self.wake.set()
                return
            except Denial as exc:
                if exc.status != 409:
                    raise

    async def send(self, binding, message, authorized, cancel):
        schema = (
            "meeting-hud.semantic.cancel.v1" if cancel else "meeting-hud.semantic.v1"
        )
        budget = min(8, (message["deadline_ms"] - current_ms()) / 1000)
        if budget <= 0:
            raise TimeoutError
        async with asyncio.timeout(budget):
            first = (await self.rpc("binding", binding=binding))["route"]
            psk = base64.b64decode(first["key"], validate=True)
            if (
                first.get("managed") is not True
                or first["port"] != 18443
                or first["grant_id"] != binding["grant_id"]
                or len(psk) != 32
            ):
                raise Denial(403, "assignment_denied")
            signing = (
                hashlib.sha256(b"meeting-hud.semantic.signing-key.v1\0" + psk)
                .hexdigest()
                .encode()
            )
            packet = (
                base64.urlsafe_b64encode(
                    encode(
                        {
                            **message,
                            "schema": schema,
                            "synthetic": "source" not in message,
                        }
                    )
                )
                .rstrip(b"=")
                .decode()
            )
            signature = hmac.digest(
                signing, (schema + ":" + packet).encode(), "sha256"
            ).hex()
            raw = encode({"packet": packet, "signature": signature})
            path = b"/v1/semantic/cancel" if cancel else b"/v1/semantic/dispatch"
            conn = h11.Connection(h11.CLIENT)
            request = (
                conn.send(
                    h11.Request(
                        method=b"POST",
                        target=path,
                        headers=[
                            (b"host", b"localhost"),
                            (b"content-type", b"application/json"),
                            (b"connection", b"close"),
                            (b"content-length", str(len(raw)).encode()),
                        ],
                    )
                )
                + conn.send(h11.Data(data=raw))
                + conn.send(h11.EndOfMessage())
            )

            async def bound():
                route = (await self.rpc("binding", binding=binding))["route"]
                return (
                    route == first
                    and await authorized()
                    and current_ms() < message["deadline_ms"]
                )

            async with deliver_assignment(
                str(ip_address(first["address"])),
                18443,
                psk,
                request,
                bound,
                timeout=budget,
            ) as stream:
                reply = await read_reply(conn, stream, {})
                if reply.status_code != 200:
                    logging.getLogger(__name__).warning(
                        "Warm worker rejected role=%s status=%d", message["role"], reply.status_code
                    )
                    raise Denial(502, "worker_failure")
                value = json.loads(reply.body)
                if message.get("source") == SOURCE and not cancel:
                    provenance = (
                        value.get("provenance") if isinstance(value, dict) else None
                    )
                    if not isinstance(provenance, dict) or set(provenance) != {
                        "provider_request_id",
                        "broker_request_id",
                    }:
                        raise Denial(502, "invalid_worker_result")
                    provenance.update(
                        pod_uid=first["pod_uid"], grant_id=first["grant_id"]
                    )
                return value


def install(app, config, managers, internal_token, lifecycle, tenant):
    if not isinstance(config, dict) or set(config) != {"capacities", "model_alias"}:
        raise ValueError("Invalid warm session configuration")
    authorities = {
        hashlib.sha256(token.encode()).hexdigest()
        for token, identity in managers.items()
        if tenant in identity.tenants and "hud-authority" in identity.roles
    }

    async def rpc(op, **params):
        try:
            r = await lifecycle.post(
                "/internal/v1/warm",
                headers={"Authorization": f"Bearer {internal_token}"},
                json={"op": op, **params},
                timeout=4,
            )
            if r.status_code != 200:
                if r.status_code in (403, 404, 409, 422):
                    raise Denial(
                        r.status_code, r.json().get("code", "assignment_denied")
                    )
                raise Denial(503, "unavailable")
            return r.json()
        except (httpx.HTTPError, ValueError):
            raise Denial(503, "unavailable") from None

    gateway = Gateway(
        tenant, rpc, config["capacities"], config["model_alias"], authorities
    )
    root = "/v1/tenants/{requested_tenant}/hud/sessions/{session}/epochs/{epoch}"

    def headers():
        return {"Cache-Control": "no-store", "X-Request-Id": str(uuid4())}

    @app.api_route(
        root + "/roles/{role}/{generation}/{action}", methods=["PUT", "POST"]
    )
    async def endpoint(
        requested_tenant: str,
        session: str,
        epoch: UUID,
        role: str,
        generation: int,
        action: str,
        request: Request,
    ):
        response_headers = headers()
        try:
            if (
                requested_tenant != tenant
                or not identity(session)
                or role not in ROLES
                or not 0 < generation < 2**53
            ):
                raise Denial(404, "not_found")
            token = credential(request)
            scope = dict(
                tenant=tenant,
                session=session,
                epoch=str(epoch),
                role=role,
                generation=generation,
            )
            try:
                async with asyncio.timeout(4):
                    body = await read_body(request)
            except TimeoutError:
                raise Denial(408, "request_incomplete") from None
            if request.method == "PUT" and action == "assignment":
                result = await gateway.assign(scope, body, token)
            elif request.method == "POST" and action in (
                "credential",
                "publish",
                "work",
                "cancel",
                "ack",
                "reconnect",
            ):
                result = await gateway.operation(scope, action, body, token)
            else:
                raise Denial(404, "not_found")
            return JSONResponse(result, headers=response_headers)
        except Denial as exc:
            if role in ROLES and action in {"work", "reconnect", "ack", "cancel"}:
                logging.getLogger(__name__).warning(
                    "Warm request denied role=%s action=%s status=%d", role, action, exc.status
                )
            return JSONResponse(
                {"reason": exc.reason, "request_id": response_headers["X-Request-Id"]},
                exc.status,
                headers=response_headers,
            )

    @app.delete(root)
    async def close(requested_tenant: str, session: str, epoch: UUID, request: Request):
        response_headers = headers()
        try:
            if requested_tenant != tenant or not identity(session):
                raise Denial(404, "not_found")
            result = await gateway.close(session, str(epoch), credential(request))
            return JSONResponse(result, headers=response_headers)
        except Denial as exc:
            return JSONResponse(
                {"reason": exc.reason}, exc.status, headers=response_headers
            )

    return gateway
