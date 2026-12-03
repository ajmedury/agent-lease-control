"""Broker lifecycle leases issued by the authoritative control plane."""

import logging
import re
import secrets
import time
from contextlib import contextmanager
from threading import Event, Lock, Thread, Timer

from fastapi import HTTPException

from admission import MAX_GRANT_AGE, ControlPlaneEndpoint, identifier

REQUEST_SECONDS = 30
log = logging.getLogger("uvicorn.error")


class LiveLifecycle(ControlPlaneEndpoint):
    """Use the same scoped control-plane mTLS identity for lifecycle RPCs."""


class Deadline:
    def __init__(self, expires_at, clock, monotonic, max_duration=REQUEST_SECONDS):
        self.clock = clock
        self.monotonic = monotonic
        now = clock()
        self.expires_at = min(expires_at, now + max_duration)
        self.stop_at = monotonic() + max(0, self.expires_at - now)

    def remaining(self):
        return min(self.expires_at - self.clock(), self.stop_at - self.monotonic())

    def require(self):
        remaining = self.remaining()
        if remaining <= 0:
            raise HTTPException(403, "Broker operation deadline reached")
        return remaining


class Lifecycle:
    def __init__(self, config, audience, provider, clock=time.time, monotonic=time.monotonic):
        self.broker = config["id"]
        self.generation = config["generation"]
        self.hard_expiry = config["hardExpiresAt"]
        if (
            not identifier(audience)
            or not isinstance(self.broker, str)
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,47}[a-z0-9])?", self.broker)
            or type(self.generation) is not int or self.generation < 1
            or type(self.hard_expiry) is not int or self.hard_expiry <= 0
        ):
            raise ValueError("Invalid broker lifecycle configuration")
        self.audience = audience
        self.provider = provider
        self.clock = clock
        self.monotonic = monotonic

    def deadline(self):
        return Deadline(self.hard_expiry, self.clock, self.monotonic)

    def exchange(self, operation, **fields):
        nonce = secrets.token_urlsafe(24)
        started = self.monotonic()
        try:
            response = self.provider.exchange({
                "operation": operation, "broker": self.broker, "audience": self.audience,
                "generation": self.generation, "hard_expires_at": self.hard_expiry, "nonce": nonce, **fields,
            })
            checked = response["checked_at"]
            if (
                response["nonce"] != nonce or type(checked) is not int
                or not 0 <= self.monotonic() - started < MAX_GRANT_AGE
                or not 0 <= self.clock() - checked < MAX_GRANT_AGE
                or response["broker"] != self.broker or response["audience"] != self.audience
                or type(response["hard_expires_at"]) is not int or response["hard_expires_at"] != self.hard_expiry
                or type(response["generation"]) is not int or response["generation"] < 1
                or type(response["idle_deadline"]) is not int
                or not 0 < response["idle_deadline"] <= self.hard_expiry
                or response["state"] not in ("provisioning", "ready", "idle", "expired", "deleting", "deleted")
                or type(response["accepted"]) is not bool
            ):
                raise ValueError("Invalid lifecycle response")
            return response
        except Exception:
            raise HTTPException(503, "Broker lifecycle unavailable") from None

    def require_ready(self, response):
        if (
            not response["accepted"] or response["generation"] != self.generation
            or response["state"] != "ready" or self.clock() >= self.hard_expiry
        ):
            raise HTTPException(403, "Broker lifecycle denies access")

    def read(self, deadline):
        deadline.require()
        state = self.exchange("read")
        self.require_ready(state)
        if self.clock() >= state["idle_deadline"]:
            raise HTTPException(403, "Broker idle window closed")
        deadline.require()

    def probe(self, deadline):
        """Check the route during provisioning without creating an activity lease."""
        deadline.require()
        state = self.exchange("read")
        if (
            state["generation"] != self.generation
            or state["state"] not in ("provisioning", "ready")
            or (state["state"] == "ready" and not state["accepted"])
            or self.clock() >= state["idle_deadline"]
        ):
            raise HTTPException(503, "Broker route unavailable")
        deadline.require()

    def acquire(self, principal, deadline, admit_before):
        deadline.require()
        lease = Operation(self, principal, deadline)
        try:
            # The service creates the lease and records activity in a single transaction.
            lease.require()
            if self.clock() >= admit_before:
                raise HTTPException(403, "Authorization window closed")
            response = self.exchange("admit", admit_before=admit_before, **lease.fields)
            self.require_ready(response)
            if response.get("lease_id") != lease.fields["lease_id"]:
                raise HTTPException(503, "Invalid lifecycle lease")
            lease.require()
            if self.clock() >= admit_before:
                raise HTTPException(403, "Authorization window closed")
        except HTTPException:
            # An ambiguous response may follow a committed admission.
            lease.close()
            raise
        return lease


class Operation:
    def __init__(self, lifecycle, principal, deadline):
        self.lifecycle = lifecycle
        self.deadline = deadline
        self.fields = {
            "lease_id": secrets.token_urlsafe(24),
            "grant_id": principal.claims["grant_id"],
            "grant_version": principal.grant_version,
            "lease_expires_at": int(min(deadline.expires_at, principal.claims["exp"], principal.grant_expires)),
        }

    def require(self):
        remaining = min(self.deadline.remaining(), self.fields["lease_expires_at"] - self.lifecycle.clock())
        if remaining <= 0:
            raise HTTPException(403, "Broker operation lease expired")
        return remaining

    def check(self):
        self.require()
        response = self.lifecycle.exchange("check", **self.fields)
        self.lifecycle.require_ready(response)
        if response.get("lease_id") != self.fields["lease_id"]:
            raise HTTPException(503, "Invalid lifecycle lease")
        return self.require()

    def close(self):
        try:
            response = self.lifecycle.exchange("release", **self.fields)
            if not response["accepted"] or response.get("lease_id") != self.fields["lease_id"]:
                raise HTTPException(503, "Lifecycle release unconfirmed")
        except HTTPException:
            log.warning("broker=%s lifecycle=lease_release_unconfirmed", self.lifecycle.broker)

    @contextmanager
    def watch_stream(self, stream):
        stopped = Event()
        lock = Lock()
        failures = []

        def close_stream():
            with lock:
                if stopped.is_set():
                    return
                stopped.set()
            try:
                stream.close()
            except Exception:
                log.warning("broker=%s lifecycle=stream_close_unconfirmed", self.lifecycle.broker)

        def watch():
            while not stopped.wait(1):
                try:
                    self.check()
                except HTTPException as error:
                    failures.append(error)
                    close_stream()
                    return

        expiry = None
        try:
            expiry = Timer(self.require(), close_stream)
            expiry.daemon = True
            expiry.start()
            Thread(target=watch, daemon=True).start()
            yield
        finally:
            if expiry is not None:
                expiry.cancel()
            close_stream()
            if failures:
                raise failures[0]
