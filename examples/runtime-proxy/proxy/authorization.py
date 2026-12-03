"""Dogwood policy and durable, scoped dispatch reservations."""

import hashlib
import json
import logging
import sqlite3
import subprocess
import time
from contextlib import closing, contextmanager
from pathlib import Path

from fastapi import HTTPException

from admission import PASSPORT_ALGORITHM, MAX_GRANT_AGE, identifier

WINDOW = 60
RETENTION = 86400
MAX_ROWS = 100_000
log = logging.getLogger("uvicorn.error")


def identity(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


class Dogwood:
    files = ("broker.dw", "broker.cedarschema", "events.dwschema")

    def __init__(self, executable, bundle):
        self.executable = executable
        self.bundle = Path(bundle)
        self.version = identity(*(self.bundle.joinpath(name).read_text() for name in self.files))
        self.digests = self.bundle_digests()
        self.run("validate")

    def bundle_digests(self):
        return tuple(hashlib.sha256((self.bundle / name).read_bytes()).hexdigest() for name in self.files)

    def run(self, operation, *arguments, trace=None):
        result = subprocess.run(
            [self.executable, operation, str(self.bundle / "broker.dw"),
             "--policy-schema", str(self.bundle / "broker.cedarschema"),
             "--event-schema", str(self.bundle / "events.dwschema"), *arguments],
            input=trace, capture_output=True, text=True, check=True, timeout=2,
        )
        return result.stdout

    def allows(self, trace, timestamp):
        report = json.loads(self.run("replay", "--trace", "-", "--format", "json", trace=trace))
        verdict, = report["verdicts"]
        if (
            report.get("rejected") or verdict["errors"] or verdict["timestamp"] != timestamp
            or verdict["verdict"] not in ("allow", "deny")
        ):
            raise ValueError("Invalid Dogwood decision")
        return verdict["verdict"] == "allow"


def event(at, session, action, resource, scope, request_id, roles=None, argument_count=0):
    resource_type = {"Converse": "Model", "Mean": "Interpreter"}[action]
    principal = f'Broker::Agent::"{session}"'
    target = f'Broker::{resource_type}::"{resource}"'
    inputs = f'input: {{ scope: "{scope}" }}'
    common = f"@{at} scope(principal: {principal}, resource: {target})"
    kind = "response"
    if roles is not None:
        kind = "request"
        # Only reviewed, fixed role names cross the event syntax boundary.
        role_set = json.dumps(sorted(set(roles) & {"mean", "converse", "mean-approver"}))
        common += f" request_context({inputs}, roles: {role_set}, argumentCount: {argument_count})"
    return (
        f'{common} Broker::Action::"{action}"::{kind}({inputs}, '
        f'callerPrincipal: {principal}, callerResource: {target}, requestId: "{request_id}")\n'
    )


class Authorization:
    def __init__(self, evaluator, database, config, clock=time.time):
        self.evaluator = evaluator
        self.database = database
        self.config = config
        self.clock = clock
        self.shared_policy = None
        if config["admission"].get("passportAlgorithm") == PASSPORT_ALGORITHM:
            policy = config["admission"].get("sharedPolicy", {})
            if (
                not isinstance(policy, dict) or not identifier(policy.get("id"))
                or type(policy.get("version")) is not int or policy["version"] < 1
            ):
                raise ValueError("Expected a trusted shared policy ID and version")
            self.shared_policy = (policy["id"], policy["version"], evaluator.digests[0])
        with self.write() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY,
                session TEXT NOT NULL, request_id TEXT NOT NULL,
                started INTEGER NOT NULL, approved INTEGER,
                action TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
                UNIQUE (session, request_id)
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS requests_started ON requests(started)")
            db.execute("""CREATE INDEX IF NOT EXISTS requests_session_scope
                          ON requests(session, scope, action, approved, started)""")
            db.execute("""CREATE INDEX IF NOT EXISTS requests_session_resource
                          ON requests(session, resource, action, started)""")
            if lifecycle_config := config.get("lifecycle"):
                owner = (lifecycle_config["id"], config["admission"]["audience"], lifecycle_config["hardExpiresAt"])
                db.execute("""CREATE TABLE IF NOT EXISTS broker_owner (
                    id INTEGER PRIMARY KEY CHECK (id = 1), broker TEXT NOT NULL,
                    audience TEXT NOT NULL, hard_expiry INTEGER NOT NULL
                )""")
                db.execute("INSERT OR IGNORE INTO broker_owner VALUES (1, ?, ?, ?)", owner)
                if db.execute("SELECT broker, audience, hard_expiry FROM broker_owner WHERE id = 1").fetchone() != owner:
                    raise ValueError("History PVC broker identity or hard expiry does not match")
            db.execute("CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK (id = 1), latest INTEGER)")
            db.execute("""CREATE TABLE IF NOT EXISTS activation (
                id INTEGER PRIMARY KEY CHECK (id = 1), version TEXT NOT NULL, generation INTEGER NOT NULL
            )""")
            active = db.execute("SELECT version, generation FROM activation WHERE id = 1").fetchone()
            if not active or active[0] != self.evaluator.version:
                generation = active[1] + 1 if active else 1
                db.execute("INSERT OR REPLACE INTO activation VALUES (1, ?, ?)", (evaluator.version, generation))
            else:
                generation = active[1]
            self.activation = (evaluator.version, generation)

    @contextmanager
    def write(self):
        with closing(sqlite3.connect(self.database, timeout=2, isolation_level=None)) as db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def check_activation(self, db):
        if db.execute("SELECT version, generation FROM activation WHERE id = 1").fetchone() != self.activation:
            raise ValueError("Policy activation changed")

    def probe(self):
        # Read the existing database without creating it or touching activity/history.
        uri = Path(self.database).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            self.check_activation(db)
            db.execute("SELECT approved FROM requests LIMIT 1").fetchone()
        self.evaluator.run("validate")

    def trusted_time(self, db):
        at = int(self.clock())
        row = db.execute("SELECT latest FROM clock WHERE id = 1").fetchone()
        if row and at < row[0]:
            raise ValueError("Broker clock moved backwards")
        db.execute("INSERT OR REPLACE INTO clock VALUES (1, ?)", (at,))
        return at

    def audit(self, operation, resource, run, session, request_id, outcome):
        log.info(
            "operation=%s resource=%s run=%s session=%s request_id=%s policy=%s outcome=%s",
            operation, resource, run, session, request_id, self.evaluator.version, outcome,
        )

    @staticmethod
    def check_fresh(principal, now):
        if now >= principal.claims["exp"]:
            raise HTTPException(401, "Expired passport", headers={"WWW-Authenticate": "Bearer"})
        if now >= principal.grant_expires:
            raise HTTPException(403, "Inactive grant")
        if not 0 <= now - principal.checked_at < MAX_GRANT_AGE:
            raise HTTPException(503, "Grant state unavailable")

    def dispatch(self, principal, action, request_id, argument_count, invoke, lifecycle, deadline):
        claims = principal.claims
        # Independent of token rotation, and distinct for each workload run and broker.
        session = identity(
            claims["iss"], claims["aud"], principal.tenant, claims["sub"], claims["run_id"],
            claims["cluster_id"], claims["namespace"], claims["service_account_uid"], claims["pod_uid"], claims["grant_id"],
        )
        run = identity(claims["iss"], principal.tenant, claims["run_id"])
        request_id = identity(request_id)
        model = self.config["model"]
        interpreter = self.config.get("codeInterpreterId", "")
        region = self.config["region"]
        scope = identity(principal.tenant, region, model, interpreter, *self.activation)
        resource = identity(principal.tenant, region, model if action == "Converse" else interpreter)
        try:
            lifecycle.read(deadline)
            with self.write() as db:
                self.check_activation(db)
                now = self.trusted_time(db)
                self.check_fresh(principal, self.clock())
                if principal.policy != self.shared_policy:
                    raise HTTPException(403, "Policy assignment mismatch")
                if self.evaluator.bundle_digests() != self.evaluator.digests:
                    raise ValueError("Active Dogwood bundle changed")
                db.execute("DELETE FROM requests WHERE started < ?", (now - RETENTION,))
                if db.execute(
                    "SELECT 1 FROM requests WHERE session = ? AND request_id = ?", (session, request_id)
                ).fetchone():
                    raise HTTPException(403, "Duplicate request")
                approval = db.execute(
                    """SELECT approved, resource, request_id FROM requests
                       WHERE session = ? AND scope = ? AND action = 'Converse'
                         AND approved IS NOT NULL ORDER BY approved DESC, id DESC LIMIT 1""",
                    (session, scope),
                ).fetchone()
                trace = ""
                if approval:
                    trace = event(approval[0], session, "Converse", approval[1], scope, approval[2])
                trace += event(now, session, action, resource, scope, request_id, principal.roles, argument_count)
                if not self.evaluator.allows(trace, now):
                    raise HTTPException(403, "Policy denied request")
                if action == "Mean" and db.execute(
                    """SELECT 1 FROM requests WHERE session = ? AND resource = ? AND action = 'Mean'
                       AND started > ? LIMIT 1""", (session, resource, now - WINDOW)
                ).fetchone():
                    raise HTTPException(403, "Mean quota exhausted")
                if db.execute("SELECT COUNT(*) FROM requests").fetchone()[0] >= MAX_ROWS:
                    raise ValueError("Policy history at capacity")
                db.execute(
                    """INSERT INTO requests (session, request_id, started, action, scope, resource)
                       VALUES (?, ?, ?, ?, ?, ?)""", (session, request_id, now, action, scope, resource)
                )
            checked = self.clock()
            self.check_fresh(principal, checked)
            if checked < now:
                raise ValueError("Broker clock moved backwards")
            admit_before = principal.checked_at + MAX_GRANT_AGE
            if action == "Mean" and approval:
                admit_before = min(admit_before, approval[0] + WINDOW)
            try:
                operation = lifecycle.acquire(principal, deadline, admit_before)
            except HTTPException as error:
                if error.status_code == 403:
                    # A known refusal never reached dispatch. Keep ambiguous reservations.
                    try:
                        with self.write() as db:
                            db.execute(
                                "DELETE FROM requests WHERE session = ? AND request_id = ?",
                                (session, request_id),
                            )
                    except sqlite3.Error:
                        self.audit(action, resource, run, session, request_id, "reservation_release_unconfirmed")
                raise
        except HTTPException as error:
            self.audit(action, resource, run, session, request_id, f"denied_{error.status_code}")
            raise
        except Exception:
            self.audit(action, resource, run, session, request_id, "authorization_unavailable")
            raise HTTPException(503, "Policy state unavailable") from None

        try:
            self.audit(action, resource, run, session, request_id, "permitted")
            try:
                operation.require()
                result = invoke(operation)
                operation.check()
            except HTTPException:
                self.audit(action, resource, run, session, request_id, "operation_cancelled")
                raise
            except Exception as error:
                # A socket error at expiry is a cancelled operation.
                operation.require()
                self.audit(action, resource, run, session, request_id, f"upstream_failed_{type(error).__name__}")
                raise HTTPException(502, "Upstream operation failed") from None
            if action == "Converse" and "mean-approver" in principal.roles:
                try:
                    with self.write() as db:
                        operation.require()
                        self.check_activation(db)
                        db.execute(
                            "UPDATE requests SET approved = ? WHERE session = ? AND request_id = ?",
                            (self.trusted_time(db), session, request_id),
                        )
                except HTTPException:
                    raise
                except Exception:
                    self.audit(action, resource, run, session, request_id, "approval_commit_failed")
                    raise HTTPException(503, "Policy state unavailable") from None
        finally:
            operation.close()
        operation.require()
        self.audit(action, resource, run, session, request_id, "succeeded")
        return result
