"""Bounded durable work records; terminal states never re-enter dispatch."""

import hashlib
import json
import re

ROLES = {
    "understanding": {"open_question", "attributed_claim", "uncertainty", "abstention"},
    "investigation": {"finding", "abstention", "failure"},
    "coach": {"cue", "abstention", "failure"},
}
SCOPED = {"tenant", "session", "epoch", "role", "generation"}
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")
ACTIVE = {"queued", "delivered"}
MAX_ROLE_BYTES = 70_000
HISTORY = 32


class Denial(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def identity(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def number(value):
    return type(value) is int and 0 <= value < 2**53


def reference(value):
    return (
        type(value) is dict
        and set(value) == {"id", "revision"}
        and identity(value["id"])
        and number(value["revision"])
        and value["revision"] > 0
    )


def bounded(value, maximum):
    return isinstance(value, str) and 0 < len(value) <= maximum and "\0" not in value


def encode(value):
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode()


def permitted(slot, refs):
    return all(slot["evidence"].get(ref["id"]) == ref["revision"] for ref in refs)


def finish(record, state):
    record.update(state=state)
    record.pop("work", None)
    record.pop("result", None)


def refresh(slot, now):
    for record in slot["records"]:
        if record["state"] in ACTIVE | {"completed"}:
            if now >= record["deadline_ms"]:
                finish(record, "expired")
            elif not permitted(slot, record["evidence"]):
                finish(record, "evidence_denied")


def validate(scope, slot, work):
    fields = SCOPED | {
        "version",
        "id",
        "trace_id",
        "deadline_ms",
        "evidence",
        "memory_precondition",
        "topic",
        "excerpts",
    }
    if slot.get("source"):
        fields.update(("source", "execution_id", "parent_execution_id"))
        if (
            not isinstance(work, dict)
            or work.get("topic") != "meeting transcript"
            or any(
                work.get(k) != slot[k]
                for k in ("source", "execution_id", "parent_execution_id")
            )
        ):
            raise Denial(422, "invalid_work")
    if scope["role"] == "understanding":
        fields.add("coalesce_key")
    if (
        not isinstance(work, dict)
        or set(work) != fields
        or not number(work["version"])
        or work["version"] != 1
        or not number(work["generation"])
        or any(work[k] != v for k, v in scope.items())
        or not identity(work["id"])
        or not identity(work["trace_id"])
        or not number(work["deadline_ms"])
        or work["deadline_ms"] > slot["expires_ms"]
        or not reference(work["memory_precondition"])
        or not bounded(work["topic"], 240)
        or ("coalesce_key" in fields and not identity(work["coalesce_key"]))
    ):
        raise Denial(422, "invalid_work")
    refs, texts = work["evidence"], work["excerpts"]
    if (
        not isinstance(refs, list)
        or not 1 <= len(refs) <= 16
        or not all(map(reference, refs))
        or len({r["id"] for r in refs}) != len(refs)
        or not isinstance(texts, list)
        or len(texts) != len(refs)
    ):
        raise Denial(422, "invalid_work")
    for ref, excerpt in zip(refs, texts):
        if (
            not isinstance(excerpt, dict)
            or set(excerpt) != {"segment_id", "revision", "text"}
            or excerpt["segment_id"] != ref["id"]
            or not number(excerpt["revision"])
            or excerpt["revision"] != ref["revision"]
            or not bounded(excerpt["text"], 500)
        ):
            raise Denial(422, "invalid_work")


def receipt(record):
    return {"cursor": record["cursor"], "state": record["state"]}


def enqueue(scope, slot, work, now, capacity):
    validate(scope, slot, work)
    fingerprint = hashlib.sha256(encode(work)).hexdigest()
    for record in slot["records"]:
        if record["id"] == work["id"]:
            if record["digest"] != fingerprint:
                raise Denial(409, "conflict")
            return receipt(record)
    if work["deadline_ms"] <= now:
        raise Denial(410, "expired")
    if work["deadline_ms"] > now + 8000:
        raise Denial(422, "invalid_deadline")
    if not permitted(slot, work["evidence"]):
        raise Denial(403, "evidence_denied")
    if len(slot["records"]) >= HISTORY:
        raise Denial(429, "backpressure")
    active = [r for r in slot["records"] if r["state"] in ACTIVE]
    superseded = next(
        (
            r
            for r in active
            if scope["role"] == "understanding"
            and r["state"] == "queued"
            and r["work"]["coalesce_key"] == work["coalesce_key"]
        ),
        None,
    )
    if superseded is not None:
        finish(superseded, "superseded")
    elif len(active) >= capacity:
        raise Denial(429, "backpressure")
    record = {k: work[k] for k in ("id", "trace_id", "evidence", "deadline_ms")}
    record.update(
        cursor=len(slot["records"]) + 1, state="queued", digest=fingerprint, work=work
    )
    slot["records"].append(record)
    if len(encode(slot)) > MAX_ROLE_BYTES:
        raise Denial(429, "backpressure")
    return receipt(record)


def validated_result(work, result):
    keys = SCOPED | {
        "version",
        "trace_id",
        "deadline_ms",
        "evidence",
        "memory_precondition",
        "id",
    }
    extra = set()
    if "source" in work:
        keys.update(("source", "execution_id", "parent_execution_id"))
        extra.add("provenance")
        prov = result.get("provenance") if isinstance(result, dict) else None
        if (
            not isinstance(prov, dict)
            or set(prov)
            != {"pod_uid", "grant_id", "broker_request_id", "provider_request_id"}
            or not all(identity(value) for value in prov.values())
        ):
            raise Denial(502, "invalid_worker_result")
    if (
        not isinstance(result, dict)
        or set(result) != keys | extra | {"schema", "disposition", "text", "citations"}
        or result["schema"] != "meeting-hud.semantic.result.v1"
        or any(result[k] != work[k] for k in keys)
        or not isinstance(result["disposition"], str)
        or result["disposition"] not in ROLES[work["role"]]
        or not isinstance(result["text"], str)
        or len(result["text"]) > 1000
        or not isinstance(result["citations"], list)
        or len(result["citations"]) > len(work["evidence"])
        or not all(number(result[k]) for k in ("version", "generation", "deadline_ms"))
        or (
            result["disposition"] == "abstention"
            and (result["text"] != "" or result["citations"])
        )
        or (
            result["disposition"] != "abstention"
            and (not result["text"].strip() or not result["citations"])
        )
        or any(
            not reference(r) or r not in work["evidence"] for r in result["citations"]
        )
    ):
        raise Denial(502, "invalid_worker_result")
    return result
