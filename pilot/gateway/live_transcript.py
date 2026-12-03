"""Role-scoped publication of authorized Apple transcript revisions."""

import hashlib

from warm_state import Denial, bounded, identity, number, refresh

SOURCE = "apple.on-device.transcript.v1"
LIVE_FIELDS = {"source", "execution_id", "parent_execution_id"}


def text_digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def publish(row, slot, body, now):
    if slot.get("source") != SOURCE:
        raise Denial(403, "source_denied")
    if set(body) != {"segment_id", "revision", "text"}:
        raise Denial(422, "invalid_segment")
    key, revision, text = body["segment_id"], body["revision"], body["text"]
    if (
        not identity(key)
        or not number(revision)
        or not revision
        or not bounded(text, 500)
        or not text.strip()
    ):
        raise Denial(422, "invalid_segment")
    segments = row.setdefault("segments", {})
    prior = segments.get(key)
    digest = text_digest(text)
    if prior and (
        revision < prior["revision"]
        or (revision == prior["revision"] and digest != prior["sha256"])
    ):
        raise Denial(409, "revision_conflict")
    if prior is None and len(segments) >= 128:
        raise Denial(429, "backpressure")
    if prior and revision > prior["revision"]:
        for other in row["roles"].values():
            if other.get("source") == SOURCE:
                other["evidence"].pop(key, None)
                refresh(other, now)
    segments[key] = {"revision": revision, "sha256": digest}
    slot["evidence"][key] = revision
    return {"segment_id": key, "revision": revision}


def check_live_text(row, work):
    for excerpt in work["excerpts"]:
        approved = row.get("segments", {}).get(excerpt["segment_id"])
        if approved != {
            "revision": excerpt["revision"],
            "sha256": text_digest(excerpt["text"]),
        }:
            raise Denial(403, "evidence_denied")
