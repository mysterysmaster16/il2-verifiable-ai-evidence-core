# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""OperatorFailure — typed failure evidence (frozen spec v1).

Python mirror of ``il2_sidecar_rs/src/operator_failure.rs``. The two
implementations must agree byte-for-byte on canonicalization and on
the derived digests; the shared golden vectors in
``operator_failure/golden_vectors.json`` are the arbiter, and
``tools/check_operator_failure_parity.py`` checks both tracks
against them.

OperatorFailure is **evidence, not logging**: a typed artifact that
records what failed, which scope/sequence/boundary was affected, and
whether the action was blocked — without mutating prior verified
history and without pretending an interrupted run was clean.

Identity vs occurrence
-----------------------
``failure_id`` is a deterministic SHA-256 over the canonical facts —
never a caller-supplied identifier::

    failure_id = SHA256(FAILURE_ID_DOMAIN_V1
                        || schema_version (ASCII decimal) || 0x00
                        || facts_version (ASCII decimal)  || 0x00
                        || code (enum string)             || 0x00
                        || canonical_facts_bytes)
    facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts_bytes)

The ``0x00`` separators are this build's pinned reading of the
spec's ``||`` concatenation: the spec leaves the scalar encoding
open, and bare decimal concatenation is ambiguous (``1``+``23`` ==
``12``+``3``). The golden vectors pin the exact bytes.
``facts_version`` is in the preimage (changing it changes the id,
but not ``facts_hash``); occurrence metadata (``occurrence_id``,
timestamps, diagnosis) is NEVER in the identity. ``failure_id``
hashes the canonical facts BYTES directly, not the hex
``facts_hash``.

Canonicalization is RFC 8785 (JCS), pinned: object keys sorted by
UTF-16 code unit, strings escaped per JCS section 3.2.2.2 (only ``"``,
``\\`` and U+0000-U+001F escaped; non-ASCII emitted raw as UTF-8),
integers base-10, no floats, arrays in order. This is deliberately
NOT the spine's ``canonical_bytes`` (Python ``json.dumps`` with
``ensure_ascii=True`` and float rounding): JCS is its own pinned
form, and the two differ on non-ASCII strings and on key order for
keys outside the BMP.

Facts are structured key/value only — there is NO free-form
``detail`` field. Strict types before canonicalization: integers
are integers (i64 range), uuid/hashes are lowercase hex strings,
``backend`` is an enum string, optional null fields are DROPPED
(never canonicalized), timestamps stay OUTSIDE facts. Diagnosis
text is validated against a pinned forbidden-substring list so no
key material or internal dump can leak through it.

``class`` is a property of ``code``, not an independent choice:
the constructor rejects a record whose class is not the code's
canonical class. ``severity`` and ``diagnosis_confidence`` are
diagnosis judgments; ``default_severity()`` / ``default_confidence()``
give the canonical defaults. ``blocks_progression()`` is true
exactly for the Trust and Verification classes (the fail-closed
set). Authorization denials are NOT an OperatorFailure code in
frozen v1: a denied request is recorded as a ``SCOPE_GATE`` leaf
in the spine (fail-closed at ingress). A sequence gap has no
dedicated code either: a gap discovered at replay is a
``ReplayDivergence`` record with explicit ``start_seq`` /
``end_seq`` / ``missing_seqs`` facts. Adding codes is a
spec-version decision for David, not this build.

``facts``, ``facts_hash``, and ``failure_id`` have no mutation
path: the only in-place update is ``update_diagnosis``, which may
change only the diagnosis fields. A new observation is a new
occurrence (new ``occurrence_id``, same ``failure_id`` when the
facts are the same).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

FACTS_DOMAIN_V1 = "il2:operator_failure:facts:v1"
FAILURE_ID_DOMAIN_V1 = "il2:operator_failure:id:v1"
SCHEMA_VERSION = 1
FACTS_VERSION = 1

FAILURE_CODES = (
    "KeyContinuityBroken",
    "Rekor409HashMismatch",
    "WitnessTimeout",
    "MissingWitnessReceipt",
    "InclusionProofFailure",
    "TsaVerificationFailure",
    "ReplayDivergence",
    "OutboxRecoveryFailed",
    "OutboxRecoveryMismatch",
)

FAILURE_CLASSES = (
    "Trust",
    "Verification",
    "Recovery",
    "Availability",
    "Observability",
)

SEVERITIES = ("low", "medium", "high", "critical")
SUBSYSTEMS = (
    "witness", "outbox", "auditor", "keystore", "tsa", "replay",
    "store", "http", "gateway", "checkpoint", "fleet", "otel",
)
CONFIDENCES = ("PROVEN", "LIKELY", "UNKNOWN")
DETERMINATION_SOURCES = ("Rule", "Verification", "Replay", "Operator")
BACKENDS = ("rekor", "s3")

# The code's canonical class (a property of the code).
CODE_CLASS = {
    "KeyContinuityBroken": "Trust",
    "Rekor409HashMismatch": "Trust",
    "WitnessTimeout": "Availability",
    "MissingWitnessReceipt": "Availability",
    "InclusionProofFailure": "Verification",
    "TsaVerificationFailure": "Verification",
    "ReplayDivergence": "Verification",
    "OutboxRecoveryFailed": "Recovery",
    "OutboxRecoveryMismatch": "Recovery",
}

# Canonical default confidence: deterministic mismatches are
# PROVEN; environmental/timing failures are LIKELY. UNKNOWN is
# never a default.
CODE_CONFIDENCE = {
    "KeyContinuityBroken": "PROVEN",
    "Rekor409HashMismatch": "PROVEN",
    "WitnessTimeout": "LIKELY",
    "MissingWitnessReceipt": "LIKELY",
    "InclusionProofFailure": "PROVEN",
    "TsaVerificationFailure": "PROVEN",
    "ReplayDivergence": "PROVEN",
    "OutboxRecoveryFailed": "LIKELY",
    "OutboxRecoveryMismatch": "LIKELY",
}

CODE_SEVERITY = {
    "KeyContinuityBroken": "critical",
    "Rekor409HashMismatch": "high",
    "WitnessTimeout": "medium",
    "MissingWitnessReceipt": "high",
    "InclusionProofFailure": "critical",
    "TsaVerificationFailure": "high",
    "ReplayDivergence": "critical",
    "OutboxRecoveryFailed": "high",
    "OutboxRecoveryMismatch": "high",
}

# Fact keys whose values are hashes / UUIDs and must therefore be
# lowercase hex (32-128 chars: 64-hex digests and 80-hex Rekor
# UUIDs both fit).
HEX_FACT_KEYS = frozenset([
    "witness_hash", "payload_hash", "leaf_hash", "root_hash",
    "checkpoint_root", "expected_hash", "actual_hash",
    "expected_witness_hash", "actual_witness_hash",
    "expected_receipt_hash", "actual_receipt_hash",
    "entry_uuid", "log_uuid", "rekor_uuid",
    "signing_key_sha256", "genesis_key_sha256",
    "incoming_key_sha256", "retiring_key_sha256",
    "compromised_key_sha256", "node_key_sha256",
    "key_fingerprint",
])

# Substrings that must never appear (case-insensitively) in
# operator-facing diagnosis text.
FORBIDDEN_DIAGNOSTIC_SUBSTRINGS = (
    "begin private key",
    "begin rsa private key",
    "begin ec private key",
    "serde_json",
    "backtrace",
    "-----begin",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HEX_FACT_RE = re.compile(r"^[0-9a-f]{32,128}$")

I64_MIN = -(2 ** 63)
I64_MAX = 2 ** 63 - 1

# Fixed namespace bytes for deterministic occurrence ids: the v1
# namespace UUID 6ba7b810-9dad-11d1-80b4-00c04fd430c8.
_OCCURRENCE_NAMESPACE = bytes.fromhex("6ba7b8109dad11d180b400c04fd430c8")


class OperatorFailureError(ValueError):
    """Any schema/validation failure for an OperatorFailure record."""


# ---------------------------------------------------------------------
# Validation helpers.
# ---------------------------------------------------------------------

def _is_leap(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or year % 400 == 0


def validate_rfc3339_millis(ts: Any) -> None:
    """Strict RFC 3339 UTC with millisecond precision and a ``Z``
    suffix: exactly ``YYYY-MM-DDTHH:MM:SS.mmmZ``, valid calendar
    date (leap years honored), 00-23 : 00-59 : 00-59. Leap seconds
    (60) are rejected."""
    if not isinstance(ts, str) or len(ts) != 24:
        raise OperatorFailureError(
            f"timestamp {ts!r} must be exactly RFC 3339 millis "
            "(YYYY-MM-DDTHH:MM:SS.mmmZ)")
    if (ts[4] != "-" or ts[7] != "-" or ts[10] != "T" or ts[13] != ":"
            or ts[16] != ":" or ts[19] != "." or ts[23] != "Z"):
        raise OperatorFailureError(f"timestamp {ts!r} is not RFC 3339 millis")
    for i, ch in enumerate(ts):
        if i in (4, 7, 10, 13, 16, 19, 23):
            continue
        if not ch.isdigit():
            raise OperatorFailureError(
                f"timestamp {ts!r} is not RFC 3339 millis")
    year, month, day = int(ts[0:4]), int(ts[5:7]), int(ts[8:10])
    hour, minute, second = int(ts[11:13]), int(ts[14:16]), int(ts[17:19])
    if not 1 <= month <= 12:
        raise OperatorFailureError(f"timestamp {ts!r} has an invalid month")
    dim = [31, 29 if _is_leap(year) else 28, 31, 30, 31, 30,
           31, 31, 30, 31, 30, 31]
    if day == 0 or day > dim[month - 1]:
        raise OperatorFailureError(f"timestamp {ts!r} has an invalid day")
    if hour > 23 or minute > 59 or second > 59:
        raise OperatorFailureError(f"timestamp {ts!r} has an invalid time")


def validate_uuid(value: Any) -> None:
    """A lowercase canonical UUID: ``8-4-4-4-12`` lowercase hex."""
    if not isinstance(value, str) or not _UUID_RE.match(value):
        raise OperatorFailureError(
            f"occurrence_id {value!r} is not a lowercase UUID")


def validate_diagnostic_text(field: str, text: Any) -> None:
    if not isinstance(text, str):
        raise OperatorFailureError(f"{field} must be a string")
    lower = text.lower()
    for forbidden in FORBIDDEN_DIAGNOSTIC_SUBSTRINGS:
        if forbidden in lower:
            raise OperatorFailureError(
                f"{field} contains forbidden diagnostic content "
                f"{forbidden!r}")


def format_rfc3339_millis(unix_seconds: int) -> str:
    """Unix seconds -> ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (millis .000:
    the replay as-of time is second precision)."""
    dt = datetime.fromtimestamp(int(unix_seconds), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".000Z"


# ---------------------------------------------------------------------
# RFC 8785 (JCS) canonicalization, pinned.
# ---------------------------------------------------------------------

def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_sort_key(key: str) -> bytes:
    """RFC 8785 sorts object keys by UTF-16 code unit. Encoding
    the key as UTF-16-BE gives exactly that order (lone surrogates
    are rejected by validation before this runs)."""
    return key.encode("utf-16-be")


def jcs_canonical(value: Any) -> str:
    """RFC 8785 canonical JSON for a validated fact value: compact
    separators, keys sorted by UTF-16 code unit, integers base-10,
    no floats, arrays in order."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value.keys(), key=_jcs_sort_key):
            parts.append(_jcs_escape_str(key) + ":"
                         + jcs_canonical(value[key]))
        return "{" + ",".join(parts) + "}"
    raise OperatorFailureError(
        f"value {value!r} is not a valid fact value")


# ---------------------------------------------------------------------
# Fact validation / canonicalization.
# ---------------------------------------------------------------------

def _check_utf8_string(value: str, where: str) -> None:
    """Reject lone surrogates: a fact string must encode to UTF-8
    (JSON ``\\ud800`` escapes arrive as lone surrogates in Python
    and can never be canonicalized)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise OperatorFailureError(
            f"{where} contains a lone surrogate and cannot be canonicalized")


def _validate_fact_value(key: str, value: Any) -> None:
    if key in HEX_FACT_KEYS:
        if not isinstance(value, str) or not _HEX_FACT_RE.match(value):
            raise OperatorFailureError(
                f"fact {key!r} must be 32-128 lowercase hex characters, "
                f"got {value!r}")
    if key == "backend":
        if not isinstance(value, str) or value not in BACKENDS:
            raise OperatorFailureError(
                f"fact \"backend\" must be one of {BACKENDS!r}, got {value!r}")


def _validate_fact_tree(value: Any, where: str = "facts") -> Any:
    """Validate a parsed JSON fact tree and return a cleaned copy:
    null-valued object keys are DROPPED (never canonicalized);
    floats, out-of-range integers, null array elements, empty keys,
    and lone surrogates are rejected."""
    if value is None:
        raise OperatorFailureError(
            "null is not a fact value (nulls are dropped at the object level)")
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        raise OperatorFailureError(
            f"fact number {value!r} is not an integer "
            "(floats are forbidden in facts)")
    if isinstance(value, int):
        if value < I64_MIN or value > I64_MAX:
            raise OperatorFailureError(
                f"fact integer {value} exceeds the i64 range")
        return value
    if isinstance(value, str):
        _check_utf8_string(value, where)
        return value
    if isinstance(value, list):
        return [_validate_fact_tree(v, where) for v in value]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or key == "":
                raise OperatorFailureError("fact key must not be empty")
            _check_utf8_string(key, "fact key")
            if item is None:
                continue  # dropped: optional null fields never canonicalize
            _validate_fact_value(key, item)
            out[key] = _validate_fact_tree(item, where)
        return out
    raise OperatorFailureError(f"value {value!r} is not a valid fact value")


def facts_from_json(value: Any) -> Dict[str, Any]:
    """Build a validated facts map from parsed JSON. The top level
    must be an object; null-valued keys are DROPPED."""
    if not isinstance(value, dict):
        raise OperatorFailureError("facts must be a JSON object")
    cleaned = _validate_fact_tree(value)
    assert isinstance(cleaned, dict)
    return cleaned


def facts_canonical_bytes(facts: Dict[str, Any]) -> bytes:
    """RFC 8785 canonical bytes of validated facts (no trailing
    newline — the JCS form is its own pinned spelling)."""
    return jcs_canonical(facts).encode("utf-8")


# ---------------------------------------------------------------------
# Digests (the ONLY way to compute them).
# ---------------------------------------------------------------------

def operator_failure_facts_hash(facts: Dict[str, Any]) -> str:
    """``facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts)``,
    computed BEFORE diagnosis. Returns lowercase hex."""
    h = hashlib.sha256()
    h.update(FACTS_DOMAIN_V1.encode("ascii"))
    h.update(facts_canonical_bytes(facts))
    return h.hexdigest()


def operator_failure_id(schema_version: int, facts_version: int,
                        code: str, canonical_facts: bytes) -> str:
    """``failure_id = SHA256(FAILURE_ID_DOMAIN_V1 || schema_version
    || facts_version || code || canonical_facts_bytes)``, with the
    scalar fields as ASCII decimals separated by 0x00 (see the
    module docs for why). The canonical facts BYTES are hashed
    directly, not the hex ``facts_hash``. Returns lowercase hex."""
    if code not in FAILURE_CODES:
        raise OperatorFailureError(f"unknown FailureCode {code!r}")
    h = hashlib.sha256()
    h.update(FAILURE_ID_DOMAIN_V1.encode("ascii"))
    h.update(str(schema_version).encode("ascii"))
    h.update(b"\x00")
    h.update(str(facts_version).encode("ascii"))
    h.update(b"\x00")
    h.update(code.encode("ascii"))
    h.update(b"\x00")
    h.update(canonical_facts)
    return h.hexdigest()


def new_occurrence_id() -> str:
    """A fresh random occurrence id (UUID v4)."""
    return str(uuid.uuid4())


def deterministic_occurrence_id(failure_id_hex: str) -> str:
    """A deterministic occurrence id for a replay-emitted record:
    SHA-256 over a fixed namespace plus the failure id, stamped as
    a UUIDv8 (custom, RFC 9562) — so re-running the same replay
    over the same package emits the same occurrence id. Mirrors
    the Rust implementation byte-for-byte."""
    digest = hashlib.sha256(_OCCURRENCE_NAMESPACE
                            + failure_id_hex.encode("ascii")).digest()
    raw = bytearray(digest[:16])
    raw[6] = (raw[6] & 0x0F) | 0x80
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


# ---------------------------------------------------------------------
# The record.
# ---------------------------------------------------------------------

class OperatorFailure:
    """A typed OperatorFailure record (frozen spec v1).

    ``facts`` is exposed as a deep copy and has no mutation path;
    the only in-place update is :meth:`update_diagnosis`, which may
    change only the diagnosis fields.
    """

    def __init__(self, schema_version: int, facts_version: int,
                 code: str, failure_class: str, severity: str,
                 subsystem: str, facts: Dict[str, Any],
                 occurrence_id: str, probable_cause: str,
                 diagnosis_confidence: str, impact: str,
                 operator_action: str, replayable: bool,
                 determination_source: str, observed_at: str,
                 diagnosed_at: str) -> None:
        if schema_version != SCHEMA_VERSION:
            raise OperatorFailureError(
                f"schema_version must be {SCHEMA_VERSION}, got {schema_version}")
        if facts_version != FACTS_VERSION:
            raise OperatorFailureError(
                f"facts_version must be {FACTS_VERSION}, got {facts_version}")
        if code not in FAILURE_CODES:
            raise OperatorFailureError(f"unknown FailureCode {code!r}")
        if failure_class not in FAILURE_CLASSES:
            raise OperatorFailureError(
                f"unknown FailureClass {failure_class!r}")
        if failure_class != CODE_CLASS[code]:
            raise OperatorFailureError(
                f"class {failure_class!r} does not match code {code} "
                f"(canonical class is {CODE_CLASS[code]!r})")
        if severity not in SEVERITIES:
            raise OperatorFailureError(f"unknown FailureSeverity {severity!r}")
        if subsystem not in SUBSYSTEMS:
            raise OperatorFailureError(
                f"unknown FailureSubsystem {subsystem!r}")
        if diagnosis_confidence not in CONFIDENCES:
            raise OperatorFailureError(
                f"unknown DiagnosisConfidence {diagnosis_confidence!r}")
        if determination_source not in DETERMINATION_SOURCES:
            raise OperatorFailureError(
                f"unknown DeterminationSource {determination_source!r}")
        if not isinstance(replayable, bool):
            raise OperatorFailureError("\"replayable\" must be a bool")
        validate_uuid(occurrence_id)
        validate_rfc3339_millis(observed_at)
        validate_rfc3339_millis(diagnosed_at)
        if diagnosed_at < observed_at:
            raise OperatorFailureError(
                "diagnosed_at must not precede observed_at")
        validate_diagnostic_text("probable_cause", probable_cause)
        validate_diagnostic_text("impact", impact)
        validate_diagnostic_text("operator_action", operator_action)
        cleaned_facts = facts_from_json(facts)
        self.schema_version = schema_version
        self.facts_version = facts_version
        self.code = code
        self.failure_class = failure_class
        self.severity = severity
        self.subsystem = subsystem
        self._facts = cleaned_facts
        canonical = facts_canonical_bytes(cleaned_facts)
        self.facts_hash = operator_failure_facts_hash(cleaned_facts)
        self.failure_id = operator_failure_id(
            schema_version, facts_version, code, canonical)
        self.occurrence_id = occurrence_id
        self.probable_cause = probable_cause
        self.diagnosis_confidence = diagnosis_confidence
        self.impact = impact
        self.operator_action = operator_action
        self.replayable = replayable
        self.determination_source = determination_source
        self.observed_at = observed_at
        self.diagnosed_at = diagnosed_at

    @property
    def facts(self) -> Dict[str, Any]:
        """A deep copy: mutating it cannot mutate the record."""
        return copy.deepcopy(self._facts)

    def update_diagnosis(self, probable_cause: str,
                         diagnosis_confidence: str,
                         diagnosed_at: str) -> None:
        """The only permitted in-place update: diagnosis fields
        only. Validates before mutating: a rejected update leaves
        the record unchanged."""
        validate_diagnostic_text("probable_cause", probable_cause)
        if diagnosis_confidence not in CONFIDENCES:
            raise OperatorFailureError(
                f"unknown DiagnosisConfidence {diagnosis_confidence!r}")
        validate_rfc3339_millis(diagnosed_at)
        if diagnosed_at < self.observed_at:
            raise OperatorFailureError(
                "diagnosed_at must not precede observed_at")
        self.probable_cause = probable_cause
        self.diagnosis_confidence = diagnosis_confidence
        self.diagnosed_at = diagnosed_at

    def blocks_progression(self) -> bool:
        """Fail-closed progression rule: Trust and Verification
        failures block progression/promotion."""
        return self.failure_class in ("Trust", "Verification")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "facts_version": self.facts_version,
            "code": self.code,
            "class": self.failure_class,
            "severity": self.severity,
            "subsystem": self.subsystem,
            "facts": copy.deepcopy(self._facts),
            "facts_hash": self.facts_hash,
            "failure_id": self.failure_id,
            "occurrence_id": self.occurrence_id,
            "probable_cause": self.probable_cause,
            "diagnosis_confidence": self.diagnosis_confidence,
            "impact": self.impact,
            "operator_action": self.operator_action,
            "replayable": self.replayable,
            "determination_source": self.determination_source,
            "observed_at": self.observed_at,
            "diagnosed_at": self.diagnosed_at,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "OperatorFailure":
        """Parse and fully validate a record: unknown enums are
        rejected, and the carried ``facts_hash`` / ``failure_id``
        must recompute exactly from the carried facts — a tampered
        record fails here, never silently."""
        if not isinstance(value, dict):
            raise OperatorFailureError("OperatorFailure must be an object")
        required = (
            "schema_version", "facts_version", "code", "class",
            "severity", "subsystem", "facts", "facts_hash",
            "failure_id", "occurrence_id", "probable_cause",
            "diagnosis_confidence", "impact", "operator_action",
            "replayable", "determination_source", "observed_at",
            "diagnosed_at",
        )
        for key in required:
            if key not in value:
                raise OperatorFailureError(
                    f"OperatorFailure is missing {key!r}")
        for key in ("schema_version", "facts_version"):
            if (not isinstance(value[key], int)
                    or isinstance(value[key], bool) or value[key] < 0):
                raise OperatorFailureError(
                    f"OperatorFailure {key!r} must be a non-negative integer")
        rec = cls(
            schema_version=value["schema_version"],
            facts_version=value["facts_version"],
            code=value["code"],
            failure_class=value["class"],
            severity=value["severity"],
            subsystem=value["subsystem"],
            facts=value["facts"],
            occurrence_id=value["occurrence_id"],
            probable_cause=value["probable_cause"],
            diagnosis_confidence=value["diagnosis_confidence"],
            impact=value["impact"],
            operator_action=value["operator_action"],
            replayable=value["replayable"],
            determination_source=value["determination_source"],
            observed_at=value["observed_at"],
            diagnosed_at=value["diagnosed_at"],
        )
        if rec.facts_hash != value["facts_hash"]:
            raise OperatorFailureError(
                "facts_hash mismatch: carried "
                f"{value['facts_hash']!r} but the facts recompute to "
                f"{rec.facts_hash!r}")
        if rec.failure_id != value["failure_id"]:
            raise OperatorFailureError(
                "failure_id mismatch: carried "
                f"{value['failure_id']!r} but the facts recompute to "
                f"{rec.failure_id!r}")
        return rec


# ---------------------------------------------------------------------
# failure_summary roll-up and the failures.json document.
# ---------------------------------------------------------------------

def failure_summary(records: List[OperatorFailure], dropped: int = 0,
                    exhausted: int = 0,
                    failures_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Project the ``failure_summary`` roll-up from the same records
    ``failures.json`` carries. ``dropped`` / ``exhausted`` are the
    outbox totals; ``failures_sha256`` is the SHA-256 of the exact
    ``failures.json`` file bytes when a companion document exists,
    else None."""
    by_code: Dict[str, int] = {}
    by_class: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    for rec in records:
        by_code[rec.code] = by_code.get(rec.code, 0) + 1
        by_class[rec.failure_class] = by_class.get(rec.failure_class, 0) + 1
        by_severity[rec.severity] = by_severity.get(rec.severity, 0) + 1
    return {
        "total": len(records),
        "dropped": dropped,
        "exhausted": exhausted,
        "by_code": by_code,
        "by_class": by_class,
        "by_severity": by_severity,
        "failures_sha256": failures_sha256,
    }


def build_failures_doc(records: List[OperatorFailure], dropped: int = 0,
                       exhausted: int = 0) -> Dict[str, Any]:
    """The ``failures.json`` document shape: ``{schema_version,
    failures, summary}``. The summary here carries no pin (the pin
    lives in the package's ``failure_summary``, computed over the
    file bytes by whoever writes the file)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "failures": [rec.to_dict() for rec in records],
        "summary": failure_summary(records, dropped, exhausted),
    }


def write_failures_doc(path: str, records: List[OperatorFailure],
                       dropped: int = 0, exhausted: int = 0,
                       note: Optional[str] = None) -> Tuple[str, bytes]:
    """Write a ``failures.json`` document (indent 2, sorted keys,
    trailing newline — deterministic bytes) and return
    ``(sha256_hex, raw_bytes)``. The caller pins the returned hex
    into the package's ``failure_summary`` via
    :func:`merge_failures_into_package`."""
    doc = build_failures_doc(records, dropped, exhausted)
    if note is not None:
        doc["note"] = note
    raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with open(path, "wb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest(), raw


def merge_failures_into_package(package_path: str,
                                failures_path: str) -> Dict[str, Any]:
    """Bind a ``failures.json`` companion to its package: read the
    package, read the failures document bytes, verify the document
    (records recompute, summary reconciles), and set the package's
    ``failure_summary`` to the document's summary plus
    ``failures_sha256`` — the SHA-256 of the exact file bytes.
    Writes the package back (same plain ``json.dump`` style the
    D2/D3/D4 drivers use) and returns the new summary. Whoever
    writes the final ``failures.json`` must run this step, or the
    pin goes stale and the next replay fails closed."""
    with open(failures_path, "rb") as f:
        raw = f.read()
    records, errors = verify_failures_doc(raw)
    if errors:
        raise OperatorFailureError(
            f"failures document {failures_path} does not verify: "
            + "; ".join(errors))
    with open(package_path, encoding="utf-8") as f:
        pkg = json.load(f)
    summary = failure_summary(records)
    summary["failures_sha256"] = hashlib.sha256(raw).hexdigest()
    # Keep the package's own outbox totals when it has them: the
    # summary's dropped/exhausted reconcile against them.
    for source in ("failure_summary", "outbox_summary"):
        existing = pkg.get(source)
        if isinstance(existing, dict):
            for key in ("dropped", "exhausted"):
                if isinstance(existing.get(key), int):
                    summary[key] = existing[key]
    pkg["failure_summary"] = summary
    with open(package_path, "w", encoding="utf-8") as f:
        json.dump(pkg, f)
    return summary


def verify_failures_doc(doc_bytes: bytes,
                        expected_sha256: Optional[str] = None
                        ) -> Tuple[List[OperatorFailure], List[str]]:
    """Verify a ``failures.json`` document: the byte pin (when an
    expected hash is supplied), the schema, every record's
    recomputed digests, and the summary's reconciliation against
    its own records. Returns ``(records, errors)``; ``errors`` is
    empty on success. A tampered document fails here — this is the
    integrity coverage criterion 9 requires."""
    errors: List[str] = []
    if expected_sha256 is not None:
        actual = hashlib.sha256(doc_bytes).hexdigest()
        if actual != expected_sha256:
            errors.append(
                "failures.json does not match the package pin: "
                f"sha256 {actual} != pinned {expected_sha256}")
            return [], errors
    try:
        doc = json.loads(doc_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        return [], [f"failures.json is not valid JSON: {e}"]
    if not isinstance(doc, dict):
        return [], ["failures.json is not an object"]
    if doc.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            "failures.json schema_version must be "
            f"{SCHEMA_VERSION}, got {doc.get('schema_version')!r}")
    raw_records = doc.get("failures")
    if not isinstance(raw_records, list):
        errors.append("failures.json \"failures\" is not an array")
        return [], errors
    records: List[OperatorFailure] = []
    for i, raw in enumerate(raw_records):
        try:
            records.append(OperatorFailure.from_dict(raw))
        except OperatorFailureError as e:
            errors.append(f"failures[{i}] invalid: {e}")
    summary = doc.get("summary")
    if not isinstance(summary, dict):
        errors.append("failures.json \"summary\" is not an object")
    else:
        if summary.get("total") != len(records):
            errors.append(
                "failures.json summary total "
                f"{summary.get('total')!r} != record count {len(records)}")
        for key, projected in (
                ("by_code", "code"),
                ("by_class", "failure_class"),
                ("by_severity", "severity")):
            counts: Dict[str, int] = {}
            for rec in records:
                attr = getattr(rec, projected)
                counts[attr] = counts.get(attr, 0) + 1
            if summary.get(key) != counts:
                errors.append(
                    f"failures.json summary {key} "
                    f"{summary.get(key)!r} != projected {counts!r}")
        for key in ("dropped", "exhausted"):
            value = summary.get(key)
            if (not isinstance(value, int) or isinstance(value, bool)
                    or value < 0):
                errors.append(
                    f"failures.json summary {key} must be a "
                    f"non-negative integer, got {value!r}")
    return records, errors


# ---------------------------------------------------------------------
# Replay producer: cold-replay divergence records.
# ---------------------------------------------------------------------

def replay_divergence_records(report: Any) -> List[OperatorFailure]:
    """Map a failed cold replay to OperatorFailure records: one per
    failed check. ``key_lifecycle`` failing is a
    ``KeyContinuityBroken`` record (the D1 break in provable trust
    continuity); any other failed check is a ``ReplayDivergence``
    record with the check named in the facts. Both are deterministic
    mismatches (PROVEN). The occurrence id is derived from the
    failure id, so re-running the same replay over the same package
    emits the same records. ``report`` needs ``.node_id``,
    ``.leaf_count``, ``.checks`` (name -> "pass"/"fail"/"skip"),
    and ``.as_of`` (unix seconds, used for both timestamps)."""
    observed_at = format_rfc3339_millis(getattr(report, "as_of", 0))
    records: List[OperatorFailure] = []
    checks = getattr(report, "checks", {}) or {}
    for name in sorted(checks.keys()):
        if checks[name] != "fail":
            continue
        if name == "key_lifecycle":
            code = "KeyContinuityBroken"
            cause = ("cold replay: key lifecycle failed — checkpoints "
                     "do not verify under the key in force; a break in "
                     "provable trust continuity, not a software bug")
            impact = ("the package's checkpoints cannot be trusted "
                      "under the recorded key history")
        else:
            code = "ReplayDivergence"
            cause = f"cold replay: check {name} failed"
            impact = (f"the package's claims do not verify for check "
                      f"{name}")
        facts = {
            "node_id": getattr(report, "node_id", ""),
            "leaf_count": int(getattr(report, "leaf_count", 0)),
            "failed_check": name,
        }
        failure_id = operator_failure_id(
            SCHEMA_VERSION, FACTS_VERSION, code,
            facts_canonical_bytes(facts))
        records.append(OperatorFailure(
            schema_version=SCHEMA_VERSION,
            facts_version=FACTS_VERSION,
            code=code,
            failure_class=CODE_CLASS[code],
            severity=CODE_SEVERITY[code],
            subsystem="replay",
            facts=facts,
            occurrence_id=deterministic_occurrence_id(failure_id),
            probable_cause=cause,
            diagnosis_confidence=CODE_CONFIDENCE[code],
            impact=impact,
            operator_action=("investigate the divergent check; do not "
                             "rely on the package's claims for this check"),
            replayable=True,
            determination_source="Replay",
            observed_at=observed_at,
            diagnosed_at=observed_at,
        ))
    return records
