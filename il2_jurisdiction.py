# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""il2_jurisdiction.py -- jurisdiction policy packs as signed data.

A pack is DATA, not code: a signed JSON document naming the
regulation, the articles it maps to, the auditor checks that
evidence each article, the numeric parameters, the calibration
report for its thresholds, and the retention rule. The auditor
evaluates a ledger against the pack in force at each decision's
time and names the pack version in the certificate.

SIGNING (confirmed 2026-11-09): a pack update IS a policy change,
so a pack must be signed by the SAME 3-of-5 operator quorum as the
genesis manifest. A single key that could loosen thresholds (raise
an entropy bound, shrink retention) would be a silent backdoor.
Verification counts distinct valid signatures from the genesis
operator set against the genesis threshold -- exactly the
GenesisManifest rule. The pack lists its operator pubkeys so it is
self-describing; the auditor additionally requires that set to
equal the genesis operator set, so a pack cannot smuggle in its
own quorum.

TEMPORAL BINDING: packs are activated at a spine sequence number,
not a wall-clock time (leaf-level timestamps are untrusted). Each
decision is evaluated against the pack in force at ITS sequence.
A pack update never retroactively changes the verdict on past
decisions -- the evaluator reports the pack version per leaf range.

HONEST SCOPE: a pack maps evidence to articles; it does not make a
deployment compliant. 'gap' is a first-class verdict: the pack
declares what the overlay does not yet evidence (e.g. Art. 50
marking), and the evaluator confirms the gap rather than hiding it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_fleet import canonical_bytes  # noqa: E402
from il2_scope import ScopeGate  # noqa: E402
from keys import Ed25519Signer  # noqa: E402
import il2_crypto  # noqa: E402

PACK_STATUSES = ("covered", "partial", "supporting", "gap", "out_of_scope")
PACK_KINDS = ("jurisdiction", "scope")
# Fields every pack carries, whatever its kind. The kind-specific
# fields (articles/parameters/calibration/retention for a
# jurisdiction pack; scope_gate for a scope pack) are checked in
# validate_pack's kind branch.
REQUIRED_PACK_FIELDS = ("pack_id", "version", "jurisdiction", "regulation",
                        "effective_from", "operator_pubkeys_b64")
REQUIRED_JURISDICTION_FIELDS = ("parameters", "articles", "calibration",
                                "retention")
REQUIRED_ARTICLE_FIELDS = ("article", "title", "status", "checks",
                           "proof", "boundary")
KNOWN_CHECKS = ("epoch_trust", "spot_check", "grace_sequence",
                "human_overrides", "attestations")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class PackError(ValueError):
    pass


def canonical_pack_bytes(pack: Dict[str, Any]) -> bytes:
    """Canonical bytes of the pack EXCLUDING signatures -- the
    signatures cover the content, never themselves."""
    body = {k: v for k, v in pack.items() if k != "signatures"}
    return canonical_bytes(body)


def pack_fingerprint(pack: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_pack_bytes(pack)).hexdigest()


def validate_pack(pack: Dict[str, Any]) -> List[str]:
    """Schema validation. Returns a list of problems; empty means
    the pack is well-formed (it says nothing about whether the
    article claims are true -- that is the evaluator's job).
    Two kinds: "jurisdiction" (article mapping; the default when
    "kind" is absent, for the packs built before the field
    existed) and "scope" (a signed scope-gate rule set)."""
    problems: List[str] = []
    if not isinstance(pack, dict):
        return ["pack is not an object"]
    for field in REQUIRED_PACK_FIELDS:
        if field not in pack:
            problems.append(f"missing field: {field}")
    if not isinstance(pack.get("pack_id"), str) or not pack.get("pack_id"):
        problems.append("pack_id must be a non-empty string")
    if not isinstance(pack.get("version"), str) \
            or not _VERSION_RE.match(pack.get("version", "")):
        problems.append("version must be semver X.Y.Z")
    kind = pack.get("kind", "jurisdiction")
    if kind not in PACK_KINDS:
        problems.append(f"unknown pack kind {kind!r}")
        return problems
    if kind == "scope":
        return problems + _validate_scope_pack(pack)
    for field in REQUIRED_JURISDICTION_FIELDS:
        if field not in pack:
            problems.append(f"missing field: {field}")
    if not isinstance(pack.get("articles"), list) or not pack.get("articles"):
        problems.append("articles must be a non-empty list")
        return problems
    seen = set()
    for row in pack["articles"]:
        if not isinstance(row, dict):
            problems.append("article row is not an object")
            continue
        for field in REQUIRED_ARTICLE_FIELDS:
            if field not in row:
                problems.append(f"article {row.get('article', '?')}: missing {field}")
        art = row.get("article")
        if not isinstance(art, str) or not art:
            problems.append(
                f"article row has a non-string id: {art!r}")
        else:
            if art in seen:
                problems.append(f"duplicate article: {art}")
            seen.add(art)
        for field in ("title", "proof", "boundary"):
            if field in row and not isinstance(row[field], str):
                problems.append(f"article {art}: {field} must be a string")
        if row.get("status") not in PACK_STATUSES:
            problems.append(f"article {art}: unknown status {row.get('status')}")
        checks = row.get("checks", [])
        if not isinstance(checks, list) \
                or any(c not in KNOWN_CHECKS for c in checks):
            problems.append(f"article {art}: unknown check in {checks}")
        if row.get("status") == "gap" and checks:
            problems.append(f"article {art}: gap rows must not name checks")
        if row.get("status") == "out_of_scope" and checks:
            problems.append(f"article {art}: out-of-scope rows must not name checks")
    params = pack.get("parameters", {})
    if not isinstance(params, dict) or "max_grace" not in params \
            or "spot_check_sample" not in params:
        problems.append("parameters must include max_grace and spot_check_sample")
    return problems + _validate_signatures_block(pack)


def _validate_scope_pack(pack: Dict[str, Any]) -> List[str]:
    """Kind branch: a scope pack carries a signed scope-gate rule
    set instead of article rows. The rules are validated by the
    gate itself (default-deny, complete profiles, no duplicates);
    a pack with an invalid rule set cannot be signed."""
    problems: List[str] = []
    rules = pack.get("scope_gate")
    if not isinstance(rules, dict):
        problems.append("scope_gate must be an object")
    else:
        try:
            ScopeGate(rules)
        except ValueError as e:
            problems.append(f"scope_gate invalid: {e}")
    return problems + _validate_signatures_block(pack)


def _validate_signatures_block(pack: Dict[str, Any]) -> List[str]:
    """Signature list + operator list shape. Shared by both kinds:
    a pack that cannot name its signers cannot be verified."""
    problems: List[str] = []
    sigs = pack.get("signatures", [])
    if not isinstance(sigs, list):
        problems.append("signatures must be a list")
    else:
        for sig in sigs:
            if not isinstance(sig, dict) \
                    or not isinstance(sig.get("operator_pubkey_b64"), str) \
                    or not isinstance(sig.get("signature_b64"), str):
                problems.append("each signature needs operator_pubkey_b64 "
                                "and signature_b64 strings")
                break
    ops = pack.get("operator_pubkeys_b64")
    if not isinstance(ops, list) or not ops \
            or any(not isinstance(o, str) for o in ops):
        problems.append("operator_pubkeys_b64 must be a non-empty list "
                        "of base64 strings")
    return problems


def sign_pack(pack: Dict[str, Any], operator_priv: bytes,
              algorithm_id: str = "ed25519") -> Dict[str, Any]:
    """Append one operator's signature (deduplicated by pubkey).
    Returns a new pack dict; the input is not mutated. The signer
    must be one of the pack's listed operators -- enforced here, so
    a stray key cannot even be recorded. The pack is schema-validated
    first: an invalid pack raises PackError, never a bare KeyError
    or TypeError from a malformed field."""
    problems = validate_pack(pack)
    if problems:
        raise PackError(f"cannot sign an invalid pack: {problems[0]}")
    import base64 as _b64
    pub = il2_crypto.public_key_from_private(algorithm_id, operator_priv)
    pub_b64 = _b64.b64encode(pub).decode("ascii")
    if pub_b64 not in pack.get("operator_pubkeys_b64", []):
        raise PackError("signer is not a listed pack operator")
    out = dict(pack)
    sigs = [dict(s) for s in pack.get("signatures", [])]
    if any(s.get("operator_pubkey_b64") == pub_b64 for s in sigs):
        return out  # already signed; duplicates do not count twice
    # The signature array is EXCLUDED from the pack's canonical
    # bytes, so the id rides on the signature entry, not in the
    # signed object; the verifier enforces key/signature length
    # agreement per algorithm. Old entries without the id verify
    # as ed25519 -- the on-disk packs are not re-signed.
    sig = _b64.b64encode(il2_crypto.sign_with(
        algorithm_id, operator_priv,
        canonical_pack_bytes(pack))).decode()
    sigs.append({"operator_pubkey_b64": pub_b64,
                 "signature_b64": sig,
                 "algorithm_id": algorithm_id})
    out["signatures"] = sigs
    return out


def verify_pack_signatures(pack: Dict[str, Any],
                           operator_pubkeys: List[bytes],
                           threshold: int) -> Tuple[bool, Dict[str, Any]]:
    """Count distinct valid signatures from the given operator set.
    Returns (ok, details). A signature from a non-operator, a
    duplicate, or a bad signature does not count."""
    import base64 as _b64
    details: Dict[str, Any] = {"valid": 0, "threshold": threshold,
                                "signers": [], "problems": []}
    if not isinstance(pack, dict):
        details["problems"].append("pack is not an object")
        return False, details
    if threshold < 1 or threshold > len(operator_pubkeys):
        details["problems"].append("threshold out of range for operator set")
        return False, details
    allowed = {_b64.b64encode(p).decode("ascii") for p in operator_pubkeys}
    seen = set()
    for sig in pack.get("signatures") or []:
        if not isinstance(sig, dict):
            details["problems"].append("signature entry is not an object")
            continue
        pub_b64 = sig.get("operator_pubkey_b64")
        if not isinstance(pub_b64, str):
            details["problems"].append("signature entry has a non-string "
                                       "operator_pubkey_b64")
            continue
        if pub_b64 in seen:
            details["problems"].append(f"duplicate signature from {pub_b64[:12]}")
            continue
        if pub_b64 not in allowed:
            details["problems"].append(f"signature from non-operator {pub_b64[:12]}")
            continue
        seen.add(pub_b64)
        try:
            pub = _b64.b64decode(pub_b64)
            sig_bytes = _b64.b64decode(sig["signature_b64"], validate=True)
            ok, reason = il2_crypto.verify_signature(
                sig.get("algorithm_id"), pub,
                canonical_pack_bytes(pack), sig_bytes)
            if ok:
                details["valid"] += 1
                details["signers"].append(pub_b64)
            else:
                details["problems"].append(
                    f"bad signature from {pub_b64[:12]} ({reason})")
        except Exception as e:
            details["problems"].append(f"unverifiable signature: {e}")
    return details["valid"] >= threshold, details


SCOPE_PACK_ID = "il2-scope-gate"


def build_scope_pack(operator_pubkeys_b64: List[str],
                     rules: Dict[str, Any],
                     version: str = "1.0.0",
                     effective_from: str = "2026-11-09",
                     supersedes: Optional[str] = None) -> Dict[str, Any]:
    """A scope pack: the signed, versioned rule set the sidecar's
    scope gate loads. It is a pack in the same sense as the
    jurisdiction packs -- same 3-of-5 genesis operator quorum,
    same canonical bytes, same registry -- but a different kind:
    it carries deployment client profiles, not article rows.
    The separation is deliberate: jurisdiction packs are shared
    across deployments and change when regulations change; scope
    profiles are deployment-specific and change when clients
    change. One scope change costs one signing ceremony, not
    three pack bumps, and a client change never churns a
    regulatory mapping's version."""
    return {
        "pack_id": SCOPE_PACK_ID,
        "kind": "scope",
        "version": version,
        "jurisdiction": "deployment",
        "regulation": "IL² scope gate — deployment client profiles",
        "effective_from": effective_from,
        "supersedes": supersedes,
        "scope_gate": rules,
        "note": ("Scope profiles are deployment-specific client bindings. "
                 "The rules are signed by the same operator quorum as the "
                 "jurisdiction packs; the sidecar refuses to start on a "
                 "pack whose quorum does not verify. A scope change is a "
                 "new pack version, never an unsigned file edit."),
        "operator_pubkeys_b64": list(operator_pubkeys_b64),
        "signatures": [],
    }


def load_scope_pack(pack: Dict[str, Any],
                    operator_pubkeys: List[bytes],
                    threshold: int) -> Tuple[ScopeGate, str]:
    """Verify a signed scope pack and return (ScopeGate, pack
    fingerprint). Raises PackError on schema problems, on a pack
    whose listed operator set differs from the caller's set (a
    pack cannot smuggle in its own quorum -- the same rule the
    auditor enforces for jurisdiction packs), or on quorum
    failure. The gate's fingerprint is the PACK fingerprint, so
    the sidecar's fold binds every leaf to the signed pack, not
    to an unsigned rules file."""
    problems = validate_pack(pack)
    if problems:
        raise PackError(f"scope pack invalid: {problems[0]}")
    if pack.get("kind", "jurisdiction") != "scope":
        raise PackError("not a scope pack")
    import base64 as _b64
    listed = sorted(pack.get("operator_pubkeys_b64", []))
    given = sorted(_b64.b64encode(p).decode("ascii") for p in operator_pubkeys)
    if listed != given:
        raise PackError("scope pack operator set differs from the operator set")
    ok, details = verify_pack_signatures(pack, operator_pubkeys, threshold)
    if not ok:
        raise PackError(
            f"scope pack quorum not met: {details['valid']}/{threshold} "
            f"valid signatures; {details['problems']}")
    fp = pack_fingerprint(pack)
    return ScopeGate(pack["scope_gate"], fingerprint=fp), fp


class PackRegistry:
    """Packs, registered after schema + quorum verification, and
    activated at spine sequence numbers. pack_at(seq) is the pack in
    force at that sequence -- the temporal binding the evaluator
    uses, so an update never rewrites past verdicts. The registry
    is kind-aware: jurisdiction packs and scope packs activate on
    independent timelines (a scope change must not move the
    jurisdiction pack in force, and vice versa)."""

    def __init__(self) -> None:
        self.packs: Dict[str, Dict[str, Any]] = {}
        # (seq, fingerprint, kind, pack_id) -- roadmap 9 D5:
        # several jurisdiction packs are active at once, each
        # on its own version timeline, so the timeline is keyed
        # by (kind, pack_id), not kind alone. A scope pack has
        # exactly one pack_id ("il2-scope-gate"), so its
        # timeline is unchanged.
        self.activations: List[Tuple[int, str, str, str]] = []

    def register(self, pack: Dict[str, Any],
                 operator_pubkeys: List[bytes], threshold: int) -> str:
        problems = validate_pack(pack)
        if problems:
            raise PackError(f"pack invalid: {problems}")
        # Operator-set EQUALITY, mirroring load_scope_pack and
        # the Rust verify_pack_envelope: a pack listing a
        # subset of the operators (signed by all listed) must
        # not pass here while the sidecar refuses it at
        # staging — the five-place check demands both sides
        # agree on what counts as a valid pack.
        import base64 as _b64
        listed = sorted(pack.get("operator_pubkeys_b64", []))
        given = sorted(_b64.b64encode(p).decode("ascii") for p in operator_pubkeys)
        if listed != given:
            raise PackError(
                "pack operator set differs from the operator set")
        ok, details = verify_pack_signatures(pack, operator_pubkeys, threshold)
        if not ok:
            raise PackError(
                f"pack quorum not met: {details['valid']}/{threshold} "
                f"valid signatures; {details['problems']}")
        fp = pack_fingerprint(pack)
        self.packs[fp] = pack
        return fp

    def activate(self, fingerprint: str, at_seq: int,
                 kind: Optional[str] = None,
                 pack_id: Optional[str] = None) -> Dict[str, Any]:
        """Record an activation. Returns the spine-ready record:
        the caller appends it to the ledger (a PACK_ACTIVATED leaf),
        so activation itself is part of the auditable history.
        The kind comes from the pack itself (a scope pack must not
        be activatable as a jurisdiction pack by a missing
        argument); an explicit kind that disagrees is refused.
        The strictly-increasing rule is per (kind, pack_id):
        two jurisdiction packs activate on independent
        timelines (roadmap 9 D5)."""
        if fingerprint not in self.packs:
            raise PackError("unknown pack fingerprint")
        pack = self.packs[fingerprint]
        pack_kind = pack.get("kind", "jurisdiction")
        if kind is None:
            kind = pack_kind
        if kind != pack_kind:
            raise PackError(
                f"pack kind is {pack_kind!r}, cannot activate as {kind!r}")
        if pack_id is None:
            pack_id = pack["pack_id"]
        elif pack_id != pack["pack_id"]:
            raise PackError(
                f"pack id is {pack['pack_id']!r}, cannot activate as "
                f"{pack_id!r}")
        same = [a for a in self.activations
                if a[2] == kind and a[3] == pack_id]
        if same and at_seq <= same[-1][0]:
            raise PackError("activation seq must strictly increase")
        self.activations.append((at_seq, fingerprint, kind, pack_id))
        return {"event": "PACK_ACTIVATED", "kind": kind,
                "decision": "PACK_ACTIVATED",
                "pack_id": pack["pack_id"],
                "pack_version": pack["version"],
                "pack_fingerprint": fingerprint, "at_seq": at_seq}

    def record_activation(self, fingerprint: str, at_seq: int,
                          kind: str, pack_id: Optional[str] = None) -> None:
        """Record an activation whose pack contents are NOT
        available (a historical pack: the export carries only
        the active pack's JSON). Same strictly-increasing rule
        as activate(), but no registration requirement -- the
        auditor uses it to rebuild the activation timeline
        from scope_pack_history, where only the current pack
        can be registered. pack_at() still returns None for
        such seqs (no contents to return); use
        activation_fingerprint_at() for the timeline.
        The rule is per (kind, pack_id) (roadmap 9 D5); a
        pack_id of None groups with the other unidentified
        activations of the kind, which is the pre-D5
        behaviour for scope."""
        same = [a for a in self.activations
                if a[2] == kind and a[3] == pack_id]
        if same and at_seq <= same[-1][0]:
            raise PackError("activation seq must strictly increase")
        self.activations.append((at_seq, fingerprint, kind, pack_id))

    def activation_fingerprint_at(self, seq: int,
                                  kind: str = "jurisdiction",
                                  pack_id: Optional[str] = None
                                  ) -> Optional[str]:
        """Fingerprint in force at `seq` from the activation
        timeline alone (no pack contents needed) -- the
        timeline view for historical packs, where pack_at()
        returns None. With a pack_id, only that pack's
        timeline is consulted (roadmap 9 D5); without one,
        the last activation of the kind, as before."""
        chosen = None
        for at_seq, fp, k, pid in self.activations:
            if k != kind or (pack_id is not None and pid != pack_id):
                continue
            if at_seq <= seq:
                chosen = fp
            else:
                break
        return chosen

    def pack_at(self, seq: int, kind: str = "jurisdiction",
                pack_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Pack in force at `seq`. With a pack_id, that pack's
        timeline (roadmap 9 D5); without one, the last
        activation of the kind, as before."""
        chosen = None
        for at_seq, fp, k, pid in self.activations:
            if k != kind or (pack_id is not None and pid != pack_id):
                continue
            if at_seq <= seq:
                chosen = fp
            else:
                break
        return self.packs.get(chosen) if chosen else None

    def packs_at(self, seq: int, kind: str = "jurisdiction"
                 ) -> Dict[str, Dict[str, Any]]:
        """Every pack in force at `seq`, by pack_id (roadmap 9
        D5): the active set for a kind with several concurrent
        packs. Packs without registered contents (historical
        activations) are absent -- use
        activation_fingerprint_at() for their timeline."""
        out: Dict[str, Dict[str, Any]] = {}
        for at_seq, fp, k, pid in self.activations:
            if k != kind or at_seq > seq or pid is None:
                continue
            pack = self.packs.get(fp)
            if pack is not None:
                out[pid] = pack
        return out

    def fingerprint_at(self, seq: int, kind: str = "jurisdiction") -> Optional[str]:
        pack = self.pack_at(seq, kind)
        return pack_fingerprint(pack) if pack else None


def evaluate_pack(leaves: List[Dict[str, Any]], checks: Dict[str, str],
                  pack: Dict[str, Any],
                  override_disclosure: Optional[Dict[str, Any]] = None
                  ) -> Dict[str, Any]:
    """Evaluate one spine against one pack. `checks` is the
    auditor's check dict (epoch_trust, spot_check, grace_sequence,
    human_overrides). Each article row maps to its named checks;
    a row is 'pass' only if every named check passed. 'gap' and
    'out_of_scope' rows are reported, never fudged into a pass:
    a gap means the overlay does not yet provide that evidence, and
    the evaluator confirms it (e.g. Art. 50: no MARKED event in the
    spine). A 'fail' verdict on a covered/partial article is what
    fails an audit; gaps do not fail it -- they are disclosed.
    The pack is schema-validated first: an invalid pack raises
    PackError, never a bare KeyError from a missing field."""
    problems = validate_pack(pack)
    if problems:
        raise PackError(f"cannot evaluate an invalid pack: {problems[0]}")
    articles: Dict[str, Any] = {}
    summary = {"pass": 0, "fail": 0, "gap": 0, "not_applicable": 0}
    for row in pack["articles"]:
        art = str(row["article"])
        status = row["status"]
        if status == "out_of_scope":
            verdict, evidence = "not_applicable", row["boundary"]
        elif status == "gap":
            required = row.get("requires_event")
            if required:
                found = any(leaf.get("event") == required for leaf in leaves)
                evidence = (f"no {required} event in the spine"
                            if not found else
                            f"{required} events present, but this pack version "
                            "still marks the article a gap")
                verdict = "gap"
            else:
                verdict, evidence = "gap", row["boundary"]
        else:
            failed = [c for c in row.get("checks", []) if checks.get(c) != "pass"]
            if failed:
                verdict = "fail"
                evidence = f"checks failed: {failed}"
            elif row.get("requires_event"):
                required = row["requires_event"]
                if not any(leaf.get("event") == required for leaf in leaves):
                    verdict, evidence = "gap", f"no {required} event in the spine"
                else:
                    verdict, evidence = "pass", f"checks passed; {required} present"
            else:
                verdict, evidence = "pass", "named checks passed"
            if status == "partial" and verdict == "pass":
                evidence += "; partial: " + row["boundary"]
        articles[art] = {"status": status, "verdict": verdict, "evidence": evidence}
        summary[verdict if verdict in summary else "fail"] += 1
    if override_disclosure is not None:
        articles.setdefault("_overrides", {
            "status": "disclosure",
            "verdict": "pass" if not override_disclosure.get("invalid") else "fail",
            "evidence": (f"{override_disclosure.get('count', 0)} override(s), "
                         f"{override_disclosure.get('valid', 0)} valid, "
                         f"{len(override_disclosure.get('invalid', []))} invalid"),
        })
    return {"pack_id": pack["pack_id"], "pack_version": pack["version"],
            "pack_fingerprint": pack_fingerprint(pack),
            "articles": articles, "summary": summary}


# ----------------------------------------------------------------------
# The EU AI Act pack (v1.0.0)
# ----------------------------------------------------------------------

def build_eu_pack(operator_pubkeys_b64: List[str]) -> Dict[str, Any]:
    """The EU AI Act pack, from the corrected line-by-line map
    (2026-11-09). Article 12 is the primary row (record-keeping),
    not Article 11; Article 14 is partial, not satisfied; Article
    50 is a declared gap (no MARKED event yet); Article 10 is out
    of scope. Timeline per Regulation (EU) 2026/1744 (Digital
    Omnibus, in force 27 July 2026): Annex III obligations from
    2 Dec 2027, Annex I products from 2 Aug 2028, Art. 50 in force
    since 2 Aug 2026. This is a mapping of evidence to articles,
    not a legal determination and not a compliance certificate."""
    return {
        "pack_id": "eu-ai-act",
        "version": "1.1.0",
        "jurisdiction": "European Union",
        "regulation": "Regulation (EU) 2024/1689 (AI Act), as amended by "
                      "Regulation (EU) 2026/1744 (Digital Omnibus)",
        "effective_from": "2026-11-09",
        "supersedes": "1.0.0",
        "timeline": {
            "annex_iii_applies": "2027-12-02",
            "annex_i_applies": "2028-08-02",
            "article_50_applies": "2026-08-02",
            "note": "Annex III high-risk obligations move to 2 Dec 2027 "
                    "under Reg. (EU) 2026/1744; Art. 50 transparency has "
                    "applied since 2 Aug 2026.",
        },
        "parameters": {
            "k_max": 0.888,
            "epsilon_initial": 0.80,
            "epsilon_max": 2.50,
            "max_grace": 6,
            "spot_check_sample": 300,
            "detection_bound_fraction": 0.01,
            "entropy_min": 1.0,
            "entropy_max": 6.5,
            "entropy_window_words": 256,
            "max_output_words": 2000,
            "epoch_size": 10000,
        },
        "articles": [
            {
                "article": "9", "title": "Risk management system",
                "status": "partial",
                "checks": ["grace_sequence"],
                "proof": "Stateful grace & gavel replay: the auditor replays "
                          "the recorded decision sequence, verifying every "
                          "transient breach incremented grace and triggered a "
                          "hard TRIP at max_grace.",
                "boundary": "Proves the control loop executed its rules, not "
                            "that the model never generated toxic intent inside "
                            "the safe envelope. 'Maintained throughout the "
                            "lifecycle' is supported by staged, signed "
                            "policy/pack updates; the risk assessment itself "
                            "is a human/legal product.",
            },
            {
                "article": "11", "title": "Technical documentation",
                "status": "supporting",
                "checks": ["epoch_trust"],
                "proof": "RFC 6962 consistency chain: sequential and binary "
                          "Merkle spines unbroken, append-only, matching the "
                          "fleet's quorum root.",
                "boundary": "Proves the ledger is tamper-evident and intact, "
                            "not that recorded parameters reflected ground "
                            "truth. The ledger is evidence FOR the Annex IV "
                            "documentation, not the documentation itself.",
            },
            {
                "article": "12", "title": "Record-keeping",
                "status": "covered",
                "checks": ["epoch_trust", "spot_check", "grace_sequence"],
                "proof": "Automatically generated, hash-only logs: every "
                          "decision bound to policy fingerprint, k_t, "
                          "epsilon_t, distance, breach, grace and sequence, "
                          "with Merkle inclusion and consistency proofs.",
                "boundary": "Proves the logs are complete and tamper-evident "
                            "as recorded, not that the recorded values are "
                            "truthful.",
            },
            {
                "article": "13",
                "title": "Transparency and provision of information to deployers",
                "status": "partial",
                "checks": ["spot_check"],
                "proof": "Every decision leaf binds the policy fingerprint "
                          "and config in force at its sequence, so a deployer "
                          "can verify exactly what governed each output.",
                "boundary": "Proves what governed each decision, not that "
                            "the deployer's instructions or information were "
                            "adequate.",
            },
            {
                "article": "14", "title": "Human oversight",
                "status": "partial",
                "checks": ["human_overrides", "grace_sequence"],
                "proof": "Human oversight is recorded, not assumed: override "
                          "leaves are append-only, signed by "
                          "quorum-registered officers, single-leaf scoped, "
                          "and counted and attributed in the certificate; "
                          "trips and quarantines surface for review.",
                "boundary": "Proves interventions are recorded, attributed "
                            "and countable; it does not prove the human "
                            "decisions were correct, and the review-queue UI "
                            "is a deployment component, not in this code.",
            },
            {
                "article": "15",
                "title": "Accuracy, robustness and cybersecurity",
                "status": "partial",
                "checks": ["grace_sequence", "epoch_trust"],
                "proof": "Contraction bound k < k_max enforced at runtime "
                          "with fail-closed ERROR/DENY; Byzantine fleet "
                          "defences (consistency proofs, quorum revocation, "
                          "shared probes) resist tampering and lying nodes.",
                "boundary": "Proves recorded parameters stayed in bounds and "
                            "the spine resisted tampering; does not prove "
                            "robustness against all attacks -- on-anchor "
                            "harmful output evades distance checks.",
            },
            {
                "article": "50", "title": "Transparency obligations",
                "status": "partial",
                "checks": ["spot_check"],
                "requires_event": "MARKED",
                "proof": "The sidecar marks every released AI output with "
                          "a machine-readable header (X-IL2-AI-Generated) "
                          "and appends a MARKED leaf binding the output "
                          "hash, the decision leaves it covers, and the "
                          "marking method to the spine; the auditor "
                          "spot-checks MARKED leaves and the evaluator "
                          "requires at least one in the window.",
                "boundary": "Proves the output was labelled as it left "
                            "the sidecar; it does not prove downstream "
                            "users preserved the label, and it covers "
                            "text outputs only -- image/audio/video "
                            "marking is a deployment extension. Article "
                            "50 has applied since 2 Aug 2026.",
            },
            {
                "article": "72", "title": "Post-market monitoring",
                "status": "partial",
                "checks": ["spot_check", "grace_sequence"],
                "proof": "The ledger IS the post-market record: trips, "
                          "quarantines and overrides are the monitoring "
                          "signal, retained and tamper-evident.",
                "boundary": "Proves the record exists and is intact; "
                            "monitoring judgments and follow-up actions "
                            "remain human.",
            },
            {
                "article": "73", "title": "Reporting of serious incidents",
                "status": "partial",
                "checks": ["human_overrides", "grace_sequence"],
                "proof": "Trip, quarantine and override events form the "
                          "incident feed, each bound to its decision leaf "
                          "and attributable.",
                "boundary": "Proves the events are recorded; the decision "
                            "that an incident is serious and its filing "
                            "remain human/legal.",
            },
            {
                "article": "10", "title": "Data and data governance",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: the overlay governs deployment-time "
                          "behaviour, not training data.",
                "boundary": "Training-data governance is outside the "
                            "overlay's scope; a deployer must evidence it "
                            "separately.",
            },
        ],
        "calibration": {
            "measured": "2026-11-09",
            "method": "Reference sidecar against a deterministic mock "
                      "upstream: clean English report text, random-word "
                      "gibberish (680-word vocabulary), degenerate repetition.",
            "entropy": {
                "clean_bits": 5.34, "gibberish_bits": 7.65,
                "repeat_bits": 0.0, "window_words": 256,
                "threshold_min": 1.0, "threshold_max": 6.5,
            },
            "note": "Word entropy is capped by log2(distinct words in the "
                    "window); thresholds must be re-measured per deployment "
                    "vocabulary and shipped with the pack. A threshold nobody "
                    "measured is a guess, not a control.",
        },
        "retention": {
            "years": 10,
            "rule": "Decision leaves are hash-only and retained for the "
                    "pack's retention period; raw payloads live only in the "
                    "retention store and may be erased on request without "
                    "breaking the Merkle spine (the spine holds hashes, "
                    "not text).",
            "erasure": "Erasure applies to the retention store, never to "
                       "the spine: deleting a spine leaf would break the "
                       "root and is refused by the store's INSERT-only triggers.",
            "note": "The retention period is a deployment choice recorded "
                    "in the pack; the Act requires logs under the provider's "
                    "quality management system (Art. 17) without fixing a "
                    "single statutory number here.",
        },
        "operator_pubkeys_b64": list(operator_pubkeys_b64),
        "signatures": [],
    }


# ----------------------------------------------------------------------
# The ISO/IEC 42001 pack (v1.0.0)
# ----------------------------------------------------------------------

def build_iso42001_pack(operator_pubkeys_b64: List[str]) -> Dict[str, Any]:
    """The ISO/IEC 42001:2023 pack (AIMS — AI management system).
    Structure verified against public summaries (2026-11-09):
    clauses 4-10 (Plan-Do-Check-Act), Annex A with 38 reference
    controls across 9 objectives A.2-A.10 (A.2=3, A.3=2, A.4=5,
    A.5=4, A.6=9, A.7=5, A.8=4, A.9=3, A.10=3). Published December
    2023, first edition, ISO/IEC JTC 1/SC 42; certification by
    accredited bodies (audited against ISO/IEC TS 42006). It is NOT
    a harmonised standard under Regulation (EU) 2024/1689:
    certification supports but does not by itself demonstrate AI
    Act conformity. Mapping is at clause / control-area level, not
    per sub-control -- a future pack version can go deeper. The
    licensed standard is the authoritative source for normative
    wording; row titles here are paraphrases from public summaries.
    This pack maps evidence to clauses and controls; it is not a
    certification and does not replace a certification-body audit."""
    return {
        "pack_id": "iso-iec-42001",
        "version": "1.1.0",
        "jurisdiction": "International",
        "regulation": "ISO/IEC 42001:2023 — Information technology — "
                      "Artificial intelligence — Management system",
        "effective_from": "2026-11-09",
        "supersedes": "1.0.0",
        "timeline": {
            "published": "2023-12",
            "edition": "first",
            "body": "ISO/IEC JTC 1/SC 42",
            "certification": "Accredited certification bodies, audited "
                            "against ISO/IEC TS 42006.",
            "note": "Not a harmonised standard under Regulation (EU) "
                    "2024/1689: ISO/IEC 42001 certification supports but "
                    "does not by itself demonstrate AI Act conformity.",
        },
        "parameters": {
            "k_max": 0.888,
            "epsilon_initial": 0.80,
            "epsilon_max": 2.50,
            "max_grace": 6,
            "spot_check_sample": 300,
            "detection_bound_fraction": 0.01,
            "entropy_min": 1.0,
            "entropy_max": 6.5,
            "entropy_window_words": 256,
            "max_output_words": 2000,
            "epoch_size": 10000,
        },
        "articles": [
            {
                "article": "4", "title": "Context of the organization",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: the overlay cannot evidence an "
                          "organisation's internal/external context, "
                          "interested parties, or AIMS scope.",
                "boundary": "Scope determination is a management "
                            "activity; the overlay governs what happens "
                            "inside the declared scope.",
            },
            {
                "article": "5", "title": "Leadership",
                "status": "supporting",
                "checks": ["spot_check"],
                "proof": "Every decision leaf binds the policy "
                          "fingerprint in force at its sequence, so an "
                          "auditor can verify exactly which AI policy "
                          "governed each output.",
                "boundary": "Proves which policy governed each "
                            "decision, not that top management committed "
                            "to it or that roles and authorities were "
                            "assigned.",
            },
            {
                "article": "6.1.2", "title": "AI risk assessment",
                "status": "partial",
                "checks": ["grace_sequence"],
                "proof": "Stateful grace & gavel replay: the auditor "
                          "replays the recorded decision sequence, "
                          "verifying every transient breach incremented "
                          "grace and triggered a hard TRIP at max_grace.",
                "boundary": "Proves the risk-treatment loop executed "
                            "its rules per decision, not that the risk "
                            "assessment itself was complete or correct.",
            },
            {
                "article": "6.1.3",
                "title": "AI risk treatment and Statement of Applicability",
                "status": "partial",
                "checks": ["spot_check"],
                "proof": "Every decision leaf binds the policy "
                          "fingerprint and config in force at its "
                          "sequence, and the pack itself is the "
                          "versioned, quorum-signed record of which "
                          "controls and parameters were in force.",
                "boundary": "Proves which controls governed each "
                            "decision; the Statement of Applicability "
                            "document itself is organisational.",
            },
            {
                "article": "6.1.4", "title": "AI system impact assessment",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "IMPACT_ASSESSMENT",
                "proof": "The IMPACT_ASSESSMENT leaf binds a signed "
                          "impact assessment to the spine: the "
                          "assessor's signature, the document's hash, "
                          "the scope, and the validity window, verified "
                          "by the auditor against the signer registry.",
                "boundary": "Proves a signed assessment with a given "
                            "hash is on the spine and its signer was a "
                            "registered assessor in good standing when "
                            "they signed. It does not prove the "
                            "assessment's contents are true or complete, "
                            "and an expired assessment is valid history, "
                            "not current evidence (disclosed on the "
                            "certificate).",
            },
            {
                "article": "6.2", "title": "AI objectives",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: objectives are set by management, not "
                          "measured by the overlay.",
                "boundary": "The overlay can evidence progress against "
                            "an objective only once the objective is "
                            "expressed as a measurable control.",
            },
            {
                "article": "6.3", "title": "Planning of changes",
                "status": "supporting",
                "checks": ["epoch_trust"],
                "proof": "Staged policy updates and POLICY_ACTIVATED "
                          "leaves prove changes are planned, staged, "
                          "and activated with a sequenced record.",
                "boundary": "Proves change events are recorded and "
                            "sequenced; the quality of the planning is "
                            "organisational.",
            },
            {
                "article": "7.2/7.3", "title": "Competence and awareness",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: the overlay holds keys, not "
                          "competence. An officer's registered key "
                          "proves a key was registered, not that the "
                          "officer was trained.",
                "boundary": "Training and awareness records are "
                            "organisational evidence.",
            },
            {
                "article": "7.5", "title": "Documented information",
                "status": "partial",
                "checks": ["epoch_trust", "spot_check"],
                "proof": "The ledger IS controlled documented "
                          "information: hash-only, append-only, "
                          "versioned by policy fingerprint, with "
                          "Merkle inclusion and consistency proofs.",
                "boundary": "Proves the records are intact and "
                            "versioned; document-control procedures "
                            "(approval, distribution, retention) are "
                            "organisational.",
            },
            {
                "article": "8.2/8.3",
                "title": "Operational AI risk assessment and treatment",
                "status": "partial",
                "checks": ["grace_sequence"],
                "proof": "The grace replay proves the operational "
                          "risk loop ran on every recorded decision: "
                          "breaches escalated, trips fired at max_grace.",
                "boundary": "Proves the operational loop executed; the "
                            "risk criteria it applied are policy "
                            "content, not code.",
            },
            {
                "article": "8.4",
                "title": "Operational AI system impact assessment",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "IMPACT_ASSESSMENT",
                "proof": "As 6.1.4: a signed IMPACT_ASSESSMENT leaf on "
                          "the spine, verified by the auditor. Repeated "
                          "assessments at operational intervals appear "
                          "as further leaves with later issued_at times.",
                "boundary": "Proves assessments were bound to the spine "
                            "when made; it does not prove they were made "
                            "at the right intervals -- the certificate "
                            "discloses each attestation's issued_at, so "
                            "the interval is checkable, not asserted.",
            },
            {
                "article": "9.1",
                "title": "Monitoring, measurement, analysis and evaluation",
                "status": "partial",
                "checks": ["spot_check", "grace_sequence"],
                "proof": "The ledger is the monitoring record: trips, "
                          "quarantines and overrides are the "
                          "measurement signal, retained and "
                          "tamper-evident, with per-step parameters.",
                "boundary": "Proves the record exists and is intact; "
                            "analysis judgments and follow-up actions "
                            "remain human.",
            },
            {
                "article": "9.2", "title": "Internal audit",
                "status": "partial",
                "checks": ["epoch_trust", "spot_check", "human_overrides"],
                "proof": "The auditor IS an internal-audit function: "
                          "independent of the node, auditor-chosen "
                          "random samples, signed certificates stating "
                          "scope and limits, override disclosure.",
                "boundary": "Proves the audit was performed and its "
                            "results; it is not a certification-body "
                            "audit and does not replace the "
                            "organisation's internal audit programme.",
            },
            {
                "article": "9.3", "title": "Management review",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: review minutes and decisions are human "
                          "records.",
                "boundary": "The certificate is an input to management "
                            "review, not the review itself.",
            },
            {
                "article": "10.1",
                "title": "Nonconformity and corrective action",
                "status": "partial",
                "checks": ["human_overrides", "grace_sequence"],
                "proof": "Trips, quarantines and overrides form the "
                          "nonconformity register: each recorded, "
                          "attributed, and bound to its corrective "
                          "action (override, quarantine, resync).",
                "boundary": "Proves nonconformities are recorded and "
                            "acted on; root-cause analysis and the "
                            "corrective-action decision remain human.",
            },
            {
                "article": "10.2", "title": "Continual improvement",
                "status": "supporting",
                "checks": ["epoch_trust"],
                "proof": "Pack versioning, staged updates and the "
                          "adaptive epsilon (which heals after trips) "
                          "show the system changing over time with a "
                          "complete record of each change.",
                "boundary": "Proves change happened with a record, not "
                            "that it was improvement.",
            },
            {
                "article": "A.2",
                "title": "Policies related to AI (3 controls)",
                "status": "supporting",
                "checks": ["spot_check"],
                "proof": "The policy fingerprint bound to every "
                          "decision leaf proves which AI policy was in "
                          "force, and the pack records its version and "
                          "quorum signatures.",
                "boundary": "Proves which policy governed each "
                            "decision, not the policy's content, "
                            "approval, or review.",
            },
            {
                "article": "A.3",
                "title": "Internal organization (2 controls)",
                "status": "partial",
                "checks": ["human_overrides"],
                "proof": "The officer registry and override "
                          "attribution prove the override role exists, "
                          "is registered, and is exercised -- who can "
                          "override, whose signature, which incident.",
                "boundary": "Proves the override role is registered "
                            "and exercised; the full RACI and the "
                            "concern-reporting channel are "
                            "organisational.",
            },
            {
                "article": "A.4",
                "title": "Resources for AI systems (5 controls)",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: the overlay does not inventory data, "
                          "tooling, compute, or personnel resources.",
                "boundary": "A resource inventory is organisational "
                            "evidence; the sidecar measures the "
                            "boundary, not the inventory.",
            },
            {
                "article": "A.5",
                "title": "Assessing impacts of AI systems (4 controls)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "IMPACT_ASSESSMENT",
                "proof": "As 6.1.4: the signed IMPACT_ASSESSMENT leaf "
                          "is the control's evidence, verified by the "
                          "auditor against the signer registry.",
                "boundary": "As 6.1.4: proves the assessment was signed "
                            "and bound, not that its analysis is correct.",
            },
            {
                "article": "A.6",
                "title": "AI system life cycle (9 controls)",
                "status": "partial",
                "checks": ["grace_sequence", "spot_check"],
                "proof": "Per-step decision records across operation "
                          "and monitoring; verification and validation "
                          "via the auditor's replay; deployment via "
                          "staged, signed activation leaves.",
                "boundary": "Proves the operational lifecycle is "
                            "recorded and verified; design, "
                            "development and retirement stages are not "
                            "in the ledger.",
            },
            {
                "article": "A.7",
                "title": "Data for AI systems (5 controls)",
                "status": "partial",
                "checks": ["spot_check"],
                "proof": "Hash-only retention and input/output hashes "
                          "bind provenance without retaining text; "
                          "provenance flags are recorded per decision.",
                "boundary": "Proves provenance is recorded as hashes; "
                            "data quality, bias assessment and "
                            "minimisation are not measured by the "
                            "overlay.",
            },
            {
                "article": "A.8",
                "title": "Information for interested parties (4 controls)",
                "status": "partial",
                "checks": ["spot_check"],
                "requires_event": "MARKED",
                "proof": "The MARKED leaf is the transparency "
                          "disclosure to the party receiving the "
                          "output: the output was labelled as "
                          "AI-generated before it left, bound to its "
                          "hash and decision leaves.",
                "boundary": "Proves the output was labelled as it "
                            "left; it does not prove the interested "
                            "party understood or retained it, and "
                            "system documentation and external reporting "
                            "are organisational.",
            },
            {
                "article": "A.9",
                "title": "Use of AI systems (3 controls)",
                "status": "partial",
                "checks": ["grace_sequence"],
                "proof": "The governor enforces the boundaries of "
                          "acceptable use at runtime: policy matcher "
                          "plus drift, with trips and quarantines on "
                          "breach.",
                "boundary": "Proves use stayed within the governed "
                            "envelope as recorded; acceptable-use "
                            "definitions are policy content, not code.",
            },
            {
                "article": "A.10",
                "title": "Third-party and customer relationships "
                          "(3 controls)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "THIRD_PARTY_ATTESTATION",
                "proof": "The THIRD_PARTY_ATTESTATION leaf binds a "
                          "provider's signed claim to the spine: the "
                          "provider's signature, the document's hash, "
                          "the scope, and the validity window, verified "
                          "by the auditor against the signer registry.",
                "boundary": "Proves the provider signed a claim with a "
                            "given hash and it is on the spine. It does "
                            "not audit the provider: the overlay cannot "
                            "verify what happens inside a third party's "
                            "infrastructure, only that they signed.",
            },
        ],
        "calibration": {
            "measured": "2026-11-09",
            "method": "Reference sidecar against a deterministic mock "
                      "upstream: clean English report text, random-word "
                      "gibberish (680-word vocabulary), degenerate repetition.",
            "entropy": {
                "clean_bits": 5.34, "gibberish_bits": 7.65,
                "repeat_bits": 0.0, "window_words": 256,
                "threshold_min": 1.0, "threshold_max": 6.5,
            },
            "note": "Word entropy is capped by log2(distinct words in the "
                    "window); thresholds must be re-measured per deployment "
                    "vocabulary and shipped with the pack. A threshold nobody "
                    "measured is a guess, not a control.",
        },
        "retention": {
            "years": 10,
            "rule": "Decision leaves are hash-only and retained for the "
                    "pack's retention period; raw payloads live only in the "
                    "retention store and may be erased on request without "
                    "breaking the Merkle spine (the spine holds hashes, "
                    "not text).",
            "erasure": "Erasure applies to the retention store, never to "
                       "the spine: deleting a spine leaf would break the "
                       "root and is refused by the store's INSERT-only triggers.",
            "note": "The retention period is a deployment choice recorded "
                    "in the pack; the standard requires documented "
                    "information to be controlled, without fixing a single "
                    "statutory number here.",
        },
        "operator_pubkeys_b64": list(operator_pubkeys_b64),
        "signatures": [],
    }


def build_nist_ai_rmf_pack(operator_pubkeys_b64: List[str]) -> Dict[str, Any]:
    """The NIST AI Risk Management Framework pack (NIST AI 100-1,
    AI RMF 1.0). Structure verified against public summaries
    (2026-11-09): four functions, 19 categories, 72 subcategories
    (GOVERN 6/19, MAP 5/18, MEASURE 4/22, MANAGE 4/13). Published
    26 January 2023 by NIST under the National AI Initiative Act;
    GOVERN is the cross-cutting function, MAP/MEASURE/MANAGE run
    iteratively, and the actions are explicitly "neither a
    checklist nor set of steps to be followed in its entirety".
    The framework is VOLUNTARY and no certification exists against
    it: nobody certifies an organisation against NIST AI 100-1,
    and this pack does not claim otherwise. It maps evidence to
    categories; it is not a certification and not a conformity
    assessment. AI RMF 1.0 is under revision as of October 2026;
    the Generative AI Profile (NIST AI 600-1, July 2024) is out of
    scope for v1.0.0. Mapping is at category level, not per
    subcategory -- a future pack version can go deeper. The NIST
    document is the authoritative source for normative wording;
    row titles here are paraphrases from public summaries."""
    return {
        "pack_id": "nist-ai-rmf",
        "version": "1.1.0",
        "jurisdiction": "United States (voluntary, use-case agnostic)",
        "regulation": "NIST AI 100-1 — Artificial Intelligence Risk "
                      "Management Framework (AI RMF 1.0)",
        "effective_from": "2026-11-09",
        "supersedes": "1.0.0",
        "timeline": {
            "published": "2023-01-26",
            "body": "National Institute of Standards and Technology",
            "authority": "National AI Initiative Act of 2020",
            "note": "Voluntary guidance; no certification exists "
                    "against NIST AI 100-1. AI RMF 1.0 is under "
                    "revision as of October 2026. The Generative AI "
                    "Profile (NIST AI 600-1, July 2024) is out of "
                    "scope for v1.0.0.",
        },
        "parameters": {
            "k_max": 0.888,
            "epsilon_initial": 0.80,
            "epsilon_max": 2.50,
            "max_grace": 6,
            "spot_check_sample": 300,
            "detection_bound_fraction": 0.01,
            "entropy_min": 1.0,
            "entropy_max": 6.5,
            "entropy_window_words": 256,
            "max_output_words": 2000,
            "epoch_size": 10000,
        },
        "articles": [
            {
                "article": "GOVERN-1",
                "title": "Policies, processes, procedures, practices "
                          "(7 subcategories)",
                "status": "partial",
                "checks": ["spot_check"],
                "requires_event": "MARKED",
                "proof": "The policy in force is content-addressed "
                          "and fingerprint-bound into every decision "
                          "leaf; staged updates are signed by the "
                          "genesis quorum and activated at a recorded "
                          "sequence; the MARKED leaf is the "
                          "transparency record of what left the "
                          "system under that policy.",
                "boundary": "Proves the recorded policy was the one "
                            "enforced and that outputs were labelled; "
                            "it does not prove the policy content is "
                            "adequate -- adequacy (GOVERN-1.1 legal and "
                            "regulatory requirements, 1.2 "
                            "trustworthiness in policy) is a human and "
                            "legal judgment, and decommissioning (1.7) "
                            "is an operational act, not a leaf.",
            },
            {
                "article": "GOVERN-2",
                "title": "Accountability structures (3 subcategories)",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: roles, responsibility assignments, "
                          "and executive accountability are "
                          "organisational. The override registry "
                          "records which officer acted, which supports "
                          "accountability after the fact but does not "
                          "create the structure.",
                "boundary": "Executive leadership taking responsibility "
                            "for risk decisions (GOVERN-2.3) cannot be "
                            "evidenced by a cryptographic log.",
            },
            {
                "article": "GOVERN-3",
                "title": "Workforce diversity and accessibility "
                          "(2 subcategories)",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: workforce composition, competence, "
                          "and accessibility are organisational.",
                "boundary": "No leaf records who was hired, trained, "
                            "or given access.",
            },
            {
                "article": "GOVERN-4",
                "title": "Risk culture (2 subcategories)",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: organisational culture is not a "
                          "recordable event.",
                "boundary": "A log can show that risk processes ran; "
                            "it cannot show that the organisation "
                            "values them.",
            },
            {
                "article": "GOVERN-5",
                "title": "Engagement with AI actors (2 subcategories)",
                "status": "supporting",
                "checks": ["human_overrides"],
                "proof": "The override path is the recorded channel "
                          "by which human actors intervene in the "
                          "governed system, and the auditor is itself "
                          "an independent actor verifying the record "
                          "rather than trusting the node.",
                "boundary": "The overlay records the interventions "
                            "engagement produces; it does not run "
                            "stakeholder engagement, and it does not "
                            "prove any actor was consulted.",
            },
            {
                "article": "GOVERN-6",
                "title": "Third-party software and data "
                          "(2 subcategories)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "THIRD_PARTY_ATTESTATION",
                "proof": "The THIRD_PARTY_ATTESTATION leaf binds a "
                          "provider's signed claim to the spine: the "
                          "provider's signature, the document's hash, "
                          "the scope, and the validity window, verified "
                          "by the auditor against the signer registry.",
                "boundary": "Proves the provider signed a claim with a "
                            "given hash and it is on the spine. It does "
                            "not audit the provider: the overlay cannot "
                            "verify what happens inside a third party's "
                            "infrastructure, only that they signed.",
            },
            {
                "article": "MAP-1",
                "title": "Context established (6 subcategories)",
                "status": "partial",
                "checks": ["spot_check"],
                "proof": "The deployed envelope is recorded and "
                          "bound: thresholds, max_grace, and the "
                          "policy fingerprint live in the pack "
                          "parameters and the genesis config, and the "
                          "spot check verifies the recorded parameters "
                          "of sampled leaves.",
                "boundary": "Proves the envelope in force, not the "
                            "context: intended purpose, deployment "
                            "setting, user expectations, and risk "
                            "tolerances (MAP-1.1, 1.5) are not recorded "
                            "as leaves and belong in the deployment's "
                            "own documentation.",
            },
            {
                "article": "MAP-2",
                "title": "Categorisation (3 subcategories)",
                "status": "partial",
                "checks": ["grace_sequence"],
                "proof": "The grace/trip protocol is the recorded "
                          "human-oversight mechanism: escalation is "
                          "stepwise, trips are hard, quarantines "
                          "halt the session, and the auditor replays "
                          "the whole sequence.",
                "boundary": "Categorisation of the system itself "
                            "(which risk tier it sits in, its knowledge "
                            "limits) is a human judgment; the overlay "
                            "records how the tier's envelope was "
                            "enforced, not the tier assignment.",
            },
            {
                "article": "MAP-3",
                "title": "Capabilities, usage, benefits and costs "
                          "(2 subcategories)",
                "status": "out_of_scope",
                "checks": [],
                "proof": "None: the overlay does not record what the "
                          "model can do, what it was used for, or "
                          "what it cost or returned.",
                "boundary": "Capability and cost documentation is a "
                            "product and business record, not a boundary "
                            "event.",
            },
            {
                "article": "MAP-4",
                "title": "Risks of all components, including third "
                          "parties (2 subcategories)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "THIRD_PARTY_ATTESTATION",
                "proof": "Third-party component risks are evidenced by "
                          "the provider's signed THIRD_PARTY_ATTESTATION "
                          "leaf, verified by the auditor. Component "
                          "risks of the deployment's own parts are "
                          "evidenced by the decision leaves themselves.",
                "boundary": "Proves the provider's claim is signed and "
                            "bound; it does not verify the claim, and "
                            "legal risks of third-party data, software, "
                            "and IP remain the provider's assertions, "
                            "not the overlay's findings.",
            },
            {
                "article": "MAP-5",
                "title": "Impacts (2 subcategories)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "IMPACT_ASSESSMENT",
                "proof": "The IMPACT_ASSESSMENT leaf binds a signed "
                          "impact assessment to the spine: the "
                          "assessor's signature, the document's hash, "
                          "the scope, and the validity window, verified "
                          "by the auditor against the signer registry.",
                "boundary": "Proves a signed assessment with a given "
                            "hash is on the spine and its signer was a "
                            "registered assessor in good standing when "
                            "they signed. It does not prove the "
                            "assessment's likelihood and magnitude "
                            "judgments are correct, and an expired "
                            "assessment is valid history, not current "
                            "evidence (disclosed on the certificate).",
            },
            {
                "article": "MEASURE-1",
                "title": "Methods and metrics (3 subcategories)",
                "status": "partial",
                "checks": ["spot_check"],
                "proof": "The measurement methods are the recorded "
                          "telemetry: word-entropy thresholds, drift "
                          "distance, and grace, with the pack's "
                          "calibration block recording the measured "
                          "values (clean 5.34, gibberish 7.65, repeat "
                          "0.0 bits). The auditor is independent of "
                          "the node it audits.",
                "boundary": "The methods measure the proxy's space, "
                            "not the model's internal geometry; "
                            "on-anchor harmful output is unmeasured by "
                            "design, and what cannot be measured is "
                            "stated in the calibration note rather than "
                            "hidden.",
            },
            {
                "article": "MEASURE-2",
                "title": "Evaluation against trustworthy "
                          "characteristics -- TEVV (13 subcategories)",
                "status": "partial",
                "checks": ["epoch_trust", "spot_check"],
                "proof": "The auditor IS a test, evaluation, "
                          "verification, and validation procedure over "
                          "the record: inclusion proofs, consistency "
                          "proofs, parameter inspection, and grace "
                          "replay, anchored in time by multi-TSA "
                          "tokens.",
                "boundary": "TEVV here evaluates the record, not the "
                            "model's behaviour: a box that drifts "
                            "slowly and records faithfully verifies. "
                            "Security, privacy, and fairness/bias "
                            "subcategories (2.7, 2.10, 2.11) are not "
                            "evidenced by the overlay.",
            },
            {
                "article": "MEASURE-3",
                "title": "Tracking risks over time (3 subcategories)",
                "status": "partial",
                "checks": ["epoch_trust"],
                "proof": "Epoch checkpoints plus multi-TSA tokens are "
                          "the continuous time series of the system's "
                          "recorded state; gossip enforces "
                          "non-decreasing anchor time across the fleet.",
                "boundary": "This tracks the record's integrity over "
                            "time, not the risk level over time: a "
                            "slowly drifting risk that stays inside "
                            "epsilon is tracked but not flagged.",
            },
            {
                "article": "MEASURE-4",
                "title": "Feedback on measurement efficacy "
                          "(2 subcategories)",
                "status": "supporting",
                "checks": ["spot_check"],
                "proof": "The auditor's sample and its stated "
                          "detection bound are the feedback on the "
                          "measurement itself: the certificate states "
                          "what fraction of violating leaves a sample "
                          "of its size would catch.",
                "boundary": "The overlay does not tune its own "
                            "metrics from feedback; calibration is a "
                            "deployment activity, and the sample is "
                            "deterministic per audit.",
            },
            {
                "article": "MANAGE-1",
                "title": "Prioritise and respond (4 subcategories)",
                "status": "partial",
                "checks": ["grace_sequence", "human_overrides"],
                "proof": "The grace/trip/quarantine protocol IS the "
                          "prioritised response -- FLAG, then TRIP, "
                          "then quarantine, then a signed human "
                          "override -- and the decision leaves are the "
                          "documented record of each response, "
                          "including residual risk carried as grace.",
                "boundary": "Prioritisation (which risks matter most) "
                            "is a human judgment; the overlay executes "
                            "the response for the risks the policy "
                            "names.",
            },
            {
                "article": "MANAGE-2",
                "title": "Maximise benefits, minimise impacts "
                          "(4 subcategories)",
                "status": "partial",
                "checks": ["grace_sequence", "human_overrides"],
                "proof": "Trips, quarantines, and overrides form the "
                          "immutable corrective register, and session "
                          "quarantine is the kill switch for a "
                          "misbehaving session: it halts output until "
                          "a human releases it.",
                "boundary": "Benefit maximisation is a business "
                            "judgment; the quarantine halts a session, "
                            "not the model -- there is no model-level "
                            "reset or hard reset to a fixed point in "
                            "the evidence layer.",
            },
            {
                "article": "MANAGE-3",
                "title": "Third-party risks (2 subcategories)",
                "status": "partial",
                "checks": ["spot_check", "attestations"],
                "requires_event": "THIRD_PARTY_ATTESTATION",
                "proof": "As GOVERN-6: the provider's signed "
                          "THIRD_PARTY_ATTESTATION leaf, verified by "
                          "the auditor against the signer registry, is "
                          "the recorded treatment of the third-party "
                          "risk.",
                "boundary": "As GOVERN-6: proves the claim is signed "
                            "and bound, not that the provider's risk is "
                            "controlled.",
            },
            {
                "article": "MANAGE-4",
                "title": "Treatment, response, recovery and "
                          "communication (3 subcategories)",
                "status": "partial",
                "checks": ["human_overrides", "epoch_trust"],
                "proof": "The override registry is the treatment "
                          "record; resync after quarantine is the "
                          "recovery path, verified leaf-by-leaf "
                          "against the quorum root; the signed "
                          "certificate is the communication of the "
                          "audit outcome.",
                "boundary": "External incident communication -- "
                            "notifying affected parties -- is "
                            "organisational. Recovery here recovers the "
                            "record, not the model.",
            },
        ],
        "calibration": {
            "measured": "2026-11-09",
            "method": "Reference sidecar against a deterministic mock "
                      "upstream: clean English report text, random-word "
                      "gibberish (680-word vocabulary), degenerate repetition.",
            "entropy": {
                "clean_bits": 5.34, "gibberish_bits": 7.65,
                "repeat_bits": 0.0, "window_words": 256,
                "threshold_min": 1.0, "threshold_max": 6.5,
            },
            "note": "Word entropy is capped by log2(distinct words in the "
                    "window); thresholds must be re-measured per deployment "
                    "vocabulary and shipped with the pack. A threshold nobody "
                    "measured is a guess, not a control.",
        },
        "retention": {
            "years": 10,
            "rule": "Decision leaves are hash-only and retained for the "
                    "pack's retention period; raw payloads live only in the "
                    "retention store and may be erased on request without "
                    "breaking the Merkle spine (the spine holds hashes, "
                    "not text).",
            "erasure": "Erasure applies to the retention store, never to "
                       "the spine: deleting a spine leaf would break the "
                       "root and is refused by the store's INSERT-only triggers.",
            "note": "The retention period is a deployment choice recorded "
                    "in the pack; the framework is voluntary guidance and "
                    "fixes no statutory retention number.",
        },
        "operator_pubkeys_b64": list(operator_pubkeys_b64),
        "signatures": [],
    }


# ----------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------

def demo() -> None:
    import base64 as _b64
    from keys import generate_ed25519_keypair

    print("== IL^2 jurisdiction pack demo: EU AI Act v1.1.0 ==")
    operators = [generate_ed25519_keypair() for _ in range(5)]
    pubs = [pub for _, pub in operators]
    pack = build_eu_pack([_b64.b64encode(p).decode("ascii") for p in pubs])
    problems = validate_pack(pack)
    print("pack validates:", problems == [], problems)
    for priv, _ in operators[:3]:
        pack = sign_pack(pack, priv)
    ok, details = verify_pack_signatures(pack, pubs, 3)
    print(f"quorum: {details['valid']}/3 signatures valid -> {ok}")
    print("pack fingerprint:", pack_fingerprint(pack)[:16], "...")
    # Temporal binding: v1.1 at seq 0; a v1.2 (same content, new version)
    # activated at seq 100 does not rewrite seq 0-99 verdicts.
    registry = PackRegistry()
    fp = registry.register(pack, pubs, 3)
    registry.activate(fp, 0)
    pack12 = dict(pack, version="1.2.0")
    pack12 = {k: v for k, v in pack12.items() if k != "signatures"}
    pack12["signatures"] = []
    for priv, _ in operators[:3]:
        pack12 = sign_pack(pack12, priv)
    fp12 = registry.register(pack12, pubs, 3)
    registry.activate(fp12, 100)
    print("pack at seq 50:", registry.pack_at(50)["version"],
          "| pack at seq 100:", registry.pack_at(100)["version"])
    # Evaluation against a clean auditor result.
    checks = {"epoch_trust": "pass", "spot_check": "pass",
              "grace_sequence": "pass", "human_overrides": "pass"}
    result = evaluate_pack([], checks, pack)
    print("article verdicts:",
          {a: v["verdict"] for a, v in result["articles"].items()})
    print("summary:", result["summary"])
    print("Done.")


if __name__ == "__main__":
    demo()
