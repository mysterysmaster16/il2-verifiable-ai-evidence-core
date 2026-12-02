# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""il2_scope.py -- scope gate for the reference sidecar (mirror of the
Rust sketch in scope.rs; rule format in scope_gate_rules.example.json).

Categorical, deterministic admission control that runs BEFORE the
statistical BoundaryGovernor. A scope violation is a yes/no question,
not a degree of badness, so it never touches grace and can never be
excused by an ALLOW_ONCE override. Widening a scope means shipping a
new rule set, which changes the policy fingerprint and is visible in
the ledger.

Honest limits:
- The gate sees only what the sidecar sees. `declared_use` is asserted
  by the caller; it can NARROW a profile's allowed uses but never
  widen them. The registered profile (bound to a client credential) is
  the authority.
- It cannot see downstream. Keeping LLM output out of a GMP-critical
  record or a credit decision is enforced only if the downstream
  system checks the scope class the sidecar attaches.
- Client identity here is a sha256 fingerprint of a sidecar-issued
  credential (X-IL2-Client). Production should use mTLS.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional

ACTIONS = ("DENY", "FLAG")
SCOPE_CLASSES = ("NON_CRITICAL",)

SCOPE_BREACHES = (
    "SCOPE_UNREGISTERED_CLIENT",
    "SCOPE_ENDPOINT_NOT_ALLOWED",
    "SCOPE_MODEL_NOT_ALLOWED",
    "SCOPE_USE_UNDECLARED",
    "SCOPE_FORBIDDEN_USE",
    "SCOPE_USE_NOT_ALLOWED",
    "SCOPE_MODEL_CHANGED",
)


def client_fingerprint(credential: Optional[str]) -> str:
    """sha256 fingerprint of a client credential. The credential
    itself is never stored or logged."""
    if not credential:
        return ""
    return "sha256:" + hashlib.sha256(credential.encode("utf-8")).hexdigest()


class ScopeVerdict:
    __slots__ = ("allowed", "profile_id", "scope_class", "breach")

    def __init__(self, allowed: bool, profile_id: Optional[str] = None,
                 scope_class: Optional[str] = None,
                 breach: Optional[str] = None) -> None:
        self.allowed = allowed
        self.profile_id = profile_id
        self.scope_class = scope_class
        self.breach = breach


class ScopeGate:
    def __init__(self, rules: Dict[str, Any], fingerprint: Optional[str] = None) -> None:
        gate = rules.get("scope_gate", rules)
        if gate.get("default_action") != "DENY":
            raise ValueError("scope_gate.default_action must be DENY")
        profiles = gate.get("profiles")
        if not isinstance(profiles, list):
            raise ValueError("scope_gate.profiles must be a list")
        seen = set()
        for p in profiles:
            for key in ("profile_id", "client_fp", "scope_class",
                        "allowed_endpoints", "allowed_models",
                        "require_declared_use", "allowed_uses",
                        "forbidden_uses", "on_model_mismatch",
                        "oversight_role"):
                if key not in p:
                    raise ValueError(f"profile missing field: {key}")
            if p["scope_class"] not in SCOPE_CLASSES:
                raise ValueError(f"unknown scope_class {p['scope_class']}")
            if p["on_model_mismatch"] not in ACTIONS:
                raise ValueError("on_model_mismatch must be DENY or FLAG")
            # Non-empty allowlists: a profile that allows nothing
            # (or names no client) is a misconfiguration, not a
            # rule. (Matches the Rust loader's validation.)
            for key in ("client_fp", "allowed_endpoints", "allowed_models"):
                if not p[key]:
                    raise ValueError(f"profile {key} must be non-empty")
            if not p["oversight_role"]:
                raise ValueError("profile oversight_role must be non-empty")
            if p["profile_id"] in seen:
                raise ValueError(f"duplicate profile_id {p['profile_id']}")
            seen.add(p["profile_id"])
        self.profiles: List[Dict[str, Any]] = profiles
        # The fingerprint is the SHA-256 of the canonical rules
        # JSON -- unless the gate was loaded from a signed scope
        # pack, in which case it is the PACK fingerprint, so the
        # sidecar's fold binds leaves to the signed pack.
        self.fingerprint = fingerprint or hashlib.sha256(
            json.dumps(gate, sort_keys=True, separators=(",", ":"))
            .encode("utf-8")).hexdigest()

    def _profile_for(self, client_fp: str) -> Optional[Dict[str, Any]]:
        if not client_fp:
            return None
        for p in self.profiles:
            if client_fp in p["client_fp"]:
                return p
        return None

    def profile_for_id(self, profile_id: str) -> Optional[Dict[str, Any]]:
        """Profile by id (mirrors ScopeGate::profile_for_id in Rust).
        Used for the per-chunk model check, which needs the
        profile's on_model_mismatch action."""
        for p in self.profiles:
            if p["profile_id"] == profile_id:
                return p
        return None

    def gate_request(self, client_fp: str, path: str,
                     requested_model: Optional[str],
                     declared_use: Optional[str]) -> ScopeVerdict:
        """Pre-flight. First failing check wins. Default-deny."""
        p = self._profile_for(client_fp)
        if p is None:
            return ScopeVerdict(False, breach="SCOPE_UNREGISTERED_CLIENT")

        def deny(breach: str) -> ScopeVerdict:
            return ScopeVerdict(False, p["profile_id"], p["scope_class"],
                                breach)

        if path not in p["allowed_endpoints"]:
            return deny("SCOPE_ENDPOINT_NOT_ALLOWED")
        if requested_model is None or requested_model not in p["allowed_models"]:
            return deny("SCOPE_MODEL_NOT_ALLOWED")
        if declared_use is None:
            if p["require_declared_use"]:
                return deny("SCOPE_USE_UNDECLARED")
        else:
            if declared_use in p["forbidden_uses"]:
                return deny("SCOPE_FORBIDDEN_USE")
            if declared_use not in p["allowed_uses"]:
                return deny("SCOPE_USE_NOT_ALLOWED")
        return ScopeVerdict(True, p["profile_id"], p["scope_class"])

    def check_response_model(self, profile_id: str,
                             response_model: Optional[str]
                             ) -> Optional[Dict[str, str]]:
        """Post-flight: the model the upstream ACTUALLY reports must
        still be allowed (a vendor can swap versions silently).
        Returns {"action", "breach"} on a mismatch, else None. A
        response that names no model is a mismatch: unknown is not
        allowed."""
        for p in self.profiles:
            if p["profile_id"] == profile_id:
                if response_model is not None \
                        and response_model in p["allowed_models"]:
                    return None
                return {"action": p["on_model_mismatch"],
                        "breach": "SCOPE_MODEL_CHANGED"}
        return {"action": "DENY", "breach": "SCOPE_MODEL_CHANGED"}
