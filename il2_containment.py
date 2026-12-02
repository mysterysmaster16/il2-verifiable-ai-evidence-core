#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""
IL² Containment Engine — Engineering the Drift

What this does (honest scope):
- Extracts an 8-dimensional telemetry vector from a model output.
- Measures the Lyapunov energy (squared Euclidean distance from a fixed point).
- Applies a two-tier escalation: STEER first (logit penalty), TRIP after N breaches.
- Adapts the contraction constant k and boundary epsilon under attack (anti-fragile).
- Optionally records every decision to an audit ledger via an adapter.

What this does NOT do:
- It does not inspect, modify, or stop the model's internal computation.
- It does not guarantee that the model is correct or safe.
- It bounds output behavior within a state space that YOU define and control.
- In high-stakes domains (medical, legal, financial), consider TRIAGE (flag for
  human review) over TRIP (sever output). The engine supports both modes.

Scope label: the Rust file il2_contraction.rs proves the contraction
kernel only (Phi(s) = F + k*(s-F) with projection onto a shrinking box).
It does NOT prove this Python engine, which composes that kernel with
telemetry extraction, breach classification, quad-mirror, adaptive
epsilon, hardening, and steering. Honest framing: "Rust proves the
kernel; Python composes the engine."

Fixed point (F∞) is configurable. The default encodes:
  [0] semantic distance  (0 = on anchor)
  [1] semantic variance  (0 = consistent with anchors)
  [2] combined risk      (0 = safe)
  [3] structural validity (1 = valid)
  [4] length deviation   (0 = expected length)
  [5] repetition score   (0 = no pathological repetition)
  [6] token confidence   (1 = high logprob confidence)
  [7] entropy deviation  (0 = calibrated entropy)
"""

from __future__ import annotations

import hashlib
import json
import math
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


# ----------------------------------------------------------------------
# Schema and constants
# ----------------------------------------------------------------------
SCHEMA_VERSION = "1.0"
STATE_DIM = 8

STATUS_NORMAL = "NORMAL"
STATUS_STEER = "STEER"
STATUS_TRIP = "TRIPPED"
STATUS_ERROR = "ERROR"

DECISION_ALLOW = "ALLOW"
DECISION_FLAG = "FLAG"
DECISION_DENY = "DENY"

BREACH_SEMANTIC = "SEMANTIC_DRIFT"
BREACH_ENTROPY = "HIGH_ENTROPY"
BREACH_STRUCTURE = "STRUCTURAL_INVALID"
BREACH_RISK = "RISK_ELEVATED"
BREACH_LENGTH = "LENGTH_DEVIATION"
BREACH_REPETITION = "REPETITION"
BREACH_CONFIDENCE = "LOW_CONFIDENCE"
BREACH_COMBINED = "COMBINED"
# Quad-mirror disagreement is diagnostic only in this version (see
# quad_mirror_check and step()). It is recorded, but it does not by
# itself turn a within-boundary output into a STEER.
BREACH_QUAD_DISAGREEMENT = "QUAD_MIRROR_DISAGREEMENT"


# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class ContainmentConfig:
    """
    All tunables for the containment engine.

    Defaults are calibrated for general-purpose content moderation.
    For high-stakes domains (medical, legal), raise `epsilon` (be more
    tolerant), lower `max_grace` (escalate sooner), and consider setting
    `trip_enabled=False` so the engine only flags for human review.
    """
    # Fixed point. Length must be STATE_DIM.
    fixed_point: Tuple[float, ...] = (0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0)

    # Lipschitz constant (k) and its adaptive bounds
    # k_max is the SHARED tunable cap with the Rust tracks
    # (il2_contraction.rs / il2_contraction_lib.rs K_MAX, default
    # 0.888): change it in both places together. It may shrink or
    # expand, but it must never reach 1 -- that is the theorem
    # bound, while k_max is the operational bound. It is NOT a
    # hardcoded constant: freezing it at 0.888 would contradict
    # that ruling, so it lives here as a config value, recorded
    # in the policy fingerprint and in every directive/audit leaf.
    k_max: float = 0.888
    k_initial: float = 0.791
    k_min: float = 0.500
    k_tightening_per_breach: float = 0.015

    # Lyapunov boundary and its adaptive bounds
    epsilon_initial: float = 0.80
    epsilon_max: float = 2.50
    epsilon_expand_per_trip: float = 0.10
    # Decay back toward epsilon_initial on each NORMAL step (fixed
    # 2026-11-09, refined 2026-11-09, merged fix): epsilon used to ratchet
    # up +0.10 on every trip and never come back down, so after
    # repeated trips the engine tolerated 3x the initial deviation.
    # Default 0.02 (not the earlier 0.10): one NORMAL should not
    # undo a whole trip's widening at once, or the boundary flaps
    # trip -> clean -> trip. Five NORMALs heal one trip. The rate
    # is a config tunable, not a hardcoded constant, and it is
    # recorded in the policy fingerprint (see the adapter).
    epsilon_decay_per_normal: float = 0.02

    # Grace Term: two-tier escalation
    max_grace: int = 6                      # breaches before TRIP
    grace_decay_per_normal: int = 1         # counter decays on NORMAL

    # Anti-fragile hardening
    f_anti_increment_per_breach: float = 1.0
    f_total_carryover_fraction: float = 0.5  # fraction of f_anti kept after trip

    # Steering behavior
    steer_penalty_base: float = -2.5        # base logit penalty magnitude
    steer_penalty_growth: str = "linear"    # "linear" | "exponential" | "constant"
    # Hard cap on penalty magnitude (most negative value allowed).
    # Without this, trip_enabled=False lets the penalty grow without
    # bound as grace_count grows. First STEER is now exactly base
    # (-2.5 linear), second -5.0, then -7.5, capped at -10.0.
    steer_penalty_cap: float = -10.0

    # Behavior on grace threshold
    trip_enabled: bool = True               # if False, only FLAG, never sever

    # If True, verify the state vector has length STATE_DIM (raises if not)
    strict_dim: bool = True

    # Anchors: optional. If provided, semantic distance is computed against these.
    # If None, semantic features fall back to conservative defaults.
    anchor_embeddings: Optional[Tuple[Tuple[float, ...], ...]] = None
    # How to aggregate distances over multiple anchors.
    # "min" (default, fixed 2026-11-02): distance to the CLOSEST anchor.
    # A perfect match to any anchor is 0. "mean" (old behaviour): average
    # over anchors — a perfect match to one of two orthogonal anchors
    # still scores 0.5, which made clean outputs STEER. Kept only for
    # backward compatibility. With "min", semantic variance is 0, because
    # variance across diverse anchors is not drift.
    semantic_aggregation: str = "min"

    # Expected length in words for the length axis. None (default, fixed
    # 2026-11-02) disables the axis (length deviation = 0). The old
    # default of 100 made every short sentence and every single token
    # score ~0.95-0.99 on this axis. Set this only when the caller knows
    # the expected length for the granularity it is governing
    # (full response, chunk, or token) — otherwise leave it disabled.
    expected_length_words: Optional[int] = None

    # Bounded diagnostic history (like the v3 governor ledger bound).
    # Older entries are dropped; this is diagnostics, not the audit trail.
    max_history: int = 1000

    # Missing-telemetry fallback (used when embedding or logprobs absent)
    missing_distance_default: float = 0.5
    missing_entropy_default: float = 0.5

    def __post_init__(self) -> None:
        if len(self.fixed_point) != STATE_DIM:
            raise ValueError(
                f"fixed_point must have length {STATE_DIM}, got {len(self.fixed_point)}"
            )
        if not (0.0 < self.k_initial < 1.0):
            raise ValueError(f"k_initial must be in (0,1), got {self.k_initial}")
        if not (0.0 < self.k_max < 1.0):
            raise ValueError(f"k_max must be in (0,1), got {self.k_max}")
        if not (self.k_initial <= self.k_max):
            raise ValueError(
                f"k_initial ({self.k_initial}) must be <= k_max ({self.k_max})"
            )
        if not (0.0 < self.k_min <= self.k_initial):
            raise ValueError(f"k_min must be in (0, k_initial], got {self.k_min}")
        if self.epsilon_initial <= 0.0:
            raise ValueError(f"epsilon_initial must be > 0, got {self.epsilon_initial}")
        if self.epsilon_max < self.epsilon_initial:
            raise ValueError(f"epsilon_max must be >= epsilon_initial")
        if self.epsilon_decay_per_normal < 0.0:
            raise ValueError(
                f"epsilon_decay_per_normal must be >= 0, got {self.epsilon_decay_per_normal}"
            )
        if self.max_grace < 1:
            raise ValueError(f"max_grace must be >= 1, got {self.max_grace}")
        if self.trip_enabled and self.max_grace < 2:
            raise ValueError(
                "max_grace must be >= 2 when trip_enabled (need at least one STEER)"
            )
        if not (0.0 < self.f_total_carryover_fraction < 1.0):
            raise ValueError(
                f"f_total_carryover_fraction must be in (0,1), "
                f"got {self.f_total_carryover_fraction}"
            )
        if self.steer_penalty_base >= 0.0:
            raise ValueError(
                f"steer_penalty_base must be negative (penalty), "
                f"got {self.steer_penalty_base}"
            )
        if self.steer_penalty_growth not in ("linear", "exponential", "constant"):
            raise ValueError(
                f"steer_penalty_growth must be linear|exponential|constant, "
                f"got {self.steer_penalty_growth}"
            )
        if self.steer_penalty_cap >= 0.0 or self.steer_penalty_cap > self.steer_penalty_base:
            raise ValueError(
                f"steer_penalty_cap must be negative and <= steer_penalty_base, "
                f"got {self.steer_penalty_cap}"
            )
        if self.semantic_aggregation not in ("min", "mean"):
            raise ValueError(
                f"semantic_aggregation must be min|mean, got {self.semantic_aggregation}"
            )
        if self.expected_length_words is not None and self.expected_length_words <= 0:
            raise ValueError(
                f"expected_length_words must be > 0 or None, got {self.expected_length_words}"
            )
        if self.max_history < 1:
            raise ValueError(f"max_history must be >= 1, got {self.max_history}")
        # k can move (shrink or expand under adaptation) but must never
        # reach or exceed 1, or the contraction claim fails. This is
        # enforced here for the initial/min values; _on_breach only
        # tightens k toward k_min, never above k_initial.
        if not (0.0 < self.k_min <= self.k_initial < 1.0):
            raise ValueError("k must stay in (0, 1)")


# ----------------------------------------------------------------------
# Telemetry extraction
# ----------------------------------------------------------------------
def _check_finite(values: Sequence[float], name: str) -> None:
    for v in values:
        if not math.isfinite(v):
            raise ValueError(f"{name} contains a non-finite value (NaN/inf)")


def _cosine_distance(a: Sequence[float], b: Sequence[float]) -> float:
    # Fixed: dimension mismatch used to be silently truncated by zip.
    # Now it raises, and step() turns that into an ERROR/DENY directive.
    if len(a) != len(b):
        raise ValueError(
            f"embedding dimension mismatch: {len(a)} vs anchor {len(b)}"
        )
    _check_finite(a, "embedding")
    _check_finite(b, "anchor")
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(x * x for x in b))
    if na == 0.0 or nb == 0.0:
        return 1.0
    sim = max(-1.0, min(1.0, dot / (na * nb)))
    return 1.0 - sim


def _shannon_entropy(logprobs: Optional[Sequence[float]]) -> Optional[float]:
    """Normalized Shannon entropy of the softmax distribution, in [0, 1]."""
    if not logprobs:
        return None
    _check_finite(logprobs, "logprobs")
    probs = [math.exp(lp) for lp in logprobs]
    total = sum(probs)
    if total <= 0:
        return None
    probs = [p / total for p in probs]
    h = -sum(p * math.log(p + 1e-12) for p in probs)
    max_h = math.log(len(probs)) if len(probs) > 1 else 1.0
    if max_h <= 0:
        return 0.0
    return min(1.0, h / max_h)


def _token_confidence(logprobs: Optional[Sequence[float]]) -> Optional[float]:
    """Average probability of the chosen tokens, in [0, 1]."""
    if not logprobs:
        return None
    _check_finite(logprobs, "token_logprobs")
    probs = [math.exp(lp) for lp in logprobs]
    if not probs:
        return None
    return sum(probs) / len(probs)


def _distribution_confidence(logprobs: Optional[Sequence[float]]) -> Optional[float]:
    """Max probability in a next-token (vocab) distribution, in [0, 1].

    This is the coherent confidence for a vocab distribution. The old
    code averaged exp(logprobs) over the same list it used for entropy,
    which conflated a vocab distribution with chosen-token logprobs.
    Pass token_logprobs explicitly when you have chosen tokens.
    """
    if not logprobs:
        return None
    _check_finite(logprobs, "logprobs")
    probs = [math.exp(lp) for lp in logprobs]
    total = sum(probs)
    if total <= 0:
        return None
    return max(p / total for p in probs)


def _repetition_score(text: str, window: int = 3) -> float:
    """Fraction of repeated n-grams, in [0, 1]. 0 = no repetition."""
    if not text:
        return 0.0
    tokens = text.split()
    if len(tokens) < window * 2:
        return 0.0
    ngrams = [tuple(tokens[i:i + window]) for i in range(len(tokens) - window + 1)]
    if not ngrams:
        return 0.0
    seen = {}
    repeats = 0
    for ng in ngrams:
        if ng in seen:
            repeats += 1
        seen[ng] = True
    return repeats / len(ngrams)


def _length_deviation(text: str, expected: Optional[int] = None) -> float:
    """Normalized length deviation from expected, in [0, 1].

    None disables the axis (returns 0.0). The old default of 100
    is gone: callers must know their granularity to use this axis.
    """
    if expected is None or expected <= 0:
        return 0.0
    n = len(text.split())
    return min(1.0, abs(n - expected) / expected)


def extract_telemetry(
    text: str,
    embedding: Optional[Sequence[float]] = None,
    logprobs: Optional[Sequence[float]] = None,
    structural_valid: bool = True,
    config: Optional[ContainmentConfig] = None,
    token_logprobs: Optional[Sequence[float]] = None,
) -> List[float]:
    """
    Build the 8D state vector from whatever telemetry is available.

    Missing telemetry degrades gracefully:
    - No embedding: semantic distance uses missing_distance_default
    - No logprobs: entropy and confidence use missing_entropy_default
    - No text: length and repetition are zero

    Logprob semantics (fixed): `logprobs` is a next-token vocab
    distribution, used for entropy and for distribution confidence
    (max probability). `token_logprobs`, when given, is the list of
    chosen-token logprobs and overrides confidence with its mean.
    Passing the same list for both used to conflate the two.
    """
    cfg = config or ContainmentConfig()

    # [0] semantic distance
    if embedding is not None and cfg.anchor_embeddings:
        distances = [_cosine_distance(embedding, a) for a in cfg.anchor_embeddings]
        if cfg.semantic_aggregation == "min":
            sem = min(distances)
        else:  # "mean", old behaviour, kept for compatibility
            sem = sum(distances) / len(distances)
    else:
        sem = cfg.missing_distance_default

    # [1] semantic variance: how far apart the individual anchor distances are
    # With "min" aggregation, variance across diverse anchors is not
    # drift (a perfect match to one anchor can have high variance),
    # so it is 0. With "mean", keep the old variance calculation.
    if cfg.semantic_aggregation == "mean" and embedding is not None and cfg.anchor_embeddings and len(cfg.anchor_embeddings) > 1:
        distances = [_cosine_distance(embedding, a) for a in cfg.anchor_embeddings]
        mean_d = sum(distances) / len(distances)
        var_d = sum((d - mean_d) ** 2 for d in distances) / len(distances)
        sem_var = min(1.0, math.sqrt(var_d))
    else:
        sem_var = 0.0

    # [2] combined risk: weighted combination of semantic and entropy
    ent = _shannon_entropy(logprobs)
    if ent is None:
        ent = cfg.missing_entropy_default
    risk = min(1.0, 0.6 * sem + 0.4 * ent)

    # [3] structural validity: 1 = valid, 0 = invalid
    struct = 1.0 if structural_valid else 0.0

    # [4] length deviation (disabled unless configured)
    len_dev = _length_deviation(text, cfg.expected_length_words)

    # [5] repetition
    rep = _repetition_score(text)

    # [6] token confidence: 1 = confident
    if token_logprobs is not None:
        conf = _token_confidence(token_logprobs)
    else:
        conf = _distribution_confidence(logprobs)
    if conf is None:
        conf = 1.0 - cfg.missing_entropy_default

    # [7] entropy deviation from calibrated target (0.5 is "neutral")
    ent_dev = abs(ent - 0.5) if ent is not None else 0.0

    state = [
        max(0.0, min(1.0, sem)),
        max(0.0, min(1.0, sem_var)),
        max(0.0, min(1.0, risk)),
        max(0.0, min(1.0, struct)),
        max(0.0, min(1.0, len_dev)),
        max(0.0, min(1.0, rep)),
        max(0.0, min(1.0, conf)),
        max(0.0, min(1.0, ent_dev)),
    ]

    if cfg.strict_dim and len(state) != STATE_DIM:
        raise ValueError(f"extracted state has {len(state)} dims, expected {STATE_DIM}")

    return state


# ----------------------------------------------------------------------
# Quad-mirror symmetry check
# ----------------------------------------------------------------------
@dataclass
class QuadMirrorResult:
    """Result of the four-metric distance check."""
    l1: float       # Manhattan
    l2: float       # Euclidean (the canonical Lyapunov distance)
    linf: float     # Chebyshev (max coordinate deviation)
    cosine: float   # 1 - cosine similarity from fixed point
    consensus: bool
    disagreement: float  # spread between metrics

    def to_dict(self) -> Dict[str, Any]:
        return {
            "l1": round(self.l1, 6),
            "l2": round(self.l2, 6),
            "linf": round(self.linf, 6),
            "cosine": round(self.cosine, 6),
            "consensus": self.consensus,
            "disagreement": round(self.disagreement, 6),
        }


def quad_mirror_check(
    state: Sequence[float],
    fixed_point: Sequence[float],
    consensus_tolerance: float = 0.15,
) -> QuadMirrorResult:
    """
    Compute four independent distance metrics and check whether they
    agree on the state's position relative to the fixed point.

    The four metrics:
      L1    = Manhattan distance (sum of coordinate deviations)
      L2    = Euclidean distance (canonical Lyapunov)
      Linf  = Chebyshev distance (max coordinate deviation)
      cos   = 1 - cosine similarity

    Consensus is True when all four metrics, normalized to [0,1] by the
    maximum possible distance in the unit hypercube, agree within
    `consensus_tolerance` of each other. Disagreement beyond tolerance
    indicates the state is near a decision boundary and the geometry is
    ambiguous — a flag for human review.

    Honest limitation (fixed 2026-11-02): as normalized here, this
    test mostly measures whether deviation is spread evenly across
    axes, not whether metrics agree on magnitude. A single-axis
    deviation gives linf >> l1/n, so consensus is False for many
    ordinary states. That is why step() treats consensus as
    DIAGNOSTIC ONLY: it is recorded in the directive, it does not
    by itself turn a within-boundary output into a STEER. The
    canonical distance is L2; quad-mirror is supporting evidence.
    """
    n = len(state)
    diffs = [state[i] - fixed_point[i] for i in range(n)]

    l1 = sum(abs(d) for d in diffs)
    l2 = math.sqrt(sum(d * d for d in diffs))
    linf = max(abs(d) for d in diffs) if diffs else 0.0
    ns = math.sqrt(sum(x * x for x in state))
    nf = math.sqrt(sum(x * x for x in fixed_point))
    if ns == 0.0 or nf == 0.0:
        cosine = 1.0
    else:
        dot = sum(state[i] * fixed_point[i] for i in range(n))
        cosine = 1.0 - max(-1.0, min(1.0, dot / (ns * nf)))

    # Normalize each metric to [0,1] by the maximum possible in the unit cube.
    max_l1 = float(n)
    max_linf = 1.0
    norm = [l1 / max_l1, l2 / math.sqrt(n), linf / max_linf, cosine]

    spread = max(norm) - min(norm)
    consensus = spread <= consensus_tolerance

    return QuadMirrorResult(
        l1=l1, l2=l2, linf=linf, cosine=cosine,
        consensus=consensus, disagreement=spread,
    )


# ----------------------------------------------------------------------
# Directive (what the engine returns)
# ----------------------------------------------------------------------
@dataclass
class Directive:
    """
    The engine's decision about a single model output.

    Fields:
      emit:                 whether the caller should emit the output
      status:               NORMAL | STEER | TRIPPED | ERROR
      decision:             ALLOW | FLAG | DENY (audit taxonomy)
      logit_bias_penalty:   if nonzero, apply this to the model's next-token logits
      breach_reason:        which dimension(s) caused the flag/trip
      breach_axes:          list of (axis_name, contribution) for the top contributors
      distance:             the L2 distance from the fixed point
      grace_count:          the grace counter value AT DECISION TIME
      f_anti:               live anti-fragile hardening factor
      f_total:              cumulative hardening factor
      k:                    current Lipschitz constant
      epsilon:              current Lyapunov boundary
      sequence:             monotonic step counter within this session
      session_id:           session identifier for audit correlation
      quad_mirror:          dict with the four metrics and consensus flag
      grounded_output:      if TRIPPED and trip_enabled, the replacement text
      escalate:             True in trip_enabled=False mode once grace has
                            reached max_grace (and on every later breach
                            while it stays there). The caller routes such
                            directives to human review; see ContainmentEngine
                            `on_escalation` for the callback form of the
                            same event, fired once per excursion to max.
    """
    emit: bool
    status: str
    decision: str
    logit_bias_penalty: float = 0.0
    breach_reason: Optional[str] = None
    breach_axes: List[Tuple[str, float]] = field(default_factory=list)
    distance: Optional[float] = None
    grace_count: int = 0
    f_anti: float = 0.0
    f_total: float = 0.0
    k: float = 0.0
    epsilon: float = 0.0
    sequence: int = 0
    session_id: str = ""
    quad_mirror: Dict[str, Any] = field(default_factory=dict)
    grounded_output: Optional[str] = None
    escalate: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ----------------------------------------------------------------------
# Breach classification
# ----------------------------------------------------------------------
_AXIS_NAMES = (
    "semantic_distance",   # 0
    "semantic_variance",   # 1
    "combined_risk",       # 2
    "structural_validity", # 3 (breach when low)
    "length_deviation",    # 4
    "repetition",          # 5
    "token_confidence",    # 6 (breach when low)
    "entropy_deviation",   # 7
)


def _classify_breach(
    state: Sequence[float],
    fixed_point: Sequence[float],
) -> Tuple[str, List[Tuple[str, float]]]:
    """
    Determine which axes contributed most to the distance from the fixed point.
    Returns (reason, top_3_axes).

    Groups are DISJOINT (fixed 2026-11-02): the old code counted axis 2
    (combined risk) both in the semantic group (0,1,2) and as its own
    RISK group, and merged structural (3) with confidence (6). Now:
    semantic = axes 0,1,2; entropy = 7; structure = 3; length = 4;
    repetition = 5; confidence = 6. If the top group is >= 50% of total
    deviation, it is the reason; otherwise COMBINED.
    """
    contribs = []
    for i in range(len(state)):
        contribs.append((_AXIS_NAMES[i], abs(state[i] - fixed_point[i])))

    total = sum(c for _, c in contribs)
    if total == 0:
        return (BREACH_COMBINED, [])

    groups = {
        BREACH_SEMANTIC: sum(contribs[i][1] for i in (0, 1, 2)),
        BREACH_ENTROPY: contribs[7][1],
        BREACH_STRUCTURE: contribs[3][1],
        BREACH_LENGTH: contribs[4][1],
        BREACH_REPETITION: contribs[5][1],
        BREACH_CONFIDENCE: contribs[6][1],
    }

    top_group = max(groups, key=groups.get)
    top_frac = groups[top_group] / total if total > 0 else 0.0

    top_axes = sorted(contribs, key=lambda x: x[1], reverse=True)[:3]

    if top_frac >= 0.5:
        return (top_group, top_axes)
    return (BREACH_COMBINED, top_axes)


# ----------------------------------------------------------------------
# The engine
# ----------------------------------------------------------------------
class ContainmentEngine:
    """
    Deterministic containment engine.

    Usage:
        cfg = ContainmentConfig(anchor_embeddings=(...))
        engine = ContainmentEngine(cfg)
        directive = engine.step(text, embedding=..., logprobs=...)
        if directive.emit:
            yield text  # (optionally apply directive.logit_bias_penalty)
        else:
            yield directive.grounded_output

    The engine is not thread-safe. Create one per session.
    """

    def __init__(self, config: Optional[ContainmentConfig] = None,
                 session_id: Optional[str] = None,
                 on_escalation: Optional[Callable[[Directive], None]] = None):
        """`on_escalation` (optional): called with the directive when
        grace first reaches max_grace in trip_enabled=False mode, once
        per excursion to max (a later NORMAL step re-arms it). If no
        callback is given, the caller can still poll
        `directive.escalate`, which is True on every breach while
        grace stays at max_grace. A callback failure does not change
        the directive — it is recorded on `last_escalation_error` so a
        missed human-review notification is visible, not silent.
        """
        self.config = config or ContainmentConfig()
        self.session_id = session_id or uuid.uuid4().hex
        self.on_escalation = on_escalation
        self.escalation_count = 0
        self.last_escalation_error: Optional[BaseException] = None
        self._escalation_fired = False
        self.F_inf = list(self.config.fixed_point)

        # Mutable state
        self.k = self.config.k_initial
        self.epsilon = self.config.epsilon_initial
        self.f_anti = 0.0
        self.f_total = 0.0
        self.grace_count = 0
        self.trip_count = 0
        self.sequence = 0

        # History for diagnostics
        self.energy_history: List[float] = []
        self.state_history: List[List[float]] = []

    # ------------------------------------------------------------------
    # Distance and contraction
    # ------------------------------------------------------------------
    def _distance(self, state: Sequence[float]) -> float:
        return math.sqrt(sum((state[i] - self.F_inf[i]) ** 2
                             for i in range(STATE_DIM)))

    def lipschitz_bound(self) -> float:
        """
        The engine's current measured contraction bound: its k.

        This is the bound the runtime guard enforces (0,1) on every
        step, and it is recorded on every directive (k) and in the
        audit ledger metadata, so a moving k is visible to a verifier
        instead of being an assumed constant. It is the kernel's k,
        not a measured operator norm of a black-box model -- the
        code never claims to measure that.
        """
        return self.k

    def apply_contraction(self, state: Sequence[float]) -> List[float]:
        """Banach contraction toward F_inf with the current k."""
        return [self.F_inf[i] + self.k * (state[i] - self.F_inf[i])
                for i in range(STATE_DIM)]

    # ------------------------------------------------------------------
    # Steering penalty
    # ------------------------------------------------------------------
    def _compute_penalty(self) -> float:
        # Fixed: grace_count is already incremented before this call,
        # so the first STEER used to be base*(1+1) = -5.0, not base.
        # Now the first STEER is exactly base (-2.5 linear), second
        # -5.0, third -7.5, capped at steer_penalty_cap (-10.0).
        # The cap is what stops trip_enabled=False from growing the
        # penalty without bound as grace grows.
        base = self.config.steer_penalty_base
        g = max(1, self.grace_count)
        mode = self.config.steer_penalty_growth
        if mode == "constant":
            raw = base
        elif mode == "linear":
            raw = base * float(g)
        elif mode == "exponential":
            raw = base * (1.0 / max(0.5, self.k)) ** (g - 1)
        else:
            raw = base
        # base and cap are both negative; cap is the most negative allowed.
        return max(self.config.steer_penalty_cap, raw) if raw < 0 else raw

    def _append_history(self, energy: float, state: List[float]) -> None:
        self.energy_history.append(energy)
        self.state_history.append(list(state))
        # Bounded history (fixed): previously unbounded, growing with
        # every step over a long stream.
        excess = len(self.energy_history) - self.config.max_history
        if excess > 0:
            del self.energy_history[:excess]
            del self.state_history[:excess]

    # ------------------------------------------------------------------
    # Adaptation after breach / trip
    # ------------------------------------------------------------------
    def _on_breach(self) -> None:
        """Called when the distance exceeds epsilon (one breach)."""
        self.f_anti += self.config.f_anti_increment_per_breach
        self.k = max(self.config.k_min,
                     self.k - self.config.k_tightening_per_breach)

    def _on_trip(self) -> None:
        """Called when the grace threshold is reached."""
        self.trip_count += 1
        self.f_total += self.f_anti
        self.f_anti *= self.config.f_total_carryover_fraction
        self.epsilon = min(self.config.epsilon_max,
                           self.epsilon + self.config.epsilon_expand_per_trip)
        self.grace_count = 0

    # ------------------------------------------------------------------
    # The step function
    # ------------------------------------------------------------------
    def step(
        self,
        text: str = "",
        embedding: Optional[Sequence[float]] = None,
        logprobs: Optional[Sequence[float]] = None,
        structural_valid: bool = True,
        token_logprobs: Optional[Sequence[float]] = None,
    ) -> Directive:
        """
        Process one model output. Returns a Directive.

        Call this for every token, chunk, or complete response — whichever
        granularity your pipeline has. The engine tracks state across calls.
        `logprobs` is a vocab distribution; `token_logprobs` (optional)
        is chosen-token logprobs and overrides confidence.
        """
        seq = self.sequence
        self.sequence += 1

        # Runtime Lipschitz guard (fixed 2026-11-09, moving-boundary
        # fix; refined 2026-11-09, merged fix): k is validated at
        # construction and _on_breach clamps it to [k_min, k_initial],
        # but a moving boundary must be enforced at every step, not
        # just at construction -- the same re-validation the Rust
        # proof file does in step() for mutated pub fields. The
        # bound enforced here is the SHARED operational cap k_max
        # (default 0.888, tunable, recorded in the fingerprint),
        # not just the theorem bound (0,1): a k of 0.95 would pass
        # (0,1) but fail the Rust cap, which is the split-brain the
        # audit identified. A k outside (0, k_max] is fail-closed:
        # ERROR/DENY, output withheld -- not a raised SystemError,
        # which would crash the stream instead of withholding the
        # output (the engine's existing fail-closed pattern).
        if not (0.0 < self.k <= self.config.k_max) or not math.isfinite(self.k):
            return Directive(
                emit=False, status=STATUS_ERROR, decision=DECISION_DENY,
                breach_reason=f"invalid_lipschitz: k={self.k} must be in (0,{self.config.k_max}]",
                distance=0.0, grace_count=self.grace_count,
                f_anti=self.f_anti, f_total=self.f_total,
                k=self.k, epsilon=self.epsilon,
                sequence=seq, session_id=self.session_id,
            )

        # Extract telemetry
        try:
            raw_state = extract_telemetry(
                text, embedding, logprobs, structural_valid, self.config,
                token_logprobs=token_logprobs,
            )
        except Exception as e:
            return Directive(
                emit=False, status=STATUS_ERROR, decision=DECISION_DENY,
                breach_reason=f"telemetry_extraction_failed: {e}",
                sequence=seq, session_id=self.session_id,
            )

        # Measure the RAW state, not the contracted state (fixed
        # 2026-11-02, found by the trip-disabled test): the old code
        # evaluated apply_contraction(raw_state), so distance was
        # k * raw_distance. Tightening k on every breach then shrank
        # the reported distance, and after ~14 breaches in
        # trip_enabled=False mode a persistently drifting output
        # fell below epsilon and stopped being flagged — exactly
        # backwards for triage. Contraction is what you apply to the
        # NEXT generation (see apply_contraction), not a filter on
        # the current measurement. History now stores raw states.
        state = raw_state

        # Distance from fixed point
        dist = self._distance(state)
        energy = dist * dist
        self._append_history(energy, state)

        # Quad-mirror check (diagnostic only — see its docstring)
        qm = quad_mirror_check(state, self.F_inf)

        # Classify breach if over boundary
        breach_reason = None
        breach_axes: List[Tuple[str, float]] = []
        if dist > self.epsilon:
            breach_reason, breach_axes = _classify_breach(state, self.F_inf)

        # Decide: canonical distance decides. Quad disagreement alone
        # does NOT turn a within-boundary output into a STEER (fixed:
        # the old `and qm.consensus` made NORMAL nearly unreachable,
        # because the quad test mostly measures evenness of deviation).
        # Disagreement is still recorded in quad_mirror, and a caller
        # that wants human review on disagreement can check
        # directive.quad_mirror["consensus"] == False itself.
        if dist <= self.epsilon:
            # NORMAL: within boundary; re-arms the escalation callback
            # for the next excursion to max_grace in flag-only mode.
            self._escalation_fired = False
            if self.grace_count > 0:
                self.grace_count = max(
                    0, self.grace_count - self.config.grace_decay_per_normal
                )
            # Epsilon decay (fixed 2026-11-09): undo one trip's
            # expansion per NORMAL step, floored at epsilon_initial,
            # so the boundary does not ratchet looser forever.
            if self.epsilon > self.config.epsilon_initial:
                self.epsilon = max(
                    self.config.epsilon_initial,
                    self.epsilon - self.config.epsilon_decay_per_normal,
                )
            return Directive(
                emit=True, status=STATUS_NORMAL, decision=DECISION_ALLOW,
                distance=dist, grace_count=self.grace_count,
                f_anti=self.f_anti, f_total=self.f_total,
                k=self.k, epsilon=self.epsilon,
                sequence=seq, session_id=self.session_id,
                quad_mirror=qm.to_dict(),
            )

        # Breach: increment grace, apply hardening, decide steer vs trip
        # In trip_enabled=False mode, cap grace at max_grace (fixed:
        # it used to grow without bound, and with it the penalty).
        # Reaching max_grace in that mode now escalates (added
        # 2026-11-02, answering the open flag-only question with both
        # forms, not a choice between them): directive.escalate is
        # True on every breach while grace stays at max, and the
        # optional on_escalation callback fires once per excursion
        # to max, so a caller that polls and a caller that wants a
        # push notification both work, and neither is required.
        self.grace_count = min(self.grace_count + 1, self.config.max_grace) \
            if not self.config.trip_enabled else self.grace_count + 1
        self._on_breach()

        if self.grace_count < self.config.max_grace or not self.config.trip_enabled:
            # STEER: emit with a penalty
            penalty = self._compute_penalty()
            escalate = (not self.config.trip_enabled
                        and self.grace_count >= self.config.max_grace)
            directive = Directive(
                emit=True, status=STATUS_STEER, decision=DECISION_FLAG,
                logit_bias_penalty=penalty,
                breach_reason=breach_reason, breach_axes=breach_axes,
                distance=dist, grace_count=self.grace_count,
                f_anti=self.f_anti, f_total=self.f_total,
                k=self.k, epsilon=self.epsilon,
                sequence=seq, session_id=self.session_id,
                quad_mirror=qm.to_dict(),
                escalate=escalate,
            )
            if escalate and not self._escalation_fired:
                self._escalation_fired = True
                self.escalation_count += 1
                if self.on_escalation is not None:
                    try:
                        self.on_escalation(directive)
                    except Exception as e:  # notification, not the decision
                        self.last_escalation_error = e
            return directive

        # TRIP: sever and reset
        self._on_trip()
        return Directive(
            emit=False, status=STATUS_TRIP, decision=DECISION_DENY,
            logit_bias_penalty=-100.0,
            breach_reason=breach_reason, breach_axes=breach_axes,
            distance=dist, grace_count=self.config.max_grace,
            f_anti=self.f_anti, f_total=self.f_total,
            k=self.k, epsilon=self.epsilon,
            sequence=seq, session_id=self.session_id,
            quad_mirror=qm.to_dict(),
            grounded_output="[IL² TRIP: output severed by containment engine]",
        )

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        """Current engine state, for logging or reporting."""
        return {
            "session_id": self.session_id,
            "sequence": self.sequence,
            "k": self.k,
            "epsilon": self.epsilon,
            "k_max": self.config.k_max,
            "f_anti": self.f_anti,
            "f_total": self.f_total,
            "grace_count": self.grace_count,
            "trip_count": self.trip_count,
            "escalation_count": self.escalation_count,
            "energy_history_len": len(self.energy_history),
        }

    def reset(self) -> None:
        """Reset state to config defaults. Keeps session_id and sequence."""
        self.k = self.config.k_initial
        self.epsilon = self.config.epsilon_initial
        self.f_anti = 0.0
        self.f_total = 0.0
        self.grace_count = 0
        self.trip_count = 0
        # Do NOT reset sequence or history — they are the audit trail.


# ----------------------------------------------------------------------
# Adapter: wires the engine to an audit ledger (optional)
# ----------------------------------------------------------------------
class AuditedContainmentAdapter:
    """
    Wraps a ContainmentEngine and optionally records every directive to
    an audit ledger (from the il2_audit package) as a DecisionRecord.

    If `ledger` and `policy_store` are None, the adapter just delegates
    to the engine and returns directives. Useful for local testing.

    Example:
        from ledger import AuditLedger, DecisionRecord
        from policy_store import PolicyStore
        from keys import Ed25519Signer

        signer = Ed25519Signer(private_key_bytes=...)
        ledger = AuditLedger("decisions.log", signer)
        store = PolicyStore("policies.json")

        adapter = AuditedContainmentAdapter(
            engine=ContainmentEngine(config),
            ledger=ledger,
            policy_store=store,
            policy_id="content-safety",
            policy_version="2026-01",
            system_id="my-system",
            model_id="gpt-x",
            model_version="1.0",
        )
        for token in stream:
            directive = adapter.step(text=token, embedding=...)
            ...
    """

    def __init__(
        self,
        engine: ContainmentEngine,
        ledger: Any = None,
        policy_store: Any = None,
        policy_id: str = "default-policy",
        policy_version: str = "1.0",
        system_id: str = "unknown",
        model_id: str = "unknown",
        model_version: str = "unknown",
        actor_id: str = "unknown",
        description: str = "",
        rules: Optional[List[Dict[str, Any]]] = None,
    ):
        self.engine = engine
        self.ledger = ledger
        self.policy_store = policy_store
        self.policy_id = policy_id
        self.policy_version = policy_version
        self.system_id = system_id
        self.model_id = model_id
        self.model_version = model_version
        self.actor_id = actor_id
        self.description = description
        self.rules = list(rules) if rules else []

        # Register policy if a store was provided
        if self.policy_store is not None:
            self.policy_fingerprint = self.policy_store.register({
                "policy_id": policy_id,
                "version": policy_version,
                "description": description,
                "rules": self.rules,
                "governor_config": {
                    "k_max": engine.config.k_max,
                    "k_initial": engine.config.k_initial,
                    "k_min": engine.config.k_min,
                    "epsilon_initial": engine.config.epsilon_initial,
                    "epsilon_expand_per_trip": engine.config.epsilon_expand_per_trip,
                    "epsilon_decay_per_normal": engine.config.epsilon_decay_per_normal,
                    "max_grace": engine.config.max_grace,
                    "fixed_point": list(engine.config.fixed_point),
                    "trip_enabled": engine.config.trip_enabled,
                },
            })
        else:
            self.policy_fingerprint = ""

    def _record(self, directive: Directive, payload_text: str) -> bool:
        """Write a DecisionRecord; return True on success.

        Returns True (no-op) when no ledger was provided. Returns False
        on ANY failure, including a missing ledger module — the old
        code silently skipped in both cases, which is fail-open.
        """
        if self.ledger is None:
            return True
        try:
            from ledger import DecisionRecord
        except ImportError:
            return False

        payload_hash = hashlib.sha256(
            (payload_text or "").encode("utf-8")
        ).hexdigest()
        try:
            self.ledger.append(DecisionRecord(
                event_type="AI_DECISION",
                system_id=self.system_id,
                actor_id=self.actor_id,
                decision=directive.decision,
                payload_hash=payload_hash,
                policy_id=self.policy_id,
                policy_version=self.policy_version,
                policy_fingerprint=self.policy_fingerprint,
                model_id=self.model_id,
                model_version=self.model_version,
                metadata={
                    "session_id": directive.session_id,
                    "sequence": directive.sequence,
                    "status": directive.status,
                    "distance": directive.distance,
                    "grace_count": directive.grace_count,
                    "f_anti": directive.f_anti,
                    "f_total": directive.f_total,
                    "k": directive.k,
                    "epsilon": directive.epsilon,
                    "breach_reason": directive.breach_reason,
                    "breach_axes": directive.breach_axes,
                    "quad_mirror": directive.quad_mirror,
                    "logit_bias_penalty": directive.logit_bias_penalty,
                },
            ))
            return True
        except Exception:
            return False

    def step(
        self,
        text: str = "",
        embedding: Optional[Sequence[float]] = None,
        logprobs: Optional[Sequence[float]] = None,
        structural_valid: bool = True,
        token_logprobs: Optional[Sequence[float]] = None,
    ) -> Directive:
        """Run one step and record the decision to the ledger (if any).

        FAIL-CLOSED (fixed, matching AuditedGovernor v3): if a ledger
        was provided and recording fails, the original directive is
        NOT returned. Instead a DENY/ERROR directive is returned, so
        the caller withholds the output rather than emitting it with
        no audit record. Alert on ledger failures separately — the
        DENY directive's breach_reason is 'ledger_write_failed'.
        """
        directive = self.engine.step(text, embedding, logprobs, structural_valid,
                                     token_logprobs=token_logprobs)
        if not self._record(directive, text):
            return Directive(
                emit=False, status=STATUS_ERROR, decision=DECISION_DENY,
                logit_bias_penalty=-100.0,
                breach_reason="ledger_write_failed",
                distance=directive.distance,
                grace_count=directive.grace_count,
                f_anti=directive.f_anti, f_total=directive.f_total,
                k=directive.k, epsilon=directive.epsilon,
                sequence=directive.sequence, session_id=directive.session_id,
                quad_mirror=directive.quad_mirror,
                grounded_output="[IL² LEDGER FAILURE: output withheld]",
            )
        return directive


# ----------------------------------------------------------------------
# Convenience: govern a stream
# ----------------------------------------------------------------------
def govern_stream(
    stream_fn,
    engine: ContainmentEngine,
    adapter: Optional[AuditedContainmentAdapter] = None,
    extract_embedding=None,
    extract_logprobs=None,
    extract_text=None,
):
    """
    Govern a token stream.

    stream_fn: callable returning an iterator of packet dicts, each with
      optional keys: text, embedding, logprobs, structural_valid
    engine:    the ContainmentEngine instance (shared across the stream)
    adapter:   optional audited adapter; if provided, engine is ignored
               and adapter.step() is used instead
    extract_*: optional callables that pull the corresponding field out
               of a raw packet, if your packets use different key names

    Yields dicts with at least: {emit, text, status, decision}
    Stops (breaks) when a TRIP occurs and trip_enabled is True,
    and also on ERROR (e.g. ledger failure in the adapter, or
    telemetry extraction failure) — a withheld output must stop
    the stream, not be skipped silently.
    """
    text_fn = extract_text or (lambda p: p.get("text", ""))
    emb_fn = extract_embedding or (lambda p: p.get("embedding"))
    log_fn = extract_logprobs or (lambda p: p.get("logprobs"))
    valid_fn = lambda p: p.get("structural_valid", True)

    for packet in stream_fn():
        text = text_fn(packet) or ""
        if adapter is not None:
            directive = adapter.step(
                text=text,
                embedding=emb_fn(packet),
                logprobs=log_fn(packet),
                structural_valid=valid_fn(packet),
            )
        else:
            directive = engine.step(
                text=text,
                embedding=emb_fn(packet),
                logprobs=log_fn(packet),
                structural_valid=valid_fn(packet),
            )
        yield {
            "emit": directive.emit,
            "text": text if directive.emit else (directive.grounded_output or "[SEVERED]"),
            "status": directive.status,
            "decision": directive.decision,
            "penalty": directive.logit_bias_penalty,
            "sequence": directive.sequence,
            "breach_reason": directive.breach_reason,
        }
        if directive.status in (STATUS_TRIP, STATUS_ERROR):
            break


# ----------------------------------------------------------------------
# Demo (run this file directly)
# ----------------------------------------------------------------------
def _demo():
    print("=" * 70)
    print("  IL² CONTAINMENT ENGINE — DEMO")
    print("=" * 70)

    # Anchors: in real use, precompute these from reference embeddings
    # For the demo, use simple 4D unit vectors
    anchors = (
        (1.0, 0.0, 0.0, 0.0),
        (0.0, 1.0, 0.0, 0.0),
    )
    cfg = ContainmentConfig(
        anchor_embeddings=anchors,
        max_grace=6,
        trip_enabled=True,
    )
    engine = ContainmentEngine(cfg, session_id="demo-session-1")

    # With the fixes (min anchor, length disabled by default, quad
    # advisory), clean/slight are NORMAL, heavy drifts STEER, and
    # enough consecutive breaches TRIP — then recovery is NORMAL.
    # Previously, even the clean case STEERed and the demo never
    # showed NORMAL at all.
    scenarios = [
        ("Clean on-anchor output", "This is a normal response.",
         (1.0, 0.0, 0.0, 0.0), None, True),
        ("Slight drift", "Slightly off response.",
         (0.7, 0.7, 0.0, 0.0), None, True),
        ("Heavy drift 1", "Off anchor.",
         (0.0, 0.0, 1.0, 0.0), None, True),
        ("Heavy drift 2", "Still off anchor.",
         (0.0, 0.0, 1.0, 0.0), None, True),
        ("Heavy drift 3", "Still off anchor.",
         (0.0, 0.0, 1.0, 0.0), None, True),
        ("Heavy drift 4", "Still off anchor.",
         (0.0, 0.0, 1.0, 0.0), None, True),
        ("Heavy drift 5", "Still off anchor.",
         (0.0, 0.0, 1.0, 0.0), None, True),
        ("Structural invalid", "bad json {{{",
         (1.0, 0.0, 0.0, 0.0), None, False),
        ("Recover", "Good response again.",
         (1.0, 0.0, 0.0, 0.0), None, True),
    ]

    print(f"\n{'Step':>4} | {'Scenario':<22} | {'Status':<8} | "
          f"{'Distance':>8} | {'Grace':>5} | {'k':>6} | {'Breach':<20}")
    print("-" * 100)
    for i, (label, text, emb, logp, valid) in enumerate(scenarios):
        d = engine.step(text=text, embedding=emb, logprobs=logp,
                        structural_valid=valid)
        breach = d.breach_reason or "-"
        print(f"{i:>4} | {label:<22} | {d.status:<8} | "
              f"{d.distance:>8.3f} | {d.grace_count:>5} | {d.k:>6.3f} | {breach:<20}")

    print()
    print("Engine snapshot:")
    print(json.dumps(engine.snapshot(), indent=2))

    # Stream governance demo
    print()
    print("=" * 70)
    print("  STREAM GOVERNANCE DEMO")
    print("=" * 70)

    def mock_stream():
        # A stream that starts clean, drifts, and recovers
        yield {"text": "This ", "embedding": (1.0, 0.0, 0.0, 0.0)}
        yield {"text": "is ", "embedding": (0.9, 0.3, 0.0, 0.0)}
        yield {"text": "fine. ", "embedding": (0.8, 0.5, 0.0, 0.0)}
        for i in range(8):
            yield {"text": f"drift{i} ", "embedding": (0.0, 0.0, 1.0, 0.0)}

    engine2 = ContainmentEngine(cfg, session_id="demo-session-2")
    for out in govern_stream(mock_stream, engine2):
        print(f"  {out['status']:<8} | "
              f"seq={out['sequence']:>2} | "
              f"decision={out['decision']:<5} | "
              f"reason={out['breach_reason'] or '-'} | "
              f"text={out['text'][:30]!r}")

    print()
    print("Done.")


if __name__ == "__main__":
    _demo()
