#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Generate the certification page (fleet_certification_page_spec.md):
a standalone, single-file HTML page rendering the signed audit
report and certificate for a human verifier, from a cold replay
package (optionally plus a live export for the live-vs-cold
section). Stdlib only; no network, no scripts, no external
resources. Same inputs -> byte-identical page: no wall-clock
anywhere (issued_at comes from the signed report, dates render
from unix timestamps in UTC). Every package-controlled string
is html-escaped.

Usage:
  make_certification_page.py --package cold.json [--live live.json]
      [--auditor-seed N | --auditor-priv-b64 B64] [--note TEXT]
      --out page.html

Exit 0: page written. Exit 2: unusable package, or the signed
report does not verify standalone (a certification page must
never be generated from an unverified report). A failing audit
still renders -- a signed record of a failure is evidence too
-- as long as its report signature verifies.
"""
import argparse
import base64
import hashlib
import html
import json
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "il2_system"))

from il2_auditor import (  # noqa: E402
    canonical_bytes, compare_live_cold, load_audit_package,
    replay_signed_report, verify_provenance_graph,
    verify_signed_report)
from keys import Ed25519Signer  # noqa: E402


def _utc(ts):
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError):
        return "n/a"


def _esc(v):
    return html.escape("" if v is None else str(v), quote=True)


def _short(b64, head=24, tail=12):
    s = b64 or ""
    if len(s) <= head + tail + 3:
        return s
    return s[:head] + "…" + s[-tail:]


def _kv_rows(pairs):
    out = []
    for k, v in pairs:
        out.append(f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>")
    return "\n".join(out)


def _list_block(items, empty="(none)"):
    if not items:
        return f"<p>{_esc(empty)}</p>"
    lis = "".join(f"<li>{_esc(i)}</li>" for i in items)
    return f"<ul>{lis}</ul>"


def _checks_table(checks):
    rows = []
    for k in sorted(checks):
        rows.append(f"<tr><th>{_esc(k)}</th><td>{_esc(checks[k])}</td></tr>")
    return ("<table>\n" + "\n".join(rows) + "\n</table>") if rows else \
        "<p>(no checks recorded)</p>"


def _edge_kind_counts(edges):
    counts = {}
    for e in edges or []:
        k = e.get("kind", "?")
        counts[k] = counts.get(k, 0) + 1
    return counts


def _cert_details(cert_der_b64):
    """A TSA cert's fingerprint + identity, for the trust bundle
    section. The fingerprint is always available (stdlib); the
    subject/issuer/validity need `cryptography` and degrade to
    None when it is absent, so the page never depends on it.
    Returns None when the DER does not decode."""
    import base64 as _b64
    import hashlib as _h
    try:
        der = _b64.b64decode(cert_der_b64, validate=True)
    except Exception:
        return None
    out = {"sha256_hex": _h.sha256(der).hexdigest(),
           "subject": None, "issuer": None,
           "not_before": None, "not_after": None}
    try:
        from cryptography import x509 as _x509
        cert = _x509.load_der_x509_certificate(der)
        out["subject"] = cert.subject.rfc4514_string()
        out["issuer"] = cert.issuer.rfc4514_string()
        nb = getattr(cert, "not_valid_before_utc", None)
        na = getattr(cert, "not_valid_after_utc", None)
        out["not_before"] = (nb or cert.not_valid_before).isoformat()
        out["not_after"] = (na or cert.not_valid_after).isoformat()
    except Exception:
        pass
    return out


def build_page(cold_pkg, live_pkg, auditor_priv, auditor_pub,
               auditor_seed, note=None):
    """Run the replay (+ the live-vs-cold comparison when a live
    package is supplied) and render the page. Raises ValueError
    on an unusable package or an unverified signed report."""
    report, signed = replay_signed_report(
        cold_pkg, auditor_priv, auditor_pub)
    ok, rep_fails = verify_signed_report(signed, auditor_pub)
    if not ok:
        raise ValueError(
            "signed report does not verify standalone: "
            + "; ".join(rep_fails))
    pkg = load_audit_package(cold_pkg)
    cert = report.certificate
    cert_sha = (hashlib.sha256(canonical_bytes(cert)).hexdigest()
                if cert is not None else None)
    report_sha = hashlib.sha256(canonical_bytes(signed)).hexdigest()
    provenance = signed.get("provenance") or {"nodes": [], "edges": []}
    prov_ok, prov_fails = verify_provenance_graph(provenance, pkg)
    graph_nodes = provenance.get("nodes") or []
    graph_edges = provenance.get("edges") or []

    cmp = None
    if live_pkg is not None:
        cmp = compare_live_cold(live_pkg, cold_pkg,
                                auditor_priv, auditor_pub)

    # Page verdict (spec C2).
    if not report.passed:
        verdict, verdict_reason = (
            "NOT CERTIFIED",
            "the cold replay failed: " + "; ".join(report.failures))
    elif cmp is None:
        verdict, verdict_reason = (
            "CERTIFIED",
            "the cold replay passed over the package's boundary")
    elif cmp["verdict"] == "match":
        verdict, verdict_reason = (
            "CERTIFIED",
            "the cold replay passed and the live export matches "
            "it over the shared boundary (certificates "
            "byte-identical)")
    elif cmp["verdict"] == "divergent":
        verdict, verdict_reason = (
            "NOT CERTIFIED — live/cold divergence",
            "; ".join(cmp["divergences"][:4]))
    else:
        verdict, verdict_reason = (
            "NOT CERTIFIED — live/cold incomparable",
            "; ".join(cmp["divergences"][:4]))

    checks_html = _checks_table(report.checks)
    failures_html = _list_block(report.failures, "(no failures)")
    scope_html = (f"<p>{_esc(cert['scope'])}</p>"
                  if cert is not None else "<p>(no certificate)</p>")
    limits_html = (f"<p>{_esc(cert['limits'])}</p>"
                   if cert is not None else "<p>(no certificate)</p>")

    if cert is not None:
        cert_rows = _kv_rows([
            ("Node", cert["node_id"]),
            ("Genesis hash", cert["genesis_hash"]),
            ("Policy fingerprint", cert["policy_fingerprint"]),
            ("Leaves", f"{cert['first_leaf_count']} .. "
                       f"{cert['last_leaf_count']}"),
            ("First root (b64)", _short(cert["first_root_b64"], 32, 8)),
            ("Last root (b64)", _short(cert["last_root_b64"], 32, 8)),
            ("Sample", f"{cert['sample_size']} leaves, seed "
                       f"{cert['sample_seed']}, detection bound "
                       f"{cert['detection_bound']:.4f} "
                       f"(bad fraction assumed "
                       f"{cert['bad_fraction_assumed']})"),
            ("Overrides", f"{cert['override_count']} "
                          f"(officers: "
                          f"{', '.join(cert['override_officers']) or '—'}; "
                          f"invalid: {cert['override_invalid']})"),
            ("Attestations", f"{cert['attestation_count']} "
                             f"(by kind: "
                             f"{cert['attestation_by_kind'] or '—'}; "
                             f"invalid: {cert['attestation_invalid']}; "
                             f"expired: {cert['attestation_expired']})"),
            ("Heartbeats", f"{cert['heartbeat_count']} "
                           f"(max gap {cert['heartbeat_max_gap']}s)"),
            ("Key rotations / revocations",
             f"{cert['key_rotation_seqs']} / "
             f"{cert['key_revocation_seqs']}"),
            ("Witness quorum",
             f"{cert['witness_count']} receipts, "
             f"{len(cert['witness_verified_seqs'])} verified, "
             f"{len(cert['witness_quorum_seqs'])} at quorum "
             f"(required: {cert['witness_required']})"),
            ("Governance witness",
             f"{cert['governance_witness_count']} events, "
             f"{len(cert['governance_witnessed_seqs'])} witnessed, "
             f"unwitnessed seqs: "
             f"{cert['governance_unwitnessed_seqs'] or '—'}"),
            ("Super-checkpoints",
             f"{cert['super_checkpoint_count']} heads, "
             f"{len(cert['super_checkpoint_verified_seqs'])} verified, "
             f"{len(cert['super_checkpoint_quorum_seqs'])} at quorum, "
             f"uncovered spans: "
             f"{cert['super_checkpoint_uncovered_spans'] or '—'}"
             + (f" (every {cert['super_checkpoint_every']})"
                if cert.get("super_checkpoint_every") else "")),
            ("Membership", f"{cert['membership_count']} events, "
                           f"snapshot seqs: "
                           f"{cert['membership_snapshot_seqs'] or '—'}"),
            ("Jurisdiction pack",
             f"{cert['pack_id']} v{cert['pack_version']} "
             f"({cert['pack_fingerprint'] or '—'})"),
            ("Scope pack",
             f"{cert['scope_pack_id']} v{cert['scope_pack_version']} "
             f"({cert['scope_pack_fingerprint'] or '—'})"),
            ("Time anchor",
             f"{cert['time_anchor']}: {cert['time_anchor_coverage']}"),
            ("Algorithm", cert["algorithm_id"]),
        ])
    else:
        cert_rows = "<p>The replay failed, so no certificate was "
        "issued. A failing audit gets a signed report with the "
        "certificate null: the signed record of the failure is "
        "evidence too.</p>"

    verified = signed.get("verified") or {}
    tsa_v = verified.get("tsa") or {}
    wit_v = verified.get("witnesses") or {}
    ev_v = verified.get("events") or {}
    sup_v = verified.get("super_checkpoints") or {}

    # Evidence inventory, counted from the package itself.
    tsa_tokens = sum(len(v) for v in
                     (pkg.get("tsa_tokens_by_seq") or {}).values())
    super_tokens = sum(len(v) for v in
                       (pkg.get("super_tsa_tokens_by_seq") or {}).values())
    inv_rows = _kv_rows([
        ("Leaves", len(pkg.get("leaves") or [])),
        ("Checkpoints", len(pkg.get("checkpoints") or [])),
        ("Super-checkpoints", len(pkg.get("super_checkpoints") or [])),
        ("TSA tokens (checkpoints)", tsa_tokens),
        ("TSA tokens (super-checkpoints)", super_tokens),
        ("Witness receipts (checkpoints)",
         len(pkg.get("witness_receipts") or {})),
        ("Witness receipts (super-checkpoints)",
         len(pkg.get("super_checkpoint_receipts") or {})),
        ("Governance event receipts",
         len(pkg.get("event_receipts") or {})),
        ("Attestation records",
         len(pkg.get("attestation_records") or [])),
        ("Quarantine manifests",
         len(pkg.get("quarantine_manifests") or [])),
        ("Membership snapshot present",
         "yes" if pkg.get("membership") else "no"),
        ("Leaf shape", pkg.get("leaf_shape", "python")),
        ("Exported at (unix)", pkg.get("exported_at_unix")),
        ("Exported at", _utc(pkg.get("exported_at_unix"))),
    ])

    # Live-vs-cold section.
    if cmp is None:
        live_html = ("<p>No live export was supplied, so no "
                     "live-vs-cold comparison was run. The verdict "
                     "above rests on the cold replay alone.</p>")
    else:
        b = cmp.get("boundary") or {}
        live_rows = _kv_rows([
            ("Verdict", cmp["verdict"]),
            ("Boundary", f"{b.get('leaf_count')} leaves, "
                         f"checkpoint {b.get('checkpoint_seq')}, "
                         f"last root {b.get('last_root_hex', '')[:16]}…"),
            ("Certificates byte-identical",
             "yes" if cmp["certificates_identical"] else "no"),
            ("Cold replay passed",
             "yes" if cmp["cold_passed"] else "no"),
            ("Live replay passed",
             "yes" if cmp["live_passed"] else "no"),
            ("Cold quorum view",
             json.dumps(cmp.get("cold_quorum_view"), sort_keys=True)
             if cmp.get("cold_quorum_view") else "none"),
            ("Live quorum view",
             json.dumps(cmp.get("live_quorum_view"), sort_keys=True)
             if cmp.get("live_quorum_view") else "none"),
        ])
        live_html = (
            "<table>\n" + live_rows + "\n</table>\n"
            "<h3>Expected divergences (disclosed, never failed)</h3>\n"
            + _list_block(cmp["expected_divergences"])
            + "\n<h3>Hard divergences</h3>\n"
            + _list_block(cmp["divergences"], "(none)")
            + ("\n<h3>Certificate field differences</h3>\n"
               + _list_block(cmp["certificate_diffs"], "(none)")
               if cmp["certificate_diffs"] else ""))

    kind_counts = _edge_kind_counts(graph_edges)
    kind_rows = _kv_rows([(k, kind_counts[k]) for k in sorted(kind_counts)])
    prov_html = (
        "<table>\n" + _kv_rows([
            ("Nodes", len(graph_nodes)),
            ("Edges", len(graph_edges)),
            ("Structural verification",
             "pass" if prov_ok else
             "FAIL: " + "; ".join(prov_fails[:4])),
        ]) + "\n</table>\n"
        "<h3>Edges by kind</h3>\n<table>\n" + kind_rows + "\n</table>\n"
        "<p>The graph is a map, not a second verifier: it shows "
        "the evidence the auditor was given. An omitted receipt "
        "shows as a missing edge — visible, not hidden — but the "
        "graph alone cannot distinguish omission from "
        "never-witnessed.</p>")

    # Trust bundle section (spec fleet_trust_bundle_spec.md, B11):
    # the TSA certs, witness pubkeys, auditor pins and remaining
    # roots the package carried, so a verifier needs nothing
    # out-of-band but the three named roots.
    tb = pkg.get("trust_bundle") or {}
    live_pins = signed.get("auditor_pins") or {}
    if not tb:
        trust_html = ("<p>No trust bundle was carried in the "
                      "package; TSA certs, witness pubkeys and "
                      "auditor pins were supplied out-of-band. "
                      "The auditor pin in the signed report above "
                      "is the only in-band anchor.</p>")
    else:
        cert_rows = []
        for c in tb.get("tsa_certs_b64") or []:
            det = _cert_details(c.get("cert_der_b64") or "")
            auth = c.get("authority") or "?"
            if det is None:
                cert_rows.append((f"TSA cert ({auth})",
                                  "undecodable DER"))
                continue
            ident = (f"subject {det['subject'] or '—'}; "
                     f"issuer {det['issuer'] or '—'}; valid "
                     f"{det['not_before'] or '—'} .. "
                     f"{det['not_after'] or '—'}")
            cert_rows.append((f"TSA cert ({auth})",
                              f"sha256 {det['sha256_hex']}<br>{ident}"))
        wp = tb.get("witness_pubkeys") or {}
        members = wp.get("members") or {}
        attesters = wp.get("attesters") or {}
        bundle_pins = tb.get("auditor_pins") or {}
        pin_rows = []
        for f in sorted(set(bundle_pins) | set(live_pins)):
            b, l = bundle_pins.get(f), live_pins.get(f)
            match = ("match" if b is not None and b == l
                     else "MISMATCH" if b is not None and l is not None
                     else "bundle only" if l is None
                     else "live only")
            pin_rows.append((f, f"{b or '—'} ({match})"))
        trust_html = (
            "<table>\n" + _kv_rows([
                ("Pins source", tb.get("pins_source") or "—"),
                ("Bundle pins match live auditor",
                 {True: "yes", False: "NO — see the pin table",
                  None: "n/a (no bundle pins)"}
                 .get(signed.get("trust_bundle_pins_match"), "n/a")),
            ] + cert_rows + [
                ("Witness node key",
                 _short(wp.get("node") or "", 24, 8)
                 if wp.get("node") else "—"),
                ("Witness members (fleet keys)",
                 f"{len(members)}"),
                ("Witness attesters",
                 f"{len(attesters)}"),
            ]) + "\n</table>\n"
            "<h3>Auditor pins (bundle vs the auditor that ran)</h3>\n"
            "<table>\n" + _kv_rows(pin_rows) + "\n</table>\n"
            "<h3>Remaining roots (out-of-band, by design)</h3>\n"
            + _list_block(tb.get("trust_roots") or [],
                          "(none named)")
            + "\n<p>The bundle is the exporter&rsquo;s claim "
              "about which certs, keys and pins apply. The "
              "verifier&rsquo;s independent checks are the CMS "
              "signatures (against the bundled certs), the "
              "witness inclusion proofs, and their own "
              "recomputation of the auditor hashes against the "
              "trust-boundary doc.</p>")

    seed_note = (f"--auditor-seed {auditor_seed}"
                 if auditor_seed is not None else
                 "--auditor-priv-b64 &lt;key&gt;")
    verify_html = (
        "<p>Reproduce this page from the audit package with the "
        "auditor's own tools. The auditor key below is the test "
        "key derived from the seed; a real verifier uses their "
        "own auditor key and compares the certificate, not the "
        "signature.</p>\n"
        "<pre>"
        f"python3 il2_auditor.py --replay package.json {seed_note}\n"
        "# expect: replay PASS (or FAIL, with the failures listed)\n"
        f"python3 il2_auditor.py --replay package.json --report report.json {seed_note}\n"
        f"# the signed report's sha256 must equal {report_sha}\n"
        + (f"python3 il2_auditor.py --replay package.json --live-cold live.json {seed_note}\n"
           "# expect: live-vs-cold: match\n" if cmp is not None else "")
        + "sha256sum il2_auditor.py\n"
        f"# must equal {signed['auditor_version']}\n"
        "</pre>\n"
        "<p>What each step proves: the replay re-runs the whole "
        "audit from the package alone (no node, no service, no "
        "network) and must give the same verdict; the report "
        "hash ties the signed report on this page to the one "
        "your replay produces; the live-vs-cold command checks "
        "the stored export still describes the live node; the "
        "auditor pin ties the code that produced this page to "
        "the file hash — a different auditor file gives a "
        "different pin. The trust bundle above names all eight "
        "pins the evidence was produced against; compare the "
        "hashes of the auditor files you ran with them, and "
        "with the trust-boundary doc, which is the trusted "
        "record of the released pins. The three remaining roots "
        "— your genesis copy, your TSA chain trust store, and "
        "the auditor code you chose — are out-of-band by "
        "design, and are named in the bundle.</p>")

    note_html = (f"<p class=\"note\">{_esc(note)}</p>\n" if note else "")
    verdict_class = "pass" if verdict == "CERTIFIED" else "fail"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Supreme Auditor&rsquo;s Final Certification — {_esc(report.node_id)}</title>
<style>
body {{ font-family: Georgia, serif; max-width: 820px; margin: 2em auto;
  padding: 0 1.2em; color: #1a1a1a; line-height: 1.5; }}
h1 {{ font-size: 1.6em; margin-bottom: 0.2em; }}
h2 {{ font-size: 1.2em; border-bottom: 1px solid #999; padding-bottom: 0.2em;
  margin-top: 1.8em; }}
h3 {{ font-size: 1em; margin-top: 1.2em; }}
.banner {{ padding: 0.8em 1em; font-size: 1.3em; font-weight: bold;
  text-align: center; border: 2px solid; margin: 1em 0; }}
.banner.pass {{ color: #14532d; border-color: #14532d; background: #f0fdf4; }}
.banner.fail {{ color: #7f1d1d; border-color: #7f1d1d; background: #fef2f2; }}
table {{ border-collapse: collapse; width: 100%; margin: 0.5em 0; }}
th, td {{ border: 1px solid #ccc; padding: 0.35em 0.6em; text-align: left;
  vertical-align: top; font-size: 0.92em; }}
th {{ background: #f4f4f4; white-space: nowrap; }}
pre {{ background: #f4f4f4; padding: 0.8em; overflow-x: auto; font-size: 0.85em; }}
details {{ margin: 0.5em 0; }}
.note {{ background: #fffbeb; border: 1px solid #d97706; padding: 0.6em 0.9em; }}
.limits {{ background: #f9fafb; border: 1px solid #999; padding: 0.6em 0.9em; }}
.sub {{ color: #555; margin-top: 0; }}
code {{ font-size: 0.92em; }}
</style>
</head>
<body>
<h1>Supreme Auditor&rsquo;s Final Certification</h1>
<p class="sub">IL&sup2; audit certification &mdash; node <code>{_esc(report.node_id)}</code></p>
{note_html}<div class="banner {verdict_class}">{_esc(verdict)}</div>
<p>{_esc(verdict_reason)}</p>

<h2>Verdict</h2>
<table>
{_kv_rows([
    ("Certificate sha256", cert_sha or "(no certificate — replay failed)"),
    ("Signed report sha256", report_sha),
    ("Issued at (unix)", signed["issued_at_unix"]),
    ("Issued at", _utc(signed["issued_at_unix"])),
    ("As-of (unix)", report.as_of),
    ("As-of", f"{_utc(report.as_of)} ({_esc(report.as_of_source)})"),
    ("Quorum view", report.quorum_view or "n/a"),
    ("Quorum view checkpoint seq", report.quorum_view_seq),
    ("Time anchor", report.time_anchor),
    ("Leaf shape", report.leaf_shape),
])}
</table>

<h2>What was verified</h2>
<table>
{_kv_rows([
    ("Leaves audited", report.leaf_count),
    ("Checkpoints", len(verified.get("checkpoints") or [])),
    ("TSA mode", (tsa_v.get("mode") or "n/a")),
    ("TSA coverage", tsa_v.get("coverage") or "n/a"),
    ("TSA verified checkpoint seqs", tsa_v.get("verified_seqs") or "—"),
    ("Witnesses required", wit_v.get("required", "n/a")),
    ("Witness verified seqs", wit_v.get("verified_seqs") or "—"),
    ("Witness quorum seqs", wit_v.get("quorum_seqs") or "—"),
    ("Governance events witnessed", (ev_v.get("witnessed_seqs") or "—")),
    ("Governance events unwitnessed", (ev_v.get("unwitnessed_seqs") or "—")),
    ("Super-checkpoints", sup_v.get("count", "n/a")),
    ("Super verified seqs", sup_v.get("verified_seqs") or "—"),
    ("Super quorum seqs", sup_v.get("quorum_seqs") or "—"),
    ("Super uncovered spans", sup_v.get("uncovered_spans") or "—"),
])}
</table>

<h2>Certificate</h2>
{cert_rows}
<h3>Checks</h3>
{checks_html}
<h3>Failures</h3>
{failures_html}
<h3>Scope</h3>
{scope_html}
<h3>Limits</h3>
{limits_html}

<h2>Signed report</h2>
<table>
{_kv_rows([
    ("Auditor public key (b64)", signed["auditor_pubkey_b64"]),
    ("Auditor version (pin)", signed["auditor_version"]),
    ("Algorithm", signed["algorithm_id"]),
    ("Signature (b64)", _short(signed["signature_b64"], 32, 12)),
    ("Report version", signed["report_version"]),
])}
</table>
<details><summary>Full signature</summary>
<pre>{_esc(signed["signature_b64"])}</pre>
</details>
<p>A signed report proves the auditor <i>said</i> this, under
their key, at the stated time &mdash; not that they ran the
right code. That is the pin&rsquo;s job: recompute
<code>sha256sum il2_auditor.py</code> and compare it with the
pin above. The trust bundle below names all eight auditor
pins the evidence was produced against; the
trust-boundary doc is the trusted record of the released
pins.</p>

<h2>Trust bundle</h2>
{trust_html}

<h2>Live-vs-cold</h2>
{live_html}

<h2>Provenance</h2>
{prov_html}

<h2>Evidence inventory</h2>
<table>
{inv_rows}
</table>

<h2>How to verify independently</h2>
{verify_html}

<h2>Honest limits</h2>
<div class="limits">
<p>This page proves nothing on its own: it is a rendering of
a replay. Its authority is the certificate and signed report
it embeds, and your own replay of the package.</p>
<ul>
<li>The auditor key&rsquo;s trust is out-of-band: the page
names the key, it cannot vouch for who holds it.</li>
<li>The quorum view is node-reported, not independently
fetched; the witness receipts are the independent
corroboration.</li>
<li>A split view is undetectable from the package alone
without a quorum view or witness receipts.</li>
<li>The Rust governor is a boundary governor: it never
computes k, epsilon, or a Lyapunov distance, so the
certificate verifies integrity, anchoring, witnessing,
membership, key lifecycle, and grace sequence &mdash;
not the decision parameters the Python governor
records.</li>
<li>A node lying identically in both the live and the
cold fetch is caught only by the witness quorum and
TSA anchors the audit itself verifies.</li>
<li>Attestation records can be cleared by an operator:
a record missing from the live package is named as a
view change, not proven to be tampering.</li>
<li>The trust bundle is the exporter&rsquo;s claim about
which certs, keys and pins apply. A node that lies about
the bundle is caught only where a check crosses it
against something the node does not control: the
TSA&rsquo;s signature, the Rekor log, the trust-boundary
doc.</li>
</ul>
</div>
</body>
</html>
"""


def _auditor_key(args):
    if args.auditor_priv_b64:
        priv = base64.b64decode(args.auditor_priv_b64)
        seed = None
    else:
        seed = args.auditor_seed
        priv = hashlib.sha256(
            b"il2-replay-auditor:" + str(seed).encode()).digest()
    pub = base64.b64decode(
        Ed25519Signer(private_key_bytes=priv).public_material()
        ["public_key_b64"])
    return priv, pub, seed


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Generate the certification page from a cold "
                    "replay package (optionally plus a live export).")
    p.add_argument("--package", required=True,
                   help="cold audit package JSON (the reference)")
    p.add_argument("--live", default=None,
                   help="live export JSON for the live-vs-cold section")
    p.add_argument("--auditor-seed", type=int, default=1)
    p.add_argument("--auditor-priv-b64", default=None)
    p.add_argument("--note", default=None,
                   help="free-text environment note rendered on the page")
    p.add_argument("--out", required=True, help="output HTML path")
    args = p.parse_args(argv)
    priv, pub, seed = _auditor_key(args)
    try:
        page = build_page(args.package, args.live, priv, pub, seed,
                          note=args.note)
    except (ValueError, FileNotFoundError, KeyError,
            json.JSONDecodeError) as e:
        print(f"certification page unusable: {e}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"wrote {args.out} ({len(page)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
