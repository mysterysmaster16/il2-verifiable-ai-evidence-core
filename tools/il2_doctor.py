#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""IL2 doctor / pre-flight check (stdlib only).

Verifies the anchored environment before any gate, D1/D3, or live run:
  - VIRTUAL_ENV and IL2_VENV point at ~/workspace/il2venv, and
    `which python` resolves to the venv python (PATH order, not just
    the env var).
  - SOFTHSM2_CONF points under ~/workspace, the file is readable,
    and its directories.tokendir is under ~/workspace and non-empty.
  - TMPDIR is unset or under ~/workspace.
  - The witness Rekor URL matches the stated intent: staging
    (rekor.sigstage.dev) by default; production (rekor.sigstore.dev)
    only when IL2_ALLOW_PROD_REKOR=1 is set. An unset
    IL2_WITNESS_REKOR_URL means the sidecar's DEFAULT is production
    Rekor, so that is a loud warning, never a silent staging pass.
  - The D1 staging store exists and its evidence dir is ready.
  - No /tmp references in il2_env.sh or the staging dir's text files.
  - No secrets appear in the recent run logs (proxy/gateway/AWS).

Exit 0 when every check passes; exit 1 otherwise. Warnings do not
fail the run but are printed. Usage: python3 tools/il2_doctor.py
[--log-dir DIR] [--strict] [--handoff-manifest PATH]
(--strict turns warnings into failures.)

--handoff-manifest PATH enforces the D2 handoff invariant: before
any cross-account or external-owner drill (like D2) starts, the
manifest must name a non-empty recipient (account_id, owner_name,
and owner_email or channel). A missing or empty recipient fails
closed with the canonical diagnostic HANDOFF_RECIPIENT_MISSING.
Without the flag the doctor does not check any manifest, so
existing gate and drill runs are unaffected.
"""
import argparse
import glob
import json
import os
import re
import shutil
import sys

HOME = os.path.expanduser("~")
WORKSPACE = os.path.join(HOME, "workspace")
VENV = os.path.join(WORKSPACE, "il2venv")
SECRET_PATTERNS = [
    ("Proxy-Authorization", re.compile(r"Proxy-Authorization", re.I)),
    ("IL2_GATEWAY_SECRET", re.compile(r"IL2_GATEWAY_SECRET", re.I)),
    ("AWS_SECRET_ACCESS_KEY", re.compile(r"AWS_SECRET_ACCESS_KEY", re.I)),
    ("X-Amz-Signature", re.compile(r"X-Amz-Signature", re.I)),
]
LOG_GLOBS = ("gate_*.log", "run_all*.log", "cargo_*.log")
TEXT_EXTS = (".sh", ".py", ".json", ".md", ".txt", ".yaml", ".yml", ".conf")


def under_workspace(p):
    if not p:
        return False
    return os.path.abspath(os.path.expanduser(p)).startswith(WORKSPACE + os.sep)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-dir", default=WORKSPACE)
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--handoff-manifest", default="",
                    help="Path to a handoff manifest JSON; when given, "
                    "require a fully-resolved recipient before any "
                    "cross-account drill (D2). Fails closed with "
                    "HANDOFF_RECIPIENT_MISSING.")
    args = ap.parse_args()
    failures, warnings = [], []

    def check(name, ok, detail="", warn=False):
        mark = "PASS" if ok else ("WARN" if warn else "FAIL")
        print(f"[{mark}] {name} {detail}".rstrip())
        if not ok:
            (warnings if warn else failures).append(name)

    # 1. venv anchored + python resolution (PATH order, not just env)
    venv = os.environ.get("VIRTUAL_ENV", "")
    py = os.path.join(venv, "bin", "python") if venv else ""
    check("VIRTUAL_ENV anchored to ~/workspace/il2venv",
          venv == VENV and os.path.isfile(py), f"VIRTUAL_ENV={venv or '(unset)'}")
    check("IL2_VENV anchored to ~/workspace/il2venv",
          os.environ.get("IL2_VENV", "") in (VENV, os.path.join(VENV, "bin", "python")),
          f"IL2_VENV={os.environ.get('IL2_VENV', '(unset)')}", warn=True)
    which_py = shutil.which("python") or ""
    check("which python resolves to the venv python",
          which_py == os.path.join(VENV, "bin", "python"),
          f"which python={which_py or '(not found)'}")

    # 2. SoftHSM conf anchored + tokendir parsed correctly
    conf = os.environ.get("SOFTHSM2_CONF", "")
    check("SOFTHSM2_CONF anchored under ~/workspace",
          under_workspace(conf) and os.path.isfile(conf),
          f"SOFTHSM2_CONF={conf or '(unset)'}")
    tokendir = os.path.join(WORKSPACE, "softhsm", "tokens")
    if conf and os.path.isfile(conf):
        for line in open(conf):
            m = re.match(r"\s*directories\.tokendir\s*=\s*(.+?)\s*$", line)
            if m:
                tokendir = m.group(1)
                break
    entries = os.listdir(tokendir) if os.path.isdir(tokendir) else []
    check("SoftHSM tokendir under ~/workspace and non-empty",
          under_workspace(tokendir) and len(entries) > 0,
          f"tokendir={tokendir} entries={len(entries)}")

    # 3. TMPDIR safe
    tmpdir = os.environ.get("TMPDIR", "")
    check("TMPDIR unset or under ~/workspace",
          tmpdir == "" or under_workspace(tmpdir),
          f"TMPDIR={tmpdir or '(unset)'}", warn=True)

    # 4. witness URL intent. Unset means the sidecar DEFAULT, which
    # is PRODUCTION rekor.sigstore.dev -- warn loudly, never assume
    # staging. Production needs IL2_WITNESS_PRODUCTION_APPROVED=1.
    url = os.environ.get("IL2_WITNESS_REKOR_URL", "")
    prod_ok = os.environ.get("IL2_WITNESS_PRODUCTION_APPROVED", "") == "1"
    if url:
        is_staging = "rekor.sigstage.dev" in url
        is_prod = "rekor.sigstore.dev" in url
        check("witness URL is staging (or production explicitly approved)",
              is_staging or (is_prod and prod_ok),
              f"IL2_WITNESS_REKOR_URL={url}")
    else:
        check("witness URL is staging (or production explicitly approved)",
              False, "IL2_WITNESS_REKOR_URL unset: the sidecar default is "
              "PRODUCTION rekor.sigstore.dev", warn=not args.strict)

    # 5. D1 staging store + evidence dir
    staging = os.path.join(WORKSPACE, "il2_staging_d1")
    db = os.path.join(staging, "il2_staging.db")
    check("staging D1 store present", os.path.isdir(staging) and os.path.isfile(db),
          f"store={db}", warn=True)
    ev = os.path.join(staging, "evidence")
    os.makedirs(ev, exist_ok=True)
    check("evidence directory ready", os.path.isdir(ev), f"evidence={ev}")

    # 6. no /tmp references in il2_env.sh or staging text files
    tmp_hits = []
    candidates = [os.path.join(WORKSPACE, "il2_env.sh")]
    for root, _, files in os.walk(staging):
        for f in files:
            if f.endswith(TEXT_EXTS):
                candidates.append(os.path.join(root, f))
    for f in candidates:
        if not os.path.isfile(f):
            continue
        try:
            lines = open(f, errors="ignore").readlines()
        except OSError:
            continue
        # Comment-only lines are not live config; a comment mentioning
        # /tmp must not train operators to ignore this check.
        live = "".join(l for l in lines if not l.lstrip().startswith("#"))
        if re.search(r"(^|[^\w])/tmp(/|\"|\s|$)", live, re.M):
            tmp_hits.append(os.path.relpath(f, WORKSPACE))
    check("no /tmp references in il2_env.sh or staging text files",
          not tmp_hits, "; ".join(tmp_hits) if tmp_hits else "", warn=True)

    # 7. no secrets in recent logs
    hits = []
    for pat in LOG_GLOBS:
        for f in sorted(glob.glob(os.path.join(args.log_dir, pat))):
            try:
                text = open(f, errors="ignore").read()
            except OSError:
                continue
            for name, rx in SECRET_PATTERNS:
                if rx.search(text):
                    hits.append(f"{os.path.basename(f)}:{name}")
    check("no secrets in recent run logs", not hits,
          "; ".join(hits) if hits else f"scanned {args.log_dir}")

    # 8. handoff manifest (opt-in, D2 only). A cross-account or
    # external-owner drill must name its recipient before it
    # starts; a missing recipient fails closed so an unowned
    # handoff blocks in pre-flight instead of at closure.
    if args.handoff_manifest:
        man_path = os.path.expanduser(args.handoff_manifest)
        try:
            with open(man_path) as f:
                man = json.load(f)
        except (OSError, ValueError) as e:
            check("handoff recipient resolved (HANDOFF_RECIPIENT_MISSING)",
                  False, f"manifest unreadable: {man_path}: {e}")
            man = None
        if man is not None:
            rec = man.get("recipient") or {}
            missing = [k for k in ("account_id", "owner_name")
                       if not str(rec.get(k) or "").strip()]
            if not str(rec.get("owner_email") or "").strip() \
                    and not str(rec.get("channel") or "").strip():
                missing.append("owner_email_or_channel")
            check("handoff recipient resolved (HANDOFF_RECIPIENT_MISSING)",
                  not missing,
                  f"manifest={man_path} "
                  f"missing={','.join(missing) if missing else 'none'} "
                  f"drill={man.get('drill', '?')}")

    print(f"doctor: {len(failures)} failures, {len(warnings)} warnings")
    return 1 if failures or (args.strict and warnings) else 0


if __name__ == "__main__":
    sys.exit(main())
