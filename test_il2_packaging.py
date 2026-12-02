#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Roadmap 10 D1: the deployment unit is buildable from a verified
archive cut, verifies its own hashes at install, fails closed on
tampering, reproduces the same file hashes across builds, and
starts the right binary for the host arch from il2.env.

The suite builds units from a verified archive cut (the -22
zip by default, IL2_PACKAGING_ARCHIVE to point at another)
with stub binaries (IL2_UNIT_BIN_X86/_ARM) so the packaging
mechanics are testable without a release build; the D4 deploy
test (tools/packaging/deploy_test.sh) exercises the real
binaries end to end. Work happens under ~/workspace (never
/tmp: 512M tmpfs, wiped by VM replacements).

House style: plain asserts, run directly.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# The verified cut the unit is built from. Overridable: a fresh
# copy of the archive has no dated zips beside it, so the copy
# verification passes the cut under test (IL2_PACKAGING_ARCHIVE
# = the -23 zip). Default is the -22 cut in the dev tree.
ARCHIVE = os.environ.get(
    "IL2_PACKAGING_ARCHIVE",
    os.path.join(
        HERE, "goals/il-regulatory-compliance-evidence-platform/files",
        "il2_codebase_2026-11-18-22.zip"))
PACKAGE = os.path.join(HERE, "tools/packaging/package_unit.sh")
VERSION = "test-2026-11-24"

WORK = tempfile.mkdtemp(prefix="il2_packaging_", dir=HERE)
STUB_X86 = os.path.join(WORK, "stub_x86")
STUB_ARM = os.path.join(WORK, "stub_arm")


def run(cmd, env=None, cwd=None, expect=0):
    e = dict(os.environ)
    if env:
        e.update(env)
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       env=e, cwd=cwd)
    assert r.returncode == expect, (cmd, r.returncode, r.stdout, r.stderr)
    return r


def build_unit(out_dir, tag):
    env = {"IL2_UNIT_BIN_X86": STUB_X86, "IL2_UNIT_BIN_ARM": STUB_ARM}
    run(f"bash {PACKAGE} {ARCHIVE} {tag} {out_dir}", env=env)
    return os.path.join(out_dir, f"il2_unit_{tag}.tar.gz")


def extract(tarball, dest):
    # System tar, the operator path: it restores modes exactly,
    # where tarfile extraction is umask-sensitive (a suite run
    # lost the scripts' exec bits that way).
    run(f"tar --no-same-owner -xzf {tarball} -C {dest}")
    return os.path.join(dest, f"il2_unit_{VERSION}")


# ----------------------------------------------------------------
# 0. Fixtures: stub binaries that prove arch selection + env.
# ----------------------------------------------------------------
# CORE-TREE NOTE (staged core only; the live-tree copy is untouched):
# the -22 archive zip is a proprietary artifact and is not staged in
# the source-available core tree, so this suite has nothing to build from
# here. Skip cleanly (exit 0) instead of failing at import time.
if not os.path.isfile(ARCHIVE):
    print('SKIP: IL2_PACKAGING_ARCHIVE absent in core tree:', ARCHIVE)
    raise SystemExit(0)
assert os.path.isfile(ARCHIVE), ARCHIVE
with open(STUB_X86, "w") as f:
    f.write("#!/bin/sh\n"
            "echo \"stub-il2-sidecar x86_64 node=$IL2_NODE_ID\"\n"
            "test -n \"$IL2_NODE_ID\" || exit 3\n")
with open(STUB_ARM, "w") as f:
    f.write("#!/bin/sh\necho \"stub-il2-sidecar aarch64\"\n")
os.chmod(STUB_X86, 0o755)
os.chmod(STUB_ARM, 0o755)

# ----------------------------------------------------------------
# 1. package_unit.sh builds a unit from the verified cut.
# ----------------------------------------------------------------
OUT1 = os.path.join(WORK, "out1")
os.makedirs(OUT1)
TARBALL = build_unit(OUT1, VERSION)
assert os.path.isfile(TARBALL) and os.path.getsize(TARBALL) > 0, TARBALL
with tarfile.open(TARBALL) as t:
    names = t.getnames()
assert f"il2_unit_{VERSION}/SHA256SUMS" in names, names
assert f"il2_unit_{VERSION}/bin/il2_sidecar" in names
assert f"il2_unit_{VERSION}/bin/il2_sidecar-aarch64" in names
assert f"il2_unit_{VERSION}/packaging/install.sh" in names
assert f"il2_unit_{VERSION}/packaging/run.sh" in names
assert f"il2_unit_{VERSION}/packaging/il2.env.example" in names
assert f"il2_unit_{VERSION}/packaging/README.md" in names
assert f"il2_unit_{VERSION}/docs/operator_health.md" in names
assert f"il2_unit_{VERSION}/docs/runbooks.md" in names
assert f"il2_unit_{VERSION}/MANIFEST.md" in names
assert f"il2_unit_{VERSION}/il2_auditor.py" in names
assert f"il2_unit_{VERSION}/il2_sidecar_rs/Cargo.toml" in names
print("1 package_unit.sh builds a unit from the -22 archive "
      f"({len(names)} entries)")

# ----------------------------------------------------------------
# 2. Install verifies hashes and writes il2.env (0600, once).
# ----------------------------------------------------------------
EXT = os.path.join(WORK, "ext1")
os.makedirs(EXT)
UNIT = extract(TARBALL, EXT)
r = run("bash ./packaging/install.sh", cwd=UNIT)
assert "unit hashes OK" in r.stdout, r.stdout
assert "HASH MISMATCH" not in r.stdout
env_path = os.path.join(UNIT, "il2.env")
assert os.path.isfile(env_path), "install writes il2.env"
assert (os.stat(env_path).st_mode & 0o777) == 0o600, "il2.env is 0600"
# Second install never overwrites the operator's il2.env.
with open(env_path, "a") as f:
    f.write("IL2_NODE_ID=operator-set-node\n")
r = run("bash ./packaging/install.sh", cwd=UNIT)
assert "leaving it untouched" in r.stdout, r.stdout
assert "operator-set-node" in open(env_path).read()
print("2 install.sh verifies hashes, writes il2.env 0600 once, "
      "never overwrites it")

# ----------------------------------------------------------------
# 3. Tampering fails closed at install.
# ----------------------------------------------------------------
victim = os.path.join(UNIT, "il2_auditor.py")
with open(victim, "a") as f:
    f.write("# tampered\n")
r = subprocess.run("bash ./packaging/install.sh", shell=True, cwd=UNIT,
                   capture_output=True, text=True)
assert r.returncode != 0, "tampered unit must fail install"
assert "HASH MISMATCH" in (r.stdout + r.stderr), r.stdout + r.stderr
print("3 tampered unit fails closed at install (HASH MISMATCH)")

# ----------------------------------------------------------------
# 4. Reproducibility: same inputs, same file hashes.
# ----------------------------------------------------------------
OUT2 = os.path.join(WORK, "out2")
os.makedirs(OUT2)
TARBALL2 = build_unit(OUT2, VERSION)
EXT2 = os.path.join(WORK, "ext2")
os.makedirs(EXT2)
UNIT2 = extract(TARBALL2, EXT2)
sums1 = open(os.path.join(UNIT, "SHA256SUMS"), "rb").read()
sums2 = open(os.path.join(UNIT2, "SHA256SUMS"), "rb").read()
assert sums1 == sums2, "SHA256SUMS must be identical across builds"
# The hash manifest itself verifies: every listed hash matches.
r = run("sha256sum -c SHA256SUMS --quiet", cwd=UNIT2)
print("4 rebuilding reproduces identical SHA256SUMS; "
      "the manifest verifies against the extracted files")

# ----------------------------------------------------------------
# 5. run.sh: refuses without il2.env; picks the host binary.
# ----------------------------------------------------------------
r = subprocess.run("bash ./packaging/run.sh", shell=True, cwd=UNIT2,
                   capture_output=True, text=True)
assert r.returncode != 0, "run without il2.env must refuse"
assert "il2.env missing" in (r.stdout + r.stderr), r.stdout + r.stderr
with open(os.path.join(UNIT2, "il2.env"), "w") as f:
    f.write("IL2_NODE_ID=smoke-node\n")
r = run("bash ./packaging/run.sh", cwd=UNIT2)
assert "stub-il2-sidecar x86_64 node=smoke-node" in r.stdout, r.stdout
print("5 run.sh refuses without il2.env and execs the x86_64 "
      "binary with the env sourced")

shutil.rmtree(WORK)
print("ALL PACKAGING ASSERTIONS OK")
