#!/usr/bin/env python3
"""CI gate for decision 0014 exit gate 4: executor statement coverage >= 90 %.

Runs exactly the command of the decision:
  go test -coverpkg=./internal/executor/...,./cmd/warden-executor/... \
      -coverprofile=cover.out ./internal/executor/... ./cmd/warden-executor/...
  go tool cover -func=cover.out
and reads the "total" line. Skipped only while neither tree has a Go file.
Any failure of either command fails the gate. GOFLAGS must carry
-tags=wardentest (set by the Makefile and CI), or the tests that need the
test-only rootfile.ForTest are not built and the gate fails rather than
measure a partial run.

Usage: python3 .github/scripts/executor_coverage_gate.py [--min PCT]
"""
import argparse
import os
import re
import subprocess
import sys

TREES = ("internal/executor", "cmd/warden-executor")
TEST_CMD = [
    "go", "test",
    "-coverpkg=./internal/executor/...,./cmd/warden-executor/...",
    "-coverprofile=cover.out",
    "./internal/executor/...", "./cmd/warden-executor/...",
]
FUNC_CMD = ["go", "tool", "cover", "-func=cover.out"]
TOTAL = re.compile(r"^total:\s+\(statements\)\s+([0-9.]+)%\s*$")


def has_go(tree):
    for _, _, files in os.walk(tree):
        if any(f.endswith(".go") for f in files):
            return True
    return False


def parse_total(text):
    for line in text.splitlines():
        m = TOTAL.match(line)
        if m:
            return float(m.group(1))
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", type=float, default=90.0)
    args = ap.parse_args(argv)
    if "wardentest" not in os.environ.get("GOFLAGS", ""):
        if any(has_go(t) for t in TREES):
            print("executor_coverage_gate: GOFLAGS lacks -tags=wardentest")
            return 1
    if not any(has_go(t) for t in TREES):
        print("executor_coverage_gate: no executor Go code yet, skipped")
        return 0
    if subprocess.run(TEST_CMD, check=False).returncode != 0:
        print("executor_coverage_gate: go test failed")
        return 1
    out = subprocess.run(FUNC_CMD, check=False, capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr)
        print("executor_coverage_gate: go tool cover failed")
        return 1
    pct = parse_total(out.stdout)
    if pct is None:
        print("executor_coverage_gate: no total line in go tool cover output")
        return 1
    status = "OK" if pct >= args.min else "FAIL"
    print(f"executor_coverage_gate: {pct:.1f}% (minimum {args.min:g}%) {status}")
    return 0 if pct >= args.min else 1


if __name__ == "__main__":
    sys.exit(main())
