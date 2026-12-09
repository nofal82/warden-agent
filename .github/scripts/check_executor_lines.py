#!/usr/bin/env python3
"""CI gate for decision 0014 exit gate 4: the executor line ceiling.

Counts every physical line (blank lines and comments included, so the count
cannot be shrunk by formatting) of the non-test, non-generated Go files under
internal/executor/, cmd/warden-executor/ and internal/truststate/ (the
trust-state format, moved out of the executor unchanged: Go reviewer round 6),
and fails when the total is above
3,300.

  * non-test: the file name does not end in _test.go
  * generated: a line matching the Go convention
    ^// Code generated .* DO NOT EDIT\.$ appears before the package clause

The shared strict decoder and warden-dbhelper live outside these trees, so
they are not counted (CLAUDE.md). A tree that does not exist yet counts 0.

With --store, the same count runs over internal/executorstore/ (the
action-envelope section 4.4 store) with its own ceiling of 700: a
separately counted shared component (Go reviewer, 2026-12-01, round 5).

Usage: python3 .github/scripts/check_executor_lines.py [--root DIR] [--max N]
       [--store]
"""
import argparse
import os
import re
import sys

TREES = ("internal/executor", "cmd/warden-executor", "internal/truststate")
# M2 executor ceiling 3,300: Go reviewer ruling dated 2026-12-01.
CEILING = 3300
# The section 4.4 store: Go reviewer, 2026-12-01, round 5.
STORE_TREES = ("internal/executorstore",)
STORE_CEILING = 700
GENERATED = re.compile(r"^// Code generated .* DO NOT EDIT\.$")
PACKAGE = re.compile(r"^package\s")


def is_generated(lines):
    for line in lines:
        if PACKAGE.match(line):
            return False
        if GENERATED.match(line.rstrip("\r\n")):
            return True
    return False


def count(root, trees=TREES):
    total, per_file = 0, []
    for tree in trees:
        base = os.path.join(root, tree)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames):
                if not name.endswith(".go") or name.endswith("_test.go"):
                    continue
                path = os.path.join(dirpath, name)
                if os.path.islink(path):
                    raise ValueError(f"symlinked Go file not allowed: {path}")
                with open(path, encoding="utf-8") as fh:
                    lines = fh.readlines()
                if is_generated(lines):
                    continue
                per_file.append((os.path.relpath(path, root), len(lines)))
                total += len(lines)
    return total, per_file


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--max", type=int)
    ap.add_argument("--store", action="store_true")
    args = ap.parse_args(argv)
    trees = STORE_TREES if args.store else TREES
    if args.max is None:
        args.max = STORE_CEILING if args.store else CEILING
    try:
        total, per_file = count(args.root, trees)
    except (OSError, UnicodeDecodeError, ValueError) as err:
        print(f"check_executor_lines: error: {err}")
        return 1
    for path, n in per_file:
        print(f"  {n:6d}  {path}")
    status = "OK" if total <= args.max else "FAIL"
    print(f"check_executor_lines: {total} lines (ceiling {args.max}) {status}")
    return 0 if total <= args.max else 1


if __name__ == "__main__":
    sys.exit(main())
