#!/usr/bin/env python3
"""CI gate for decision 0014 exit gate 4: the executor line ceiling.

Counts every physical line (blank lines and comments included, so the count
cannot be shrunk by formatting) of the non-test, non-generated Go files under
internal/executor/ and cmd/warden-executor/, and fails when the total is above
3,300.

  * non-test: the file name does not end in _test.go
  * generated: a line matching the Go convention
    ^// Code generated .* DO NOT EDIT\.$ appears before the package clause

The shared strict decoder and warden-dbhelper live outside these trees, so
they are not counted (CLAUDE.md). A tree that does not exist yet counts 0.

Usage: python3 .github/scripts/check_executor_lines.py [--root DIR] [--max N]
"""
import argparse
import os
import re
import sys

TREES = ("internal/executor", "cmd/warden-executor")
# M2 executor ceiling 3,300: Go reviewer ruling dated 2026-12-01.
CEILING = 3300
GENERATED = re.compile(r"^// Code generated .* DO NOT EDIT\.$")
PACKAGE = re.compile(r"^package\s")


def is_generated(lines):
    for line in lines:
        if PACKAGE.match(line):
            return False
        if GENERATED.match(line.rstrip("\r\n")):
            return True
    return False


def count(root):
    total, per_file = 0, []
    for tree in TREES:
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
    ap.add_argument("--max", type=int, default=CEILING)
    args = ap.parse_args(argv)
    try:
        total, per_file = count(args.root)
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
