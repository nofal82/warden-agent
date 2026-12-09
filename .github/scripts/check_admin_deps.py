#!/usr/bin/env python3
"""CI gate for agent-packaging AC2 and the internal/truststate import rule.

1. warden-admin links no os/exec and no os/user. The installer runs as
   root and must never start a process or resolve accounts through NSS
   (agent-packaging R1-R3 read the local files only). net is allowed:
   crypto/x509 pulls it in, and the installer opens no socket.
2. internal/truststate (Go reviewer round 6) links no warden-agent package
   but api/proto/warden/v1 and internal/envelope/wirescan, so it can never
   pull the executor into the installer (its doc.go).

Both run `go list -deps` as shipped: GOOS=linux, CGO_ENABLED=0 and an
empty GOFLAGS, from the repository root. A package that does not load
fails the gate (fail closed).

Usage: python3 .github/scripts/check_admin_deps.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODULE = "github.com/nofal82/warden-agent/"
FORBIDDEN = ("os/exec", "os/user")
TRUSTSTATE_ALLOWED = (
    MODULE + "api/proto/warden/v1",
    MODULE + "internal/envelope/wirescan",
    MODULE + "internal/truststate",
)


def forbidden(deps):
    return sorted(set(deps) & set(FORBIDDEN))


def outside_allowed(deps):
    return sorted(d for d in set(deps) if d.startswith(MODULE) and d not in TRUSTSTATE_ALLOWED)


def deps(pkg):
    env = dict(os.environ, GOOS="linux", CGO_ENABLED="0", GOFLAGS="")
    return subprocess.run(["go", "list", "-deps", pkg], cwd=ROOT, env=env, check=True,
                          capture_output=True, text=True).stdout.split()


def main():
    failed = False
    bad = forbidden(deps("./cmd/warden-admin"))
    if bad:
        print("check_admin_deps: warden-admin links " + ", ".join(bad) + " (agent-packaging AC2)")
        failed = True
    extra = outside_allowed(deps("./internal/truststate"))
    if extra:
        print("check_admin_deps: internal/truststate links " + ", ".join(extra) + " (its doc.go)")
        failed = True
    if failed:
        return 1
    print("check_admin_deps: warden-admin links no os/exec or os/user; truststate imports OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
