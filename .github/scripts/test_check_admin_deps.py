#!/usr/bin/env python3
"""Self-test for check_admin_deps.py: each rule catches what it must."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_admin_deps as cad  # noqa: E402

M = cad.MODULE


class Forbidden(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(cad.forbidden(["os", "net", "crypto/x509", "golang.org/x/sys/unix"]), [])

    def test_os_exec(self):
        self.assertEqual(cad.forbidden(["os", "os/exec"]), ["os/exec"])

    def test_os_user(self):
        self.assertEqual(cad.forbidden(["os/user", "net"]), ["os/user"])

    def test_both(self):
        self.assertEqual(cad.forbidden(["os/user", "os/exec"]), ["os/exec", "os/user"])

    def test_prefix_not_matched(self):
        self.assertEqual(cad.forbidden(["os/execx", "example.com/os/exec"]), [])


class TrustStateImports(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(cad.outside_allowed(list(cad.TRUSTSTATE_ALLOWED) + ["bytes", "google.golang.org/protobuf/proto"]), [])

    def test_executor(self):
        self.assertEqual(cad.outside_allowed([M + "internal/executor"]), [M + "internal/executor"])

    def test_primitives(self):
        self.assertEqual(cad.outside_allowed([M + "internal/executor/primitives"]), [M + "internal/executor/primitives"])

    def test_other_module_package(self):
        self.assertEqual(cad.outside_allowed([M + "internal/trustdoc"]), [M + "internal/trustdoc"])


if __name__ == "__main__":
    unittest.main()
