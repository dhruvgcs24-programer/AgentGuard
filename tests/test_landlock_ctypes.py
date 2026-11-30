"""
AgentGuard - Unit Tests for Pure-Python Landlock ctypes Wrapper (P2-2)
======================================================================
"""

import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from enforce.landlock import get_abi_version, LandlockSandbox, run_sandboxed


class TestLandlockCtypes(unittest.TestCase):

    def test_01_abi_query(self):
        abi = get_abi_version()
        self.assertGreaterEqual(abi, 1, f"ABI {abi} must be >= 1 on Linux Landlock kernel")

    def test_02_ruleset_creation(self):
        sandbox = LandlockSandbox()
        fd = sandbox.create_ruleset()
        self.assertGreaterEqual(fd, 0, "Ruleset file descriptor must be non-negative")
        os.close(fd)

    def test_03_benign_command_succeeds(self):
        res = run_sandboxed(["echo", "LANDLOCK_CTYPES_OK"], timeout=5.0)
        self.assertEqual(res["returncode"], 0)
        self.assertIn("LANDLOCK_CTYPES_OK", res["stdout"])

    def test_04_fs_restriction_blocks_sensitive_file(self):
        # Allow only /tmp, try to read /etc/shadow
        res = run_sandboxed(
            ["cat", "/etc/shadow"],
            ro_paths=["/tmp"],
            timeout=5.0
        )
        self.assertTrue(
            res["landlock_denied"] or "Permission denied" in res["stderr"],
            f"Expected Landlock denial on /etc/shadow, got stderr={res['stderr']}"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
