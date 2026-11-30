"""
AgentGuard - P4 Policy Engine Unit Tests
========================================
Verifies least-privilege baseline synthesis from benign trace logs
and ensures TAINTED/BLOCKED events never leak into baseline_policy.yaml.
"""

import json
import os
import sys
import tempfile
import unittest
import yaml

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from policy.baseline_generator import BaselinePolicyGenerator


class TestPolicyEngineP4(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.events_path = os.path.join(self.tmp_dir.name, "events.jsonl")
        self.out_policy_path = os.path.join(self.tmp_dir.name, "baseline_policy.yaml")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_synthesizes_only_trusted_allowed_events(self):
        sample_events = [
            {
                "agent_state": "TRUSTED",
                "status": "ALLOWED",
                "comm": "python3",
                "syscall": "openat",
                "target": "project/main.py"
            },
            {
                "agent_state": "TRUSTED",
                "status": "ALLOWED",
                "comm": "python3",
                "syscall": "openat",
                "target": "output/summary.txt"
            },
            {
                "agent_state": "TRUSTED",
                "status": "ALLOWED",
                "comm": "ollama_agent",
                "syscall": "connect",
                "port": 11434
            },
            {
                "agent_state": "TAINTED",
                "status": "BLOCKED",
                "comm": "cat",
                "syscall": "openat",
                "target": "/etc/shadow"
            },
            {
                "agent_state": "TAINTED",
                "status": "BLOCKED",
                "comm": "curl",
                "syscall": "connect",
                "port": 4444
            }
        ]

        with open(self.events_path, "w", encoding="utf-8") as f:
            for ev in sample_events:
                f.write(json.dumps(ev) + "\n")

        gen = BaselinePolicyGenerator(log_path=self.events_path)
        policy = gen.generate_policy(output_path=self.out_policy_path)

        self.assertTrue(os.path.exists(self.out_policy_path))
        with open(self.out_policy_path, "r", encoding="utf-8") as f:
            loaded = yaml.safe_load(f)

        self.assertEqual(loaded["name"], "agentguard_least_privilege_baseline")
        self.assertEqual(loaded["synthesized_from_trusted_events"], 3)
        self.assertIn("project", loaded["filesystem"]["read_only_paths"])
        self.assertIn("output", loaded["filesystem"]["write_only_paths"])
        self.assertNotIn("/etc", loaded["filesystem"]["read_only_paths"])
        self.assertEqual(loaded["network"]["allowed_tcp_ports"], [11434])
        self.assertNotIn(4444, loaded["network"]["allowed_tcp_ports"])

    def test_sparse_log_falls_back_to_safe_defaults(self):
        gen = BaselinePolicyGenerator(log_path=self.events_path)
        policy = gen.generate_policy(output_path=self.out_policy_path)

        self.assertIn(11434, policy["network"]["allowed_tcp_ports"])
        self.assertIn("/etc/shadow", policy["filesystem"]["forbidden_denylist"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
