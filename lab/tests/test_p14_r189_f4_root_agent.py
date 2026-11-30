"""R189-F4 root-agent pure contract tests; no root or lab actions."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from ardrec.coordination import r146_independent_install as crypto

AGENT_PATH = Path(__file__).resolve().parents[2] / "scripts/ardrec_p14_r189_f4_root_agent.py"
spec = importlib.util.spec_from_file_location("r189_f4_root_agent_test", AGENT_PATH)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class R189F4RootAgentTests(unittest.TestCase):
    def test_01_candidate_payload_has_exact_two_candidates(self):
        b4 = b"B4 candidate source"
        b9 = b"B9 candidate source"
        with patch.object(crypto, "B4_SHA", hashlib.sha256(b4).hexdigest()), \
             patch.object(crypto, "B9_SHA", hashlib.sha256(b9).hexdigest()):
            payload = agent._candidate_payload({
                "source/B4/source.py": b4,
                "source/B9/source.py": b9,
            }, "a" * 40, crypto)
        self.assertEqual(set(payload), {"b4", "b9"})
        self.assertEqual(payload["b4"]["source.py"], b4)
        self.assertEqual(payload["b9"]["source.py"], b9)
        self.assertIn(b"candidate_only", payload["b4"]["manifest.json"])

    def test_02_modified_b4_is_rejected(self):
        b4, b9 = b"b4", b"b9"
        with patch.object(crypto, "B4_SHA", "0" * 64), \
             patch.object(crypto, "B9_SHA", hashlib.sha256(b9).hexdigest()):
            with self.assertRaises(agent.Refusal):
                agent._candidate_payload({"source/B4/source.py": b4,
                    "source/B9/source.py": b9}, "a" * 40, crypto)

    def test_03_receipt_binds_candidate_only_limits(self):
        b4, b9 = b"b4", b"b9"
        with patch.object(crypto, "B4_SHA", hashlib.sha256(b4).hexdigest()), \
             patch.object(crypto, "B9_SHA", hashlib.sha256(b9).hexdigest()):
            payload = agent._candidate_payload({"source/B4/source.py": b4,
                "source/B9/source.py": b9}, "a" * 40, crypto)
            authority = {
                "attempt_id": "a" * 32,
                "authorization_sha256": "b" * 64,
                "bundle_sha256": "c" * 64,
                "checked": {"f2_receipt_sha256": "d" * 64,
                            "revocation_sha256": "e" * 64,
                            "revocation_sequence": 1},
                "bundle_doc": {"approved_head": "a" * 40,
                                "approved_tree": "b" * 40},
                "boot_id": "00000000-0000-4000-8000-000000000001",
                "meta": {"operator_uid": 1000},
            }
            raw = agent._receipt_bytes(authority, journal_head="f" * 64,
                                       payload=payload, engine=crypto)
        self.assertIn(b'"candidate_only":true', raw)
        self.assertIn(b'"network_connections":0', raw)
        self.assertIn(b'"vm_starts":0', raw)
        self.assertIn(b'"p8":"NO-GO"', raw)

    def test_04_receipt_tampering_is_rejected(self):
        with self.assertRaises(agent.Refusal):
            agent._verify_receipt(b"tampered", b"expected", crypto)

    def test_05_window_expiry_is_fail_closed(self):
        with patch.object(agent.time, "monotonic_ns", return_value=61_000_000_000):
            with self.assertRaises(agent.Refusal):
                agent._elapsed(0)


if __name__ == "__main__":
    unittest.main()
