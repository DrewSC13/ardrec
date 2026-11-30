#!/usr/bin/env python3
import importlib.util
import os
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]

def load(name, rel):
    path = ROOT / rel
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("MODULE_SPEC_UNAVAILABLE:" + rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

MODULES = (
    load("r189_f4_bootstrap_identity_test", "scripts/ardrec_p14_r189_f4_bootstrap.py"),
    load("r189_f4_root_agent_identity_test", "scripts/ardrec_p14_r189_f4_root_agent.py"),
)

class OperatorIdentityTests(unittest.TestCase):
    def invoke(self, module, env=None, loginuid=1000, account_uid=1000,
               account_gid=1000, account_name="cicada", euid=0):
        values = {"SUDO_UID": "1000", "SUDO_GID": "1000", "SUDO_USER": "cicada"}
        if env is not None:
            values.update(env)
        with patch.dict(os.environ, values, clear=True), \
             patch.object(module.os, "geteuid", return_value=euid), \
             patch.object(module, "_read_loginuid", return_value=loginuid), \
             patch.object(module.pwd, "getpwuid",
                          return_value=SimpleNamespace(pw_uid=account_uid,
                                                       pw_gid=account_gid,
                                                       pw_name=account_name)):
            return module._sudo_operator_identity()

    def test_accepts_verified_operator_in_both_programs(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                self.assertEqual(self.invoke(module), (1000, 1000, "cicada"))

    def test_rejects_missing_uid(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, {"SUDO_UID": ""})

    def test_rejects_missing_gid(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, {"SUDO_GID": ""})

    def test_rejects_root_as_human_operator(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, {"SUDO_UID": "0"})

    def test_rejects_loginuid_mismatch(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, loginuid=2000)

    def test_rejects_account_name_mismatch(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, account_name="other")

    def test_rejects_primary_gid_mismatch(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, account_gid=2001)

    def test_rejects_non_root_agent(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Refusal):
                    self.invoke(module, euid=1000)

if __name__ == "__main__":
    unittest.main(verbosity=2)
