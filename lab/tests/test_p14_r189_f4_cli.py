"""R189-F4 CLI route tests; no project mutation."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]

class R189F4CliTests(unittest.TestCase):
    def test_01_bundle_route_is_present(self):
        source = (ROOT / "src/ardrec/__main__.py").read_text(encoding="utf-8")
        self.assertIn("argv[0] == 'f4-bundle'", source)
        self.assertIn("r189_f4_bundle", source)

    def test_02_f3_authority_route_is_preserved(self):
        source = (ROOT / "src/ardrec/__main__.py").read_text(encoding="utf-8")
        self.assertIn("argv[0] == 'autoridad'", source)
        self.assertIn("r189_single_operator_authority", source)

if __name__ == "__main__":
    unittest.main()
