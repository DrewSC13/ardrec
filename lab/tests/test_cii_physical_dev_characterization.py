"""Synthetic offline characterization acceptance."""

import unittest

from ardrec.coordination import physical_dev_preflight as p
from ardrec.coordination import physical_dev_characterization as c


class PhysicalDevCharacterizationTests(unittest.TestCase):

    def setUp(self):
        self.head = "a" * 40
        self.tree = "b" * 40

        def pkg(name):
            return {
                "package": name,
                "version": "1.0-test",
                "architecture": "amd64",
            }

        self.doc = {
            "schema": "ardrec-cii-dev-guest-inventory-v1",
            "scope": "OFFLINE_PACKAGE_METADATA_ONLY",
            "source_head": self.head,
            "source_tree": self.tree,
            "complete_rows": 4,
            "expected_rows": 4,
            "dev_disk_metadata_unchanged": True,
            "effective_characterization": "ND",
            "target_guest_boots": 0,
            "pilot_guest_reads": 0,
            **c.BOUNDARY,
            "rows": [],
        }

        for index, role in enumerate(c.ROLES, start=1):

            names = (
                [c.SERVERS[role]]
                if role != "runner"
                else list(c.CLIENTS.values())
            )

            self.doc["rows"].append({
                "role": role,
                "domain": "ardrec-r33-dev-" + role,
                "status": "COLLECTED",
                "runtime_service_state": "ND",
                "effective_configuration": "ND",
                "physical_characterization_accredited": False,
                "os_release_sha256": "a" * 64,
                "package_database_sha256": "b" * 64,
                "disk_binding": {
                    "xml_sha256": "c" * 64,
                    "metadata_sha256": str(index) * 64,
                },
                "operating_system": {
                    "ID": "debian",
                    "VERSION_ID": "13",
                },
                "installed_packages": [
                    pkg(name) for name in names
                ],
            })

    def review(self):
        raw = p.canonical(p.seal(self.doc))

        return c.review(
            inventory_raw=raw,
            inventory_pin=p.sha(raw),
            head=self.head,
            tree=self.tree,
        )

    def test_bound_inputs_without_numeric_promotion(self):
        result = self.review()

        self.assertEqual(len(result["services"]), 3)

        for row in result["services"]:
            self.assertIsNone(row["r0"])
            self.assertEqual(
                row["effective_characterization"], "ND"
            )
            self.assertEqual(len(row["ratings"]), 6)
            self.assertTrue(all(
                item["ordinal"] is None
                for item in row["ratings"].values()
            ))

    def test_missing_server_rejected(self):
        self.doc["rows"][0]["installed_packages"] = []

        with self.assertRaisesRegex(
            ValueError, "SERVER_PACKAGE"
        ):
            self.review()

    def test_missing_client_rejected(self):
        self.doc["rows"][3]["installed_packages"] = []

        with self.assertRaisesRegex(
            ValueError, "CLIENT_PACKAGE"
        ):
            self.review()

    def test_disk_identity_reuse_rejected(self):
        self.doc["rows"][1]["disk_binding"] = dict(
            self.doc["rows"][0]["disk_binding"]
        )

        with self.assertRaisesRegex(
            ValueError, "DISK_BINDING"
        ):
            self.review()

    def test_runtime_promotion_rejected(self):
        self.doc["rows"][0]["runtime_service_state"] = "ACTIVE"

        with self.assertRaisesRegex(
            ValueError, "ROLE_SCOPE"
        ):
            self.review()

    def test_authority_promotion_rejected(self):
        self.doc["operational_authority"] = True

        with self.assertRaisesRegex(
            ValueError, "BOUNDARY"
        ):
            self.review()

    def test_common_database_contradiction_rejected(self):
        row = dict(
            self.doc["rows"][3]["installed_packages"][0]
        )
        row["version"] = "different"

        self.doc["rows"][0]["installed_packages"].append(row)

        with self.assertRaisesRegex(
            ValueError, "COMMON_DATABASE_CONTRADICTION"
        ):
            self.review()


if __name__ == "__main__":
    unittest.main()
