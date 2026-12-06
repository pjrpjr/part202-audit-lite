"""Standalone unit tests for part202-audit-lite (zero access to parent repository required)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import part202_audit  # noqa: E402


class TestPart202AuditLiteStandalone(unittest.TestCase):
    def test_zero_sovereign_core_dependency(self) -> None:
        self.assertNotIn("sovereign_core", sys.modules)
        source = (HERE / "part202_audit.py").read_text(encoding="utf-8")
        self.assertNotIn("sovereign_core", source)

    def test_regulatory_thresholds_and_non_exemptions(self) -> None:
        thr = part202_audit.PART202_BULK_THRESHOLDS
        self.assertEqual(thr["personal_identifiers_12m"], 100_000)
        self.assertEqual(thr["personal_health_data_12m"], 10_000)
        self.assertEqual(thr["personal_financial_data_12m"], 10_000)
        self.assertEqual(thr["precise_geolocation_devices_12m"], 1_000)

        ne = part202_audit.PART202_NON_EXEMPTIONS
        self.assertFalse(ne["hashing_exempt"])
        self.assertFalse(ne["anonymization_exempt"])
        self.assertFalse(ne["encryption_exempt"])
        self.assertFalse(ne["consent_exempt"])

    def test_offline_sample_ads_txt_direct_and_reseller_detection(self) -> None:
        sample_ads = HERE / "examples" / "sample_ads.txt"
        sample_sellers = HERE / "examples" / "sample_sellers_applovin.json"
        self.assertTrue(sample_ads.is_file())
        self.assertTrue(sample_sellers.is_file())

        reg = part202_audit.build_default_registry()
        res = part202_audit.run_offline_fixture_audit(
            sample_ads,
            sellers_fixtures=[f"applovin.com={sample_sellers}"],
            registry=reg,
        )
        rep = res["report"]
        md = res["markdown"]

        self.assertEqual(rep["domain"], "example-health-media.test")
        self.assertEqual(rep["review_tier"], "PRIORITY_COUNSEL_REVIEW")
        self.assertTrue(rep["objective_wording_verified"])

        ads = rep["ads_txt"]
        self.assertEqual(ads["total_records"], 12)
        self.assertEqual(ads["direct_reference_hits_count"], 2)   # mintegral.com, tiktok.com
        self.assertEqual(ads["reseller_reference_hits_count"], 2)  # pangle-global.com, yandex.ru

        hit_domains = {h["exchange_domain"]: h["relationship"] for h in ads["registry_hits"]}
        self.assertEqual(hit_domains["mintegral.com"], "DIRECT")
        self.assertEqual(hit_domains["tiktok.com"], "DIRECT")
        self.assertEqual(hit_domains["pangle-global.com"], "RESELLER")
        self.assertEqual(hit_domains["yandex.ru"], "RESELLER")

        sellers = rep["sellers_json"]
        self.assertEqual(sellers["ssps_checked"], 1)
        self.assertEqual(sellers["total_reference_entity_seats"], 2)  # Mintegral + Bigo
        ssp_row = sellers["results"][0]
        self.assertEqual(ssp_row["ssp_domain"], "applovin.com")
        self.assertEqual(len(ssp_row["publisher_seat_matches"]), 1)
        self.assertEqual(ssp_row["confidential_count"], 1)

        ok_md, bad_md = part202_audit.validate_objective_wording(md)
        self.assertTrue(ok_md, f"Unexpected accusatory wording: {bad_md}")
        self.assertIn("100,000", md)
        self.assertIn("10,000", md)
        self.assertIn("1,000", md)

    def test_anti_defamation_guardrail_catches_accusatory_words(self) -> None:
        ok, hits = part202_audit.validate_objective_wording(
            "This vendor is guilty of illegal spyware activity."
        )
        self.assertFalse(ok)
        self.assertGreaterEqual(len(hits), 3)

    def test_external_registry_kharon_sayari_ingestion(self) -> None:
        reg = part202_audit.build_default_registry()
        imported = reg.load_external_json(
            {
                "provider": "kharon_custom_test",
                "records": [
                    {
                        "name": "Example Covered Exchange Ltd.",
                        "domains": ["custom-exchange.example"],
                        "country_code": "CN",
                        "source_citation": "Public corporate ownership filing",
                    }
                ],
            }
        )
        self.assertEqual(imported, 1)
        match = reg.match_domain("rtb.custom-exchange.example")
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match["jurisdiction"], "CN")
        self.assertTrue(match["country_of_concern"])

    def test_cli_subprocess_offline_fixture_in_isolated_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="part202_cli_test_") as td:
            out_dir = Path(td) / "out"
            env = {"PATH": subprocess.os.environ.get("PATH", ""), "PYTHONPATH": ""}

            proc = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(HERE / "part202_audit.py"),
                    "--offline-fixture",
                    str(HERE / "examples" / "sample_ads.txt"),
                    "--sellers-fixture",
                    f"applovin.com={HERE / 'examples' / 'sample_sellers_applovin.json'}",
                    "--json",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=td,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "part202.audit_lite.v1")
            self.assertEqual(payload["ads_txt"]["direct_reference_hits_count"], 2)
            self.assertEqual(payload["ads_txt"]["reseller_reference_hits_count"], 2)
            self.assertEqual(payload["sellers_json"]["total_reference_entity_seats"], 2)
            self.assertTrue((out_dir / "audit_report.json").is_file())
            self.assertTrue((out_dir / "audit_report.md").is_file())
            md_text = (out_dir / "audit_report.md").read_text(encoding="utf-8")
            ok_md, bad_md = part202_audit.validate_objective_wording(md_text)
            self.assertTrue(ok_md, f"Accusatory wording in written MD: {bad_md}")


if __name__ == "__main__":
    unittest.main()
