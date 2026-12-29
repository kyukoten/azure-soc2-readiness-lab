"""Unit tests for Azure SOC 2 Evidence Collector, Redaction, and Control Evaluation."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts import collect_azure_soc2_evidence as collector


class TestAzureSOC2Collector(unittest.TestCase):
    def test_redaction_scrubs_uuids_and_emails(self) -> None:
        raw = {
            "scope": "/subscriptions/a1b2c3d4-e5f6-7890-abcd-ef1234567890/resourceGroups/rg-lab",
            "caller": "aditya.admin@nituk.ac.in",
        }
        redacted = collector.redact_obj(raw)
        self.assertIn("00000000-0000-0000-0000-000000000000", redacted["scope"])
        self.assertNotIn("a1b2c3d4", redacted["scope"])
        self.assertEqual(redacted["caller"], "aditya.admin@contoso-redacted.onmicrosoft.com")

    def test_clean_mock_environment_passes_all_5_controls(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        results = collector.evaluate_controls(evidence)
        self.assertEqual(len(results), 5)
        for res in results:
            self.assertEqual(res.status, "PASS", f"Expected PASS for {res.pbc_ref}, got {res.status}: {res.finding}")

    def test_iam01_flags_disabled_security_defaults(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        evidence["security_defaults"]["isEnabled"] = False
        by_ref = {r.pbc_ref: r for r in collector.evaluate_controls(evidence)}
        self.assertEqual(by_ref["PBC-IAM-01"].status, "EXCEPTION")

    def test_iam02_flags_excessive_owners_and_missing_reader(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        evidence["rbac_subscription_owners"] = [{"principalName": f"u{i}"} for i in range(4)]
        evidence["rbac_resource_group"] = []
        by_ref = {r.pbc_ref: r for r in collector.evaluate_controls(evidence)}
        self.assertEqual(by_ref["PBC-IAM-02"].status, "EXCEPTION")
        self.assertIn("Excessive Subscription Owners", by_ref["PBC-IAM-02"].finding)

    def test_dat01_catches_public_blob_and_shared_key_exposure(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        evidence["storage_account"]["allowBlobPublicAccess"] = True
        evidence["storage_account"]["allowSharedKeyAccess"] = True
        evidence["storage_account"]["minimumTlsVersion"] = "TLS1_0"
        by_ref = {r.pbc_ref: r for r in collector.evaluate_controls(evidence)}
        self.assertEqual(by_ref["PBC-DAT-01"].status, "EXCEPTION")
        self.assertIn("Anonymous blob public access", by_ref["PBC-DAT-01"].finding)
        self.assertIn("Shared Key", by_ref["PBC-DAT-01"].finding)
        self.assertIn("TLS1_0", by_ref["PBC-DAT-01"].finding)

    def test_log01_catches_missing_diagnostic_export_or_category(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        evidence["activity_log_diagnostic_settings"] = {"value": []}
        by_ref = {r.pbc_ref: r for r in collector.evaluate_controls(evidence)}
        self.assertEqual(by_ref["PBC-LOG-01"].status, "EXCEPTION")
        self.assertIn("90-day retention", by_ref["PBC-LOG-01"].finding)

        # Missing Policy category
        evidence2 = copy.deepcopy(collector.generate_mock_azure_evidence())
        evidence2["activity_log_diagnostic_settings"]["value"][0]["logs"] = [
            {"category": "Administrative", "enabled": True},
            {"category": "Security", "enabled": True},
        ]
        by_ref2 = {r.pbc_ref: r for r in collector.evaluate_controls(evidence2)}
        self.assertEqual(by_ref2["PBC-LOG-01"].status, "EXCEPTION")
        self.assertIn("Policy", by_ref2["PBC-LOG-01"].finding)

    def test_gov01_catches_noncompliant_policy_state(self) -> None:
        evidence = collector.generate_mock_azure_evidence()
        evidence["policy_states"][0]["complianceState"] = "NonCompliant"
        by_ref = {r.pbc_ref: r for r in collector.evaluate_controls(evidence)}
        self.assertEqual(by_ref["PBC-GOV-01"].status, "EXCEPTION")

    def test_end_to_end_mock_cli_writes_redacted_files_and_sha256_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exports_dir = Path(tmp) / "cli-exports"
            rc = collector.main(["--mock", "--exports-dir", str(exports_dir)])
            self.assertEqual(rc, 0)

            summary_file = exports_dir / "verification_summary.json"
            self.assertTrue(summary_file.exists())
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertEqual(len(summary["controls"]), 5)

            for ctrl in summary["controls"]:
                self.assertEqual(len(ctrl["sha256_ipe_hash"]), 64)
                artifact_path = exports_dir / ctrl["evidence_file"]
                self.assertTrue(artifact_path.exists())
                content = artifact_path.read_text(encoding="utf-8")
                self.assertNotIn("11111111-2222-3333-4444-555555555555", content)


if __name__ == "__main__":
    unittest.main()
