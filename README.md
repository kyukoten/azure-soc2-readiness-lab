# Microsoft Azure SOC 2 Type II Cloud Readiness Lab

![Azure SOC 2 Lab CI](https://github.com/kyukoten/azure-soc2-readiness-lab/actions/workflows/ci.yml/badge.svg)

A hands-on **Cloud ITGC & SOC 2 Security Readiness Lab** built on **Microsoft Azure**, pairing live cloud security controls (Entra ID MFA, least-privilege Azure RBAC, Storage encryption & Shared Key disablement, 365-day Activity Log archival, and Azure Policy guardrails) with a read-only Python evidence collector that automatically redacts tenant/subscription IDs and generates **AICPA AT-C Section 205 SHA-256 IPE hashes**.

---

## Controls Tested (AICPA Trust Services Criteria)

| PBC Ref | AICPA TSC | Control Area | Automated Verification Checks |
| :--- | :--- | :--- | :--- |
| **PBC-IAM-01** | `CC6.1` | Entra ID MFA & Legacy Auth | Verifies Entra ID Security Defaults enabled (free-tier baseline vs. Conditional Access on P1/P2). |
| **PBC-IAM-02** | `CC6.1 / CC6.2 / CC6.3` | Least-Privilege Azure RBAC | Verifies `<= 2` Subscription Owners and group-based Resource Group roles (`Reader`, `Storage Blob Data Reader`). |
| **PBC-DAT-01** | `CC6.1 / CC6.6` | Storage Encryption & Isolation | Verifies `allowBlobPublicAccess=false`, HTTPS-only, `TLS1_2`, AES-256 encryption, `allowSharedKeyAccess=false`, and soft-delete. |
| **PBC-LOG-01** | `CC7.2 / CC7.3` | Control-Plane Audit Logging | Verifies Subscription Diagnostic Setting exporting `Administrative`, `Security`, and `Policy` Activity Logs to archive storage (solves Azure's 90-day default retention gap for SOC 2 Type II). |
| **PBC-GOV-01** | `CC6.1 / CC8.1` | Automated Cloud Governance | Verifies Azure Policy assignment at Resource Group scope with zero `NonCompliant` resource evaluations. |

---

## Quickstart

```bash
# 1. Install test runner (collector script uses Python standard library only)
pip install -r requirements.txt

# 2. Run unit tests (8 tests covering redaction, all 5 controls, and SHA-256 IPE hashing)
pytest -v

# 3. Run offline mock verification
python scripts/collect_azure_soc2_evidence.py --mock

# 4. Run live read-only evidence collection against your Azure lab (requires `az login`)
python scripts/collect_azure_soc2_evidence.py \
  --resource-group rg-soc2-readiness-lab \
  --storage-account <your_storage_account_name>
```

---

## Repository Structure

```text
azure-soc2-readiness-lab/
├── .github/workflows/ci.yml              # GitHub Actions CI: pytest + mock collector smoke test
├── policies/
│   ├── soc2_storage_guardrail_policy.json # Custom Azure Policy definition (CC6.1 / CC6.6)
│   └── soc2_readonly_auditor_role.json    # Custom least-privilege RBAC auditor role (denies listKeys)
├── scripts/
│   └── collect_azure_soc2_evidence.py     # Read-only Azure CLI collector, redactor & SHA-256 IPE verifier
├── evidence/
│   ├── screenshots/                       # Redacted timestamped Azure Portal PBC screenshots
│   └── cli-exports/                       # Redacted JSON outputs + verification_summary.json
├── tests/test_azure_collector.py          # 8 unit & integration tests
├── SOC2_Azure_Readiness_Evidence_Pack.md  # 2-page auditor-ready SOC 2 Cloud Readiness Evidence Pack
├── pytest.ini
└── README.md
```
