# SOC 2 Type II — Microsoft Azure Cloud Readiness Evidence Pack

| Engagement Metadata | Details |
| :--- | :--- |
| **Environment Audited** | Microsoft Azure (`rg-soc2-readiness-lab`; RG metadata: `centralindia`, Storage resources: `austriaeast` per Azure for Students regional policy) |
| **Framework & Criteria** | AICPA Trust Services Criteria (Security: `CC6.1`, `CC6.2`, `CC6.3`, `CC6.6`, `CC7.2`, `CC7.3`, `CC8.1`) |
| **Audit Evidence Standard** | AICPA AT-C Section 205 (IPE Completeness & Accuracy via SHA-256 Hashing + Timestamped Portal Exports) |
| **Prepared By** | Aditya Kuniyal |
| **Assessment Date** | `2026-12-29` |
| **Environment Cost** | `$0.00` (Azure for Students Free Services + Zero-Spend Budget Guardrail) |

---

## 1. Executive Readiness Summary

This Evidence Pack documents the design, implementation, and automated verification of five foundational **SOC 2 Security IT General Controls (ITGCs)** in Microsoft Azure. Each Provided-By-Client (**PBC**) artifact combines:
1. A **point-in-time Azure Portal screenshot** showing the system clock, service header, and redacted Subscription/Tenant IDs.
2. A **redacted, read-only Azure CLI JSON export** generated via `scripts/collect_azure_soc2_evidence.py` and sealed with a **SHA-256 IPE digest**.

| PBC Ref | AICPA TSC | Control Domain | Control Design Summary | Verification Result |
| :--- | :--- | :--- | :--- | :---: |
| **PBC-IAM-01** | `CC6.1` | Logical Access — Authentication | Entra ID Security Defaults enabled (enforces MFA for all admins/users and blocks legacy authentication protocols). | **PASS** |
| **PBC-IAM-02** | `CC6.1 / CC6.2 / CC6.3` | Logical Access — Least Privilege | Subscription `Owner` restricted to `<= 2` accounts; Resource Group access granted via Entra ID Security Groups (`Reader`, `Storage Blob Data Reader`). | **PASS** |
| **PBC-DAT-01** | `CC6.1 / CC6.6` | Data Protection & Encryption | Storage Account blocks anonymous blob access, enforces HTTPS + TLS 1.2, disables static Shared Keys, uses AES-256 encryption at rest, and enables 7-day soft delete. | **PASS** |
| **PBC-LOG-01** | `CC7.2 / CC7.3` | Audit Logging & Monitoring | Subscription Activity Log Diagnostic Setting exports `Administrative`, `Security`, and `Policy` events to dedicated archive storage with 365-day lifecycle retention. | **PASS** |
| **PBC-GOV-01** | `CC6.1 / CC8.1` | Automated Governance | Built-in Azure Policy (`Secure transfer to storage accounts should be enabled`) assigned at Resource Group scope with `100%` compliant state. | **PASS** |

---

## 2. Detailed PBC Control Testing & Evidence Walkthrough

### PBC-IAM-01 — Entra ID MFA Enforcement & Legacy Auth Blocking (`CC6.1`)
* **Control Objective:** Require Multi-Factor Authentication (MFA) for all administrative and standard user logins and block legacy protocols (IMAP/POP/Basic Auth) that bypass MFA.
* **Azure Implementation Note:** On **Entra ID Free**, **Security Defaults** provides baseline MFA enforcement at `$0.00`. In enterprise **Entra ID P1/P2** environments, organizations replace Security Defaults with granular **Conditional Access** policies (e.g., phishing-resistant MFA for Global Admins + named-location restrictions).
* **Evidence Artifacts:**
  * Screenshot: `evidence/screenshots/PBC-IAM-01_security_defaults.png`
  * CLI Export: `evidence/cli-exports/pbc_iam_01_security_defaults.json`
* **Auditor Inquiry / Walkthrough Note:** Confirm no "break-glass" emergency account lacks hardware/FIDO2 MFA or documented quarterly access review.

### PBC-IAM-02 — Least-Privilege Azure RBAC & Group-Based Provisioning (`CC6.1`, `CC6.2`, `CC6.3`)
* **Control Objective:** Restrict privileged access (`Owner` / `Contributor`) to authorized personnel using role-based security groups scoped to the minimum required Resource Group rather than the entire Subscription.
* **Azure Implementation:**
  * `SOC2-ReadOnly-Auditors` (Entra ID Group) → assigned **`Reader`** on `rg-soc2-readiness-lab` (cannot modify resources or execute `listKeys`).
  * `SOC2-Developers` (Entra ID Group) → assigned **`Storage Blob Data Reader`** on `rg-soc2-readiness-lab`.
  * Reference custom least-privilege role definition included in `policies/soc2_readonly_auditor_role.json` explicitly denying `Microsoft.Storage/storageAccounts/listKeys/action`.
* **Evidence Artifacts:**
  * Screenshot: `evidence/screenshots/PBC-IAM-02_rbac_assignments.png`
  * CLI Export: `evidence/cli-exports/pbc_iam_02_rbac_assignments.json`

### PBC-DAT-01 — Storage Encryption, TLS 1.2 & Anonymous Public-Access Block (`CC6.1`, `CC6.6`)
* **Control Objective:** Protect customer/application data in transit and at rest and prevent accidental public data exposure.
* **Verified Configuration Flags:**
  * `allowBlobPublicAccess = false` (blocks container-level public exposure)
  * `enableHttpsTrafficOnly = true` & `minimumTlsVersion = TLS1_2` (enforces encrypted transport)
  * `allowSharedKeyAccess = false` (eliminates static storage account keys in favor of auditable Entra ID RBAC tokens)
  * `encryption.keySource = Microsoft.Storage` (AES-256 encryption at rest) + Blob Soft Delete (7 days) & Versioning enabled.
* **Evidence Artifacts:**
  * Screenshot: `evidence/screenshots/PBC-DAT-01_storage_configuration.png`
  * CLI Export: `evidence/cli-exports/pbc_dat_01_storage_hardening.json`

### PBC-LOG-01 — Control-Plane Activity Logging & 365-Day Retention (`CC7.2`, `CC7.3`)
* **Control Objective:** Capture immutable management-plane events (RBAC grants, policy edits, resource modifications) for the entire SOC 2 Type II review window.
* **Key SOC 2 Audit Nuance:** Native Azure Activity Logs expire after **90 days**, which fails a standard **6-to-12-month SOC 2 Type II** audit period. Configuring a **Subscription Diagnostic Setting** to export `Administrative`, `Security`, and `Policy` logs to a dedicated archive storage account (`stsoc2auditlogs...`) with a **365-day lifecycle management rule** closes this retention gap at near-zero cost.
* **Evidence Artifacts:**
  * Screenshot: `evidence/screenshots/PBC-LOG-01_activity_log_diagnostics.png`
  * CLI Export: `evidence/cli-exports/pbc_log_01_activity_logging.json`

### PBC-GOV-01 — Preventive/Detective Cloud Guardrails via Azure Policy (`CC6.1`, `CC8.1`)
* **Control Objective:** Continuously monitor resource configurations against security baselines to detect configuration drift between point-in-time audits.
* **Azure Implementation:** Assigned built-in policy **`Secure transfer to storage accounts should be enabled`** at `rg-soc2-readiness-lab` scope (custom multi-condition reference policy in `policies/soc2_storage_guardrail_policy.json`).
* **Evidence Artifacts:**
  * Screenshot: `evidence/screenshots/PBC-GOV-01_azure_policy_compliance.png`
  * CLI Export: `evidence/cli-exports/pbc_gov_01_azure_policy.json`

---

## 3. AT-C 205 IPE Verification & Sanitization Attestation

All JSON evidence artifacts stored in `evidence/cli-exports/` were collected via read-only Azure CLI queries, automatically scrubbed of Subscription/Tenant/Object UUIDs and personal tenant email domains, and hashed with SHA-256 inside `evidence/cli-exports/verification_summary.json`. All lab resources (`rg-soc2-readiness-lab` and diagnostic settings) were torn down immediately post-collection to maintain `$0.00` spend.
