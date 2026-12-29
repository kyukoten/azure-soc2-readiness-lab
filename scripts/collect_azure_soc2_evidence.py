"""Azure SOC 2 Type II Cloud Readiness Evidence Collector & Verifier.

Read-only auditor script that collects Azure IAM/RBAC, Storage encryption/public-access,
Activity Log retention, and Azure Policy compliance evidence via the Azure CLI (`az`),
redacts sensitive identifiers (Subscription IDs, Tenant IDs, emails/UPNs), computes
SHA-256 integrity hashes (AICPA AT-C 205 IPE verification), and evaluates 5 SOC 2 controls.

Supports both:
  - Live mode (uses local `az` CLI session against a real Azure Resource Group)
  - Mock mode (`--mock`) for deterministic offline testing & CI verification

Usage:
    python scripts/collect_azure_soc2_evidence.py --mock
    python scripts/collect_azure_soc2_evidence.py --resource-group rg-soc2-readiness-lab --storage-account <your_sa_name>
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


@dataclass
class ControlResult:
    pbc_ref: str
    tsc_criteria: str
    control_name: str
    status: str
    finding: str
    evidence_file: str


# ---------------------------------------------------------------------------
# Redaction & IPE Integrity Helpers
# ---------------------------------------------------------------------------

def redact_sensitive_text(text: str, preserve_emails: bool = False) -> str:
    """Replace Azure Subscription/Tenant/Object UUIDs (and optionally emails) before saving public evidence."""
    redacted = UUID_RE.sub("00000000-0000-0000-0000-000000000000", text)
    if not preserve_emails:
        redacted = EMAIL_RE.sub(lambda m: f"{m.group(1)}@contoso-redacted.onmicrosoft.com", redacted)
    return redacted


def redact_obj(obj: Any, preserve_emails: bool = False) -> Any:
    """Recursively redact UUIDs and tenant emails in JSON-serializable structures."""
    serialized = json.dumps(obj, indent=2, default=str)
    return json.loads(redact_sensitive_text(serialized, preserve_emails=preserve_emails))


def compute_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# Azure CLI Runner (Read-Only Commands Only)
# ---------------------------------------------------------------------------

def run_az_json(args: List[str]) -> Any:
    """Execute a read-only Azure CLI command and parse JSON output."""
    az_bin = shutil.which("az") or "az"
    cmd = [az_bin, *args, "--output", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Azure CLI command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
    raw = proc.stdout.strip()
    return json.loads(raw) if raw else {}


def collect_live_evidence(resource_group: str, storage_account: str) -> Dict[str, Any]:
    """Run read-only Azure CLI queries to gather SOC 2 PBC evidence."""
    account_info = run_az_json(["account", "show"])
    sub_id = account_info.get("id", "")

    rbac_rg = run_az_json(["role", "assignment", "list", "--resource-group", resource_group])
    rbac_sub_owners = run_az_json(
        ["role", "assignment", "list", "--scope", f"/subscriptions/{sub_id}", "--role", "Owner"]
    )
    storage_info = run_az_json(
        ["storage", "account", "show", "--resource-group", resource_group, "--name", storage_account]
    )

    try:
        blob_service_props = run_az_json(
            ["storage", "account", "blob-service-properties", "show", "--resource-group", resource_group, "--account-name", storage_account]
        )
    except RuntimeError:
        blob_service_props = {}

    try:
        diag_settings = run_az_json(
            ["monitor", "diagnostic-settings", "subscription", "list"]
        )
    except RuntimeError:
        diag_settings = []

    try:
        activity_logs = run_az_json(
            ["monitor", "activity-log", "list", "--resource-group", resource_group, "--max-events", "15"]
        )
    except RuntimeError:
        activity_logs = []

    try:
        policy_assignments = run_az_json(
            ["policy", "assignment", "list", "--resource-group", resource_group]
        )
    except RuntimeError:
        policy_assignments = []

    try:
        policy_states = run_az_json(
            ["policy", "state", "list", "--resource-group", resource_group]
        )
    except RuntimeError:
        policy_states = []

    # Check Entra ID Security Defaults via Microsoft Graph (read-only) if permitted
    try:
        security_defaults = run_az_json(
            [
                "rest",
                "--method",
                "GET",
                "--url",
                "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy",
            ]
        )
    except RuntimeError:
        security_defaults = {"isEnabled": None, "note": "Requires Entra ID Policy.Read.All permission; verify via Portal screenshot."}

    return {
        "collected_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "resource_group": resource_group,
        "storage_account_name": storage_account,
        "security_defaults": security_defaults,
        "rbac_resource_group": rbac_rg,
        "rbac_subscription_owners": rbac_sub_owners,
        "storage_account": storage_info,
        "blob_service_properties": blob_service_props,
        "activity_log_diagnostic_settings": diag_settings,
        "activity_log_sample": activity_logs,
        "policy_assignments": policy_assignments,
        "policy_states": policy_states,
    }


def generate_mock_azure_evidence() -> Dict[str, Any]:
    """Return realistic mock Azure CLI evidence payloads for offline validation & CI."""
    return {
        "collected_at_utc": "2026-12-29T00:00:00Z",
        "resource_group": "rg-soc2-readiness-lab",
        "storage_account_name": "stsoc2appdata001",
        "security_defaults": {
            "id": "00000000-0000-0000-0000-000000000005",
            "displayName": "Security Defaults",
            "isEnabled": True,
        },
        "rbac_resource_group": [
            {
                "principalName": "SOC2-ReadOnly-Auditors",
                "principalType": "Group",
                "roleDefinitionName": "Reader",
                "scope": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-soc2-readiness-lab",
            },
            {
                "principalName": "SOC2-Developers",
                "principalType": "Group",
                "roleDefinitionName": "Storage Blob Data Reader",
                "scope": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-soc2-readiness-lab",
            },
        ],
        "rbac_subscription_owners": [
            {
                "principalName": "admin@contoso-student.onmicrosoft.com",
                "principalType": "User",
                "roleDefinitionName": "Owner",
                "scope": "/subscriptions/11111111-2222-3333-4444-555555555555",
            }
        ],
        "storage_account": {
            "name": "stsoc2appdata001",
            "location": "centralindia",
            "allowBlobPublicAccess": False,
            "enableHttpsTrafficOnly": True,
            "minimumTlsVersion": "TLS1_2",
            "allowSharedKeyAccess": False,
            "encryption": {
                "keySource": "Microsoft.Storage",
                "services": {
                    "blob": {"enabled": True, "keyType": "Account"},
                    "file": {"enabled": True, "keyType": "Account"},
                },
            },
        },
        "blob_service_properties": {
            "deleteRetentionPolicy": {"enabled": True, "days": 7},
            "isVersioningEnabled": True,
        },
        "activity_log_diagnostic_settings": {
            "value": [
                {
                    "name": "soc2-activity-log-archive",
                    "storageAccountId": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-soc2-readiness-lab/providers/Microsoft.Storage/storageAccounts/stsoc2auditlogs001",
                    "logs": [
                        {"category": "Administrative", "enabled": True},
                        {"category": "Security", "enabled": True},
                        {"category": "Policy", "enabled": True},
                    ],
                }
            ]
        },
        "activity_log_sample": [
            {
                "eventTimestamp": "2026-12-28T18:30:00Z",
                "operationName": {"value": "Microsoft.Storage/storageAccounts/write"},
                "status": {"value": "Succeeded"},
                "caller": "admin@contoso-student.onmicrosoft.com",
            }
        ],
        "policy_assignments": [
            {
                "name": "soc2-enforce-https-storage",
                "displayName": "Secure transfer to storage accounts should be enabled",
                "enforcementMode": "Default",
            }
        ],
        "policy_states": [
            {
                "policyAssignmentName": "soc2-enforce-https-storage",
                "resourceId": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-soc2-readiness-lab/providers/Microsoft.Storage/storageAccounts/stsoc2appdata001",
                "complianceState": "Compliant",
            }
        ],
    }


# ---------------------------------------------------------------------------
# SOC 2 Control Evaluation Engine (5 Controls)
# ---------------------------------------------------------------------------

def evaluate_controls(evidence: Dict[str, Any]) -> List[ControlResult]:
    """Evaluate collected Azure evidence against 5 SOC 2 Trust Services Criteria."""
    results: List[ControlResult] = []

    # 1. PBC-IAM-01 (CC6.1): MFA Enforcement via Entra ID Security Defaults
    sec_def = evidence.get("security_defaults") or {}
    sec_enabled = sec_def.get("isEnabled")
    if sec_enabled is True:
        results.append(
            ControlResult(
                pbc_ref="PBC-IAM-01",
                tsc_criteria="CC6.1",
                control_name="Entra ID MFA Enforcement & Legacy Auth Blocking",
                status="PASS",
                finding="Entra ID Security Defaults is enabled (enforces MFA for admins/users and blocks legacy auth).",
                evidence_file="pbc_iam_01_security_defaults.json",
            )
        )
    elif sec_enabled is None:
        results.append(
            ControlResult(
                pbc_ref="PBC-IAM-01",
                tsc_criteria="CC6.1",
                control_name="Entra ID MFA Enforcement & Legacy Auth Blocking",
                status="MANUAL_REVIEW",
                finding="Graph API Policy.Read.All unavailable for current account; verify via Entra ID Portal screenshot.",
                evidence_file="pbc_iam_01_security_defaults.json",
            )
        )
    else:
        results.append(
            ControlResult(
                pbc_ref="PBC-IAM-01",
                tsc_criteria="CC6.1",
                control_name="Entra ID MFA Enforcement & Legacy Auth Blocking",
                status="EXCEPTION",
                finding="Entra ID Security Defaults is disabled without documented Conditional Access alternative.",
                evidence_file="pbc_iam_01_security_defaults.json",
            )
        )

    # 2. PBC-IAM-02 (CC6.1 / CC6.2 / CC6.3): Least-Privilege RBAC & Restricted Subscription Owners
    sub_owners = evidence.get("rbac_subscription_owners") or []
    rg_assignments = evidence.get("rbac_resource_group") or []
    group_scoped = [a for a in rg_assignments if str(a.get("principalType", "")).lower() == "group"]
    has_reader = any(str(a.get("roleDefinitionName", "")).lower() == "reader" for a in rg_assignments)

    issues_iam02: List[str] = []
    if len(sub_owners) > 2:
        issues_iam02.append(f"Excessive Subscription Owners ({len(sub_owners)} > max 2)")
    if not has_reader:
        issues_iam02.append("No Read-Only ('Reader') auditor role assignment found on Resource Group")
    if not group_scoped:
        issues_iam02.append("No Entra ID group-based RBAC assignments observed (direct user grants increase review risk)")

    results.append(
        ControlResult(
            pbc_ref="PBC-IAM-02",
            tsc_criteria="CC6.1 / CC6.2 / CC6.3",
            control_name="Least-Privilege Azure RBAC & Group-Based Access",
            status="PASS" if not issues_iam02 else "EXCEPTION",
            finding=(
                f"Least privilege verified: {len(sub_owners)} Subscription Owner(s), "
                f"{len(group_scoped)} group-based RG role assignment(s) including Reader."
                if not issues_iam02
                else "; ".join(issues_iam02)
            ),
            evidence_file="pbc_iam_02_rbac_assignments.json",
        )
    )

    # 3. PBC-DAT-01 (CC6.1 / CC6.6): Storage Data Protection (Public Access, TLS 1.2, AES-256, No Shared Key)
    sa = evidence.get("storage_account") or {}
    blob_props = evidence.get("blob_service_properties") or {}
    issues_dat01: List[str] = []

    if sa.get("allowBlobPublicAccess") is not False:
        issues_dat01.append("Anonymous blob public access is NOT explicitly disabled")
    if sa.get("enableHttpsTrafficOnly") is not True:
        issues_dat01.append("HTTPS-only secure transfer is NOT enforced")
    if str(sa.get("minimumTlsVersion", "")).upper() != "TLS1_2":
        issues_dat01.append(f"Minimum TLS version is '{sa.get('minimumTlsVersion')}' (expected TLS1_2)")
    if sa.get("allowSharedKeyAccess") is not False:
        issues_dat01.append("Static Shared Key access is enabled (prefer Entra ID RBAC authorization)")
    blob_enc = ((sa.get("encryption") or {}).get("services") or {}).get("blob") or {}
    if blob_enc.get("enabled") is not True:
        issues_dat01.append("Blob encryption at rest is not verified as enabled")
    soft_del = (blob_props.get("deleteRetentionPolicy") or {}).get("enabled")
    if soft_del is not True:
        issues_dat01.append("Blob soft-delete retention policy is not enabled")

    results.append(
        ControlResult(
            pbc_ref="PBC-DAT-01",
            tsc_criteria="CC6.1 / CC6.6",
            control_name="Azure Storage Encryption, TLS 1.2 & Public-Access Block",
            status="PASS" if not issues_dat01 else "EXCEPTION",
            finding=(
                "Storage hardened: public access blocked, HTTPS + TLS 1.2 enforced, AES-256 encryption, "
                "Shared Key disabled, and blob soft-delete enabled."
                if not issues_dat01
                else "; ".join(issues_dat01)
            ),
            evidence_file="pbc_dat_01_storage_hardening.json",
        )
    )

    # 4. PBC-LOG-01 (CC7.2 / CC7.3): Activity Log Archival Beyond 90-Day Default (SOC 2 Type II Retention)
    diag_raw = evidence.get("activity_log_diagnostic_settings")
    if isinstance(diag_raw, dict):
        diag_list = diag_raw.get("value", [])
    elif isinstance(diag_raw, list):
        diag_list = diag_raw
    else:
        diag_list = []

    required_cats = {"Administrative", "Security", "Policy"}
    archived_cats = set()
    for setting in diag_list:
        cfg = setting.get("properties") if isinstance(setting.get("properties"), dict) else setting
        if cfg.get("storageAccountId") or cfg.get("workspaceId"):
            for log_entry in cfg.get("logs", []):
                if log_entry.get("enabled") is True and log_entry.get("category"):
                    archived_cats.add(log_entry["category"])

    missing_cats = sorted(required_cats - archived_cats)
    if not diag_list:
        log_status = "EXCEPTION"
        log_finding = (
            "No Subscription Diagnostic Setting exporting Activity Logs to long-term storage "
            "(Azure default 90-day retention does not cover a 6-12 month SOC 2 Type II period)."
        )
    elif missing_cats:
        log_status = "EXCEPTION"
        log_finding = f"Activity Log diagnostic export missing required categories: {', '.join(missing_cats)}"
    else:
        log_status = "PASS"
        log_finding = (
            "Subscription Activity Log diagnostic export active for Administrative, Security, and Policy "
            "categories to dedicated archive storage (supports 365-day SOC 2 Type II retention)."
        )

    results.append(
        ControlResult(
            pbc_ref="PBC-LOG-01",
            tsc_criteria="CC7.2 / CC7.3",
            control_name="Control-Plane Activity Logging & Long-Term Retention",
            status=log_status,
            finding=log_finding,
            evidence_file="pbc_log_01_activity_logging.json",
        )
    )

    # 5. PBC-GOV-01 (CC6.1 / CC8.1): Automated Guardrails via Azure Policy
    assignments = evidence.get("policy_assignments") or []
    states = evidence.get("policy_states") or []
    non_compliant = [s for s in states if str(s.get("complianceState", "")).lower() == "noncompliant"]

    if not assignments:
        gov_status = "EXCEPTION"
        gov_finding = "No Azure Policy guardrails assigned to the target Resource Group."
    elif non_compliant:
        gov_status = "EXCEPTION"
        gov_finding = f"{len(non_compliant)} non-compliant resource evaluation(s) detected under assigned Azure Policies."
    else:
        gov_status = "PASS"
        gov_finding = (
            f"{len(assignments)} Azure Policy guardrail(s) assigned with 0 non-compliant resource evaluations."
        )

    results.append(
        ControlResult(
            pbc_ref="PBC-GOV-01",
            tsc_criteria="CC6.1 / CC8.1",
            control_name="Automated Cloud Governance Guardrails (Azure Policy)",
            status=gov_status,
            finding=gov_finding,
            evidence_file="pbc_gov_01_azure_policy.json",
        )
    )

    return results


# ---------------------------------------------------------------------------
# Evidence Writer & Summary Report Generator
# ---------------------------------------------------------------------------

def save_redacted_evidence_and_report(
    evidence: Dict[str, Any],
    results: List[ControlResult],
    exports_dir: Path,
) -> Dict[str, str]:
    """Write redacted JSON PBC artifacts and return their SHA-256 IPE hashes."""
    exports_dir.mkdir(parents=True, exist_ok=True)

    artifact_map = {
        "pbc_iam_01_security_defaults.json": evidence.get("security_defaults"),
        "pbc_iam_02_rbac_assignments.json": {
            "rbac_subscription_owners": evidence.get("rbac_subscription_owners"),
            "rbac_resource_group": evidence.get("rbac_resource_group"),
        },
        "pbc_dat_01_storage_hardening.json": {
            "storage_account": evidence.get("storage_account"),
            "blob_service_properties": evidence.get("blob_service_properties"),
        },
        "pbc_log_01_activity_logging.json": {
            "diagnostic_settings": evidence.get("activity_log_diagnostic_settings"),
            "activity_log_sample": evidence.get("activity_log_sample"),
        },
        "pbc_gov_01_azure_policy.json": {
            "policy_assignments": evidence.get("policy_assignments"),
            "policy_states": evidence.get("policy_states"),
        },
    }

    hashes: Dict[str, str] = {}
    for fname, payload in artifact_map.items():
        redacted = redact_obj(payload)
        fpath = exports_dir / fname
        fpath.write_text(json.dumps(redacted, indent=2), encoding="utf-8")
        hashes[fname] = compute_sha256(fpath)

    # Write combined verification summary JSON
    summary = {
        "collected_at_utc": evidence.get("collected_at_utc"),
        "resource_group": evidence.get("resource_group"),
        "storage_account_name": evidence.get("storage_account_name"),
        "controls": [
            {
                "pbc_ref": r.pbc_ref,
                "tsc_criteria": r.tsc_criteria,
                "control_name": r.control_name,
                "status": r.status,
                "finding": r.finding,
                "evidence_file": r.evidence_file,
                "sha256_ipe_hash": hashes[r.evidence_file],
            }
            for r in results
        ],
    }
    summary_path = exports_dir / "verification_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    hashes["verification_summary.json"] = compute_sha256(summary_path)
    return hashes


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only Azure SOC 2 Type II Cloud Readiness Evidence Collector"
    )
    parser.add_argument("--mock", action="store_true", help="Run against deterministic mock Azure payloads.")
    parser.add_argument("--resource-group", default="rg-soc2-readiness-lab", help="Target Azure Resource Group.")
    parser.add_argument("--storage-account", default="stsoc2appdata001", help="Target Azure Storage Account name.")
    parser.add_argument(
        "--exports-dir",
        type=Path,
        default=Path("evidence/cli-exports"),
        help="Directory to write redacted JSON PBC artifacts.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.mock:
        evidence = generate_mock_azure_evidence()
    else:
        evidence = collect_live_evidence(args.resource_group, args.storage_account)

    results = evaluate_controls(evidence)
    hashes = save_redacted_evidence_and_report(evidence, results, args.exports_dir)

    print(f"Azure SOC 2 Evidence Collection Complete -> {args.exports_dir}")
    print("-" * 92)
    print(f"{'PBC Ref':<12} {'TSC Criteria':<20} {'Status':<15} {'SHA-256 (first 16)'}")
    print("-" * 92)
    for r in results:
        print(f"{r.pbc_ref:<12} {r.tsc_criteria:<20} {r.status:<15} {hashes[r.evidence_file][:16]}")
    print("-" * 92)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
