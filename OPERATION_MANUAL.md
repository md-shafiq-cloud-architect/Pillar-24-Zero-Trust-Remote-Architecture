# Subject-24: Production Operation & Incident Runbook (`code_01` – `code_20`)

Step-by-step operational procedures, security enforcement gates, integration workflows, and emergency kill-switches.
> **Deep Architect X-Ray:** See [`README.md`](./README.md) for NIST architecture mappings, threat models, and interview Q&A.

## `code_01_verified_access_trust_provider.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 2, 3]`
- **Runbook & Controls:** Establishes OIDC Identity Trust Provider for AWS Verified Access before VPC packet routing. Blocks unauthenticated bypasses and insecure discovery endpoints. Connect: Call deploy_trust_provider() and bind ID to code_02. Kill-Switch: cleanup_resources().

## `code_02_verified_access_endpoint_pep.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Runbook & Controls:** Deploys per-session PEP chaining Verified Access Instance, Group (Cedar), and HTTPS Endpoint. Blocks 0.0.0.0 routing and unverified email sessions. Connect: Map Route53 CNAME to endpoint domain. Kill-Switch: cleanup_resources().

## `code_03_verified_permissions_policy_engine.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 5]`
- **Runbook & Controls:** Builds Amazon Verified Permissions STRICT Cedar Policy Store as dynamic PDP. Blocks vault reads without MFA or compliant device posture. Connect: Call evaluate_zero_trust_decision() in API authorizers. Kill-Switch: cleanup_resources().

## `code_04_vpc_lattice_microsegmentation.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 13]`
- **Runbook & Controls:** Configures VPC Lattice Service Network enforcing AWS_IAM auth and aws:PrincipalOrgID policy. Blocks anonymous east-west lateral movement. Connect: Associate ECS/EKS services with ServiceNetworkId. Kill-Switch: cleanup_resources().

## `code_05_control_data_plane_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 3, 4]`
- **Runbook & Controls:** Provisions dedicated VPC with isolated Security Groups separating Control Plane from Data Plane. Blocks 0.0.0.0/0 wildcard ingress. Connect: Attach SGs to PDP and app workloads. Kill-Switch: cleanup_resources().

## `code_06_contextual_trust_score_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Runbook & Controls:** Integrates Amazon GuardDuty threat findings into a continuous Contextual Trust Algorithm. Revokes sessions when score drops below 75. Connect: Run evaluate_contextual_trust_score() before API calls. Kill-Switch: cleanup_resources().

## `code_07_spiffe_workload_mtls_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 13]`
- **Runbook & Controls:** Enforces NIST SP 800-207A/233 SPIFFE workload ID tagging and strict Sidecar PEP mTLS policy. Blocks invalid spiffe:// URIs. Connect: Bind Role ARN to ECS/EKS task definitions. Kill-Switch: cleanup_resources().

## `code_08_multicloud_satellite_direct_zta.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Runbook & Controls:** Configures direct-to-cloud Zero Trust federation for branches and multi-cloud peers using ExternalId. Eliminates legacy VPN hairpinning. Connect: Assume role from GCP/Azure federation. Kill-Switch: cleanup_resources().

## `code_09_contractor_federated_db_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [4]`
- **Runbook & Controls:** Scopes third-party contractor access to shared DB1 while explicitly denying internal DB2 and LAN scans. Connect: Map partner IdP claims to scoped Role ARN. Kill-Switch: cleanup_resources().

## `code_10_immutable_telemetry_tls13_vault.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Runbook & Controls:** Provisions S3 Object Lock COMPLIANCE vault for ZTA logs and SP 1800-37 TLS 1.3 flow metadata. Blocks admin log tampering. Connect: Route CloudTrail and Flow Logs to vault bucket. Kill-Switch: Compliance retention lock.

## `code_11_npe_confused_deputy_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 13]`
- **Runbook & Controls:** Hardens Non-Person Entities (NPE) with aws:SourceAccount trust conditions and 1-hour session limits. Blocks confused deputy hijacking. Connect: Assign Role ARN to automation Lambdas. Kill-Switch: cleanup_resources().

## `code_12_mobile_posture_root_quarantine.py`
- **Linked Notes:** `Subject-24 -> Notes [7, 8, 9]`
- **Runbook & Controls:** Enforces NIST SP 800-124r2 continuous mobile posture checks via AWS SSM. Quarantines rooted, jailbroken, or unpatched devices. Connect: Trigger enforce_mobile_device_posture() from MDM webhooks. Kill-Switch: cleanup_resources().

## `code_13_rogue_cert_mitm_eavesdrop_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Runbook & Controls:** Enforces enterprise ECDSA certificates and TLS 1.2/1.3 pinning for mobile endpoints. Blocks rogue root CA MitM eavesdropping. Connect: Pin ACM cert public key in mobile apps. Kill-Switch: cleanup_resources().

## `code_14_mam_app_vetting_allowlist.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 10]`
- **Runbook & Controls:** Implements MAM allowlisting with 64-character SHA-256 binary digest checks. Blocks sideloaded APKs/IPAs and tampered apps. Connect: Run approve_vetted_mobile_app() in release CI/CD. Kill-Switch: cleanup_resources().

## `code_15_vmi_remote_sandbox_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 9]`
- **Runbook & Controls:** Configures Virtual Mobile Infrastructure (VMI) stream-only policies blocking local downloads and clipboard sharing. Connect: Enforce launch_vmi_sandbox_policy() before AppStream sessions. Kill-Switch: cleanup_resources().

## `code_16_hardware_fips_lockscreen_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Runbook & Controls:** Validates FIPS 140-3 CMVP hardware modules, max 5-minute idle lock timeout, and hidden lock-screen notifications. Connect: Run verify_hardware_and_lockscreen() at device enrollment. Kill-Switch: cleanup_resources().

## `code_17_emm_admin_phishing_mfa_lock.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10]`
- **Runbook & Controls:** Enforces NIST SP 800-63-3 phishing-resistant MFA (max 15m age) on EMM remote-wipe commands. Blocks mass-wipe admin takeover. Connect: Attach IAM Policy ARN to EMM Admin groups. Kill-Switch: cleanup_resources().

## `code_18_byod_cope_personal_sync_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10, 11]`
- **Runbook & Controls:** Enforces strict work-container isolation across GFE, COPE, BYOD, and CYOD profiles while blocking personal email and USB sync. Connect: Push profile settings via MDM. Kill-Switch: cleanup_resources().

## `code_19_cdm_privacy_telemetry_audit.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 11]`
- **Runbook & Controls:** Creates privacy-preserving DHS CDM asset telemetry logs (min 90d retention) while blocking raw employee GPS/PII harvesting. Connect: Stream non-PII inventory to CloudWatch Logs. Kill-Switch: cleanup_resources().

## `code_20_nist_800_88_cryptographic_erase.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 11, 12]`
- **Runbook & Controls:** Executes NIST SP 800-88 Cryptographic Erase via AWS KMS key deletion (7-30 day window) for mobile flash disposal. Connect: Trigger execute_cryptographic_erase() in HR offboarding. Kill-Switch: Scheduled KMS deletion.

