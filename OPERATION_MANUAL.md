# Subject-24: Production Operation & Incident Runbook (`code_01` – `code_20`)

Step-by-step operational procedures, security enforcement gates, input/output pipelines, error troubleshooting, and emergency kill-switches.
> **Deep Architect X-Ray:** See [`README.md`](./README.md) for NIST architecture mappings, threat models, and interview Q&A.

## `code_01_verified_access_trust_provider.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 2, 3]`
- **Operational Purpose:** Establishes an OIDC Identity Trust Provider for AWS Verified Access to enforce cryptographic user verification before any VPC packet routing.
- **Enforced Security Gate:** Blocks unauthenticated perimeter bypasses, legacy VPN lateral movement, and insecure http:// discovery endpoints.
- **Execution Pipeline (Input -> Output):** Input: Clean internal issuer_host -> Account lock & paginator lookup -> Output: VerifiedAccessTrustProviderId (vatp-...).
- **Error Handling & Troubleshooting:** PermissionError on wrong AWS account; ValueError on raw http:// scheme; ClientError (LimitExceeded) if quota hit.
- **Integration & Emergency Kill-Switch:** Connect: Call deploy_trust_provider(issuer_host='idp.corp.internal') and bind ID to code_02. | Kill-Switch: Run cleanup_resources() to revoke all new OIDC logins.

## `code_02_verified_access_endpoint_pep.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Operational Purpose:** Deploys a per-session Policy Enforcement Point (PEP) chaining Verified Access Instance -> Group (Cedar policy) -> HTTPS Endpoint.
- **Enforced Security Gate:** Blocks wildcard 0.0.0.0 application routing, plaintext HTTP traffic, and unverified email sessions.
- **Execution Pipeline (Input -> Output):** Input: Application domain & ACM cert ARN -> Chains Instance, Group, Endpoint -> Output: VerifiedAccessEndpointId (vae-...).
- **Error Handling & Troubleshooting:** ValueError on wildcard domain or invalid ACM ARN; ClientError if target ALB subnet mismatches.
- **Integration & Emergency Kill-Switch:** Connect: Point Route53 CNAME to the Verified Access endpoint domain. | Kill-Switch: Run cleanup_resources() to tear down Endpoint -> Group -> Instance in reverse order.

## `code_03_verified_permissions_policy_engine.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 5]`
- **Operational Purpose:** Creates an Amazon Verified Permissions STRICT Cedar Policy Store to act as a centralized dynamic Policy Decision Point (PDP).
- **Enforced Security Gate:** Blocks vault read operations whenever MFA is absent or endpoint device posture fails compliance.
- **Execution Pipeline (Input -> Output):** Input: mfa_verified & device_compliant booleans -> Creates STRICT store & Cedar rule -> Output: policyStoreId after ALLOW check.
- **Error Handling & Troubleshooting:** ValueError if MFA/posture is False; PermissionError if Cedar evaluation returns DENY.
- **Integration & Emergency Kill-Switch:** Connect: Invoke evaluate_zero_trust_decision() inside API Gateway Lambda authorizers. | Kill-Switch: Run cleanup_resources() to delete the Policy Store immediately.

## `code_04_vpc_lattice_microsegmentation.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 13]`
- **Operational Purpose:** Builds an AWS VPC Lattice Service Network enforcing AWS_IAM authentication and aws:PrincipalOrgID resource policy.
- **Enforced Security Gate:** Blocks anonymous east-west microservice lateral movement and cross-organization API invocation.
- **Execution Pipeline (Input -> Output):** Input: Enclave network config -> Enforces AWS_IAM & OrgID policy -> Output: ServiceNetworkId (sn-...).
- **Error Handling & Troubleshooting:** ValueError if allow_unauthenticated=True; ClientError (ValidationException) on malformed policy JSON.
- **Integration & Emergency Kill-Switch:** Connect: Associate ECS/EKS services and VPCs with the returned ServiceNetworkId. | Kill-Switch: Run cleanup_resources() to sever inter-service mesh traffic.

## `code_05_control_data_plane_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 3, 4]`
- **Operational Purpose:** Provisions a dedicated VPC with isolated Security Groups separating Zero Trust Control Plane from Data Plane.
- **Enforced Security Gate:** Blocks 0.0.0.0/0 wildcard ingress and stops compromised application servers from reaching policy controllers.
- **Execution Pipeline (Input -> Output):** Input: Private ingress_cidr -> Creates VPC + Control/Data Plane SGs -> Output: Dict of vpc_id, control_plane_sg, data_plane_sg.
- **Error Handling & Troubleshooting:** ValueError on 0.0.0.0/0 or /0 CIDRs; ClientError (VpcLimitExceeded) if VPC quota is full.
- **Integration & Emergency Kill-Switch:** Connect: Attach control_plane_sg to PDP/PA nodes and data_plane_sg to app workloads. | Kill-Switch: Run cleanup_resources() to destroy SGs and VPC cleanly.

## `code_11_npe_confused_deputy_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 13]`
- **Operational Purpose:** Hardens Non-Person Entities (NPE) and automation bots with aws:SourceAccount trust conditions and 1-hour session limits.
- **Enforced Security Gate:** Blocks service-principal confused deputy hijacking and long-lived bot credential abuse.
- **Execution Pipeline (Input -> Output):** Input: agent_name ('zta-npe-*') & require_source_lock=True -> Creates locked IAM role -> Output: NPE Role ARN.
- **Error Handling & Troubleshooting:** ValueError if source lock is disabled or role prefix is invalid.
- **Integration & Emergency Kill-Switch:** Connect: Assign the NPE Role ARN to automated Lambda scanners and CI/CD workers. | Kill-Switch: Run cleanup_resources() to delete the bot role.

## `code_12_mobile_posture_root_quarantine.py`
- **Linked Notes:** `Subject-24 -> Notes [7, 8, 9]`
- **Operational Purpose:** Enforces NIST SP 800-124r2 continuous mobile posture validation backed by AWS Systems Manager Parameter Store.
- **Enforced Security Gate:** Blocks rooted, jailbroken, or unpatched smartphones from establishing corporate sessions.
- **Execution Pipeline (Input -> Output):** Input: device_id, is_rooted=False, os_patched=True -> Writes TRUSTED posture state to SSM -> Output: Status dict.
- **Error Handling & Troubleshooting:** ValueError (Device Quarantined) if is_rooted=True or os_patched=False.
- **Integration & Emergency Kill-Switch:** Connect: Trigger enforce_mobile_device_posture() from MDM/MTD compliance webhooks. | Kill-Switch: Run cleanup_resources() to purge posture records.

## `code_13_rogue_cert_mitm_eavesdrop_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Operational Purpose:** Enforces trusted enterprise ECDSA certificates and TLS 1.2/1.3 pinning for mobile API endpoints.
- **Enforced Security Gate:** Blocks rogue root CA profiles and public WiFi Man-in-the-Middle SSL stripping attacks.
- **Execution Pipeline (Input -> Output):** Input: domain, tls_version ('TLSv1.2'/'TLSv1.3'), rogue_ca=False -> Requests ACM EC_prime256v1 cert -> Output: CertificateArn.
- **Error Handling & Troubleshooting:** ValueError if rogue_ca=True or weak TLS (1.0/1.1) is supplied.
- **Integration & Emergency Kill-Switch:** Connect: Pin the returned ACM certificate public key inside iOS/Android mobile apps. | Kill-Switch: Run cleanup_resources() to delete the certificate.

## `code_14_mam_app_vetting_allowlist.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 10]`
- **Operational Purpose:** Implements Mobile Application Management (MAM) allowlisting with 64-character SHA-256 binary digest checks.
- **Enforced Security Gate:** Blocks sideloaded APKs/IPAs and tampered binaries from accessing corporate containers.
- **Execution Pipeline (Input -> Output):** Input: app_id, 64-char sha256_digest, sideloaded=False -> Stores vetted metadata in SSM -> Output: SSM parameter path.
- **Error Handling & Troubleshooting:** ValueError if sideloaded=True or SHA-256 digest length != 64.
- **Integration & Emergency Kill-Switch:** Connect: Integrate approve_vetted_mobile_app() into mobile release CI/CD pipelines. | Kill-Switch: Run cleanup_resources() to revoke app allowlist entry.

## `code_15_vmi_remote_sandbox_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 9]`
- **Operational Purpose:** Configures Virtual Mobile Infrastructure (VMI) stream-only policies disabling local storage and clipboard copy-paste.
- **Enforced Security Gate:** Blocks corporate data exfiltration onto personal BYOD phones via downloads or clipboard leakage.
- **Execution Pipeline (Input -> Output):** Input: session_id, allow_local_download=False, allow_clipboard=False -> Writes VMI lock policy -> Output: SSM key path.
- **Error Handling & Troubleshooting:** ValueError if local download or clipboard sharing is enabled.
- **Integration & Emergency Kill-Switch:** Connect: Enforce launch_vmi_sandbox_policy() prior to AWS AppStream/WorkSpaces streaming. | Kill-Switch: Run cleanup_resources() to terminate policy.

## `code_16_hardware_fips_lockscreen_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Operational Purpose:** Validates FIPS 140-3 CMVP hardware modules, <=5-minute idle lock timeouts, and hidden lock-screen notifications.
- **Enforced Security Gate:** Blocks supply-chain hardware tampering, unattended screen access, and lock-screen OTP shoulder-surfing.
- **Execution Pipeline (Input -> Output):** Input: cmvp_validated=True, idle_timeout_sec<=300, show_lock_notif=False -> Writes baseline -> Output: SSM baseline path.
- **Error Handling & Troubleshooting:** ValueError if CMVP is False, timeout > 300s, or lock notifications are visible.
- **Integration & Emergency Kill-Switch:** Connect: Run verify_hardware_and_lockscreen() during zero-touch device enrollment. | Kill-Switch: Run cleanup_resources() to clear baseline.

## `code_17_emm_admin_phishing_mfa_lock.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10]`
- **Operational Purpose:** Enforces NIST SP 800-63-3 phishing-resistant MFA (<=15-minute age) on EMM remote-wipe commands.
- **Enforced Security Gate:** Blocks compromised EMM administrator logins from executing mass-wipe Denial-of-Service across the mobile fleet.
- **Execution Pipeline (Input -> Output):** Input: mfa_enforced=True & max_mfa_age<=900 -> Creates AAL3-conditioned IAM policy -> Output: IAM Policy ARN.
- **Error Handling & Troubleshooting:** ValueError if MFA is not enforced or max_mfa_age exceeds 900 seconds.
- **Integration & Emergency Kill-Switch:** Connect: Attach the returned IAM Policy ARN to all EMM Administrator IAM groups. | Kill-Switch: Run cleanup_resources() to detach/delete policy.

## `code_18_byod_cope_personal_sync_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10, 11]`
- **Operational Purpose:** Enforces strict work-container isolation across GFE, COPE, BYOD, and CYOD profiles while blocking personal sync.
- **Enforced Security Gate:** Blocks personal email auto-sync, Shadow IT cloud backups, and unauthorized USB host transfers.
- **Execution Pipeline (Input -> Output):** Input: mode (GFE/COPE/BYOD/CYOD), allow_personal_email=False, allow_usb_sync=False -> Writes profile -> Output: SSM path.
- **Error Handling & Troubleshooting:** ValueError on unsupported mode or if personal email/USB sync is enabled.
- **Integration & Emergency Kill-Switch:** Connect: Push configure_mobility_profile() settings to MDM enrollment profiles. | Kill-Switch: Run cleanup_resources() to remove profile config.

## `code_19_cdm_privacy_telemetry_audit.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 11]`
- **Operational Purpose:** Creates privacy-preserving DHS CDM asset telemetry logs (>=90-day retention) while blocking raw GPS/PII harvesting.
- **Enforced Security Gate:** Blocks invasive employee geolocation tracking in compliance with GDPR and NIST Privacy Framework.
- **Execution Pipeline (Input -> Output):** Input: collect_raw_gps_pii=False & retention_days>=90 -> Creates CloudWatch Log Group -> Output: LogGroupName.
- **Error Handling & Troubleshooting:** ValueError if raw GPS/PII collection is enabled or retention < 90 days.
- **Integration & Emergency Kill-Switch:** Connect: Stream non-PII device software/patch inventory into /aws/zta/cdm/asset-telemetry. | Kill-Switch: Run cleanup_resources() to delete log group.

## `code_20_nist_800_88_cryptographic_erase.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 11, 12]`
- **Operational Purpose:** Executes NIST SP 800-88 Cryptographic Erase via AWS KMS key deletion (7-30 day window) for mobile flash disposal.
- **Enforced Security Gate:** Blocks forensic data recovery from retired/recycled flash devices where magnetic degaussing fails.
- **Execution Pipeline (Input -> Output):** Input: use_degaussing_only=False & pending_days (7..30) -> Creates & schedules KMS key deletion -> Output: DeletionDate dict.
- **Error Handling & Troubleshooting:** ValueError if degaussing is requested or pending_days is outside 7..30.
- **Integration & Emergency Kill-Switch:** Connect: Trigger execute_cryptographic_erase() in automated HR offboarding workflows. | Kill-Switch: Key enters irreversible pending deletion automatically.

