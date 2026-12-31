![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-24: Zero Trust & Remote/Mobile Architecture (Deep Architect X-Ray)

Production-hardened AWS Zero Trust (NIST SP 800-207/207A/233, SP 1800-35/37) & Enterprise Mobile Security (SP 800-124r2) guardrails (`HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`).
> **Production Operation Manual:** See [`OPERATION_MANUAL.md`](./OPERATION_MANUAL.md) for step-by-step execution pipelines, error troubleshooting, and emergency kill-switches.

## `code_01_verified_access_trust_provider.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 2, 3]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 3.1 Policy Engine Identity Source via AWS Verified Access OIDC Trust Provider.
- **Threat Mitigation:** Blocks unauthenticated perimeter bypasses, legacy VPN lateral movement, and raw http:// MitM token spoofing.
- **Trade-Off:** Trade-off: Hard runtime dependency on external IdP uptime and initial OIDC handshake latency.
- **Interview Q&A:** Q1: Why is ClientToken mandatory? Guarantees idempotent creation on retries without orphaned duplicates. | Q2: How does this replace VPNs? Evaluates identity per app session without granting routable VPC IPs.

## `code_02_verified_access_endpoint_pep.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 2.1 & 3 Policy Administrator & per-session PEP chaining Instance -> Group -> HTTPS Endpoint.
- **Threat Mitigation:** Blocks wildcard 0.0.0.0 routing, unencrypted HTTP traffic, and unverified email sessions via Cedar rules.
- **Trade-Off:** Trade-off: Continuous hourly endpoint charges and Cedar policy upkeep across microservices.
- **Interview Q&A:** Q1: Why attach Cedar at the Group tier? Enforces uniform baseline rules and prevents policy drift. | Q2: What if someone hits the ALB directly? Private subnet SGs restricted to Verified Access ENIs drop the packet.

## `code_03_verified_permissions_policy_engine.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 5]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 3.1.1 & 3.3 Dynamic PDP using Amazon Verified Permissions STRICT Cedar Policy Store.
- **Threat Mitigation:** Blocks unauthorized vault reads when MFA is missing or device posture fails, decoupling authz from app code.
- **Trade-Off:** Trade-off: External is_authorized API latency hop and strict Cedar schema maintenance.
- **Interview Q&A:** Q1: Why STRICT validation mode? Catches malformed or overly permissive Cedar syntax before deployment. | Q2: IAM vs Verified Permissions? IAM governs AWS APIs; AVP governs real-time user-to-app actions.

## `code_04_vpc_lattice_microsegmentation.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 13]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 3.1.2 & 3.2.2 Micro-Segmentation via VPC Lattice Service Network with AWS_IAM & OrgID lock.
- **Threat Mitigation:** Blocks anonymous east-west lateral movement across microservices even if an internal container is compromised.
- **Trade-Off:** Trade-off: Requires SigV4 request signing on service-to-service calls and VPC association management.
- **Interview Q&A:** Q1: Why AWS_IAM over IP Security Groups? Container IPs churn constantly; SigV4 binds auth to execution roles. | Q2: What does aws:PrincipalOrgID block? External AWS accounts outside your Organization.

## `code_05_control_data_plane_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 3, 4]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 3.4 Network Isolation creating dedicated VPC with separate Control Plane and Data Plane SGs.
- **Threat Mitigation:** Blocks 0.0.0.0/0 wildcard ingress and prevents compromised app data ports from commanding policy controllers.
- **Trade-Off:** Trade-off: Dual Security Group rule management and explicit subnet routing maintenance.
- **Interview Q&A:** Q1: Why isolate Control vs Data Plane SGs? Stops breached app servers from reaching Policy Engines. | Q2: Why reject /0 CIDRs? Eliminates broad IPv4 exposure.

## `code_06_contextual_trust_score_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 3.3.1 Contextual Trust Algorithm integrating Amazon GuardDuty findings for continuous scoring.
- **Threat Mitigation:** Blocks anomalous behavior and active threat sessions by deducting 20 points per finding and revoking below threshold.
- **Trade-Off:** Trade-off: Potential false-positive session drops during legitimate travel or workload spikes.
- **Interview Q&A:** Q1: How does Contextual TA beat static rules? Detects stolen credentials via behavioral baselines. | Q2: What triggers instant revocation? Final trust score dropping below min_threshold (75).

## `code_07_spiffe_workload_mtls_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 13]`
- **Architecture & NIST Mapping:** NIST SP 800-207A & SP 800-233 Cloud-Native SPIFFE Workload Identity tagging and strict Sidecar PEP mTLS policy.
- **Threat Mitigation:** Blocks unverified workloads lacking valid spiffe:// URIs and prevents plaintext east-west microservice traffic.
- **Trade-Off:** Trade-off: PKI certificate rotation overhead across dynamic container clusters.
- **Interview Q&A:** Q1: Why spiffe:// URIs? Binds cryptographic identity to workloads rather than mutable IPs. | Q2: Role of Sidecar Proxy? Acts as a local PEP enforcing mutual TLS on every packet.

## `code_08_multicloud_satellite_direct_zta.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 4.1 & 4.2 Direct-to-Cloud Multi-Cloud & Satellite Branch ZTA federation with ExternalId.
- **Threat Mitigation:** Blocks legacy MPLS/VPN hairpinning bottlenecks and cross-tenant confused deputy attacks.
- **Trade-Off:** Trade-off: Managing cross-cloud IAM trust policies and short 1-hour session token refreshes.
- **Interview Q&A:** Q1: Why block legacy VPN backhaul? Eliminates HQ latency bottlenecks without sacrificing identity checks. | Q2: Why require sts:ExternalId? Prevents third-party confused deputy role assumption.

## `code_09_contractor_federated_db_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [4]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 4.3 & 4.4 Scoped Cross-Enterprise Contractor DB1 access with explicit Deny on internal DB2.
- **Threat Mitigation:** Blocks non-employee contractors from lateral LAN scanning or querying sensitive internal databases.
- **Trade-Off:** Trade-off: Granular per-database IAM role provisioning for external partners.
- **Interview Q&A:** Q1: Why explicit Deny on db2-internal? Explicit Deny overrides any accidental wildcard Allow in IAM. | Q2: How are partner sessions bounded? Restricted to read-only DB1 user with 3600s max session.

## `code_10_immutable_telemetry_tls13_vault.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 5.5 & SP 1800-37 S3 Object Lock COMPLIANCE vault for ZTA logs & TLS 1.3 flow metadata.
- **Threat Mitigation:** Blocks log tampering, deletion, or retention bypass even by compromised root/admin accounts.
- **Trade-Off:** Trade-off: Immutable locked storage cannot be purged before the >=90-day retention window expires.
- **Interview Q&A:** Q1: COMPLIANCE vs GOVERNANCE mode? COMPLIANCE prevents even root users from deleting audit logs. | Q2: How does this aid TLS 1.3 visibility? Preserves encrypted flow metadata for ML anomaly detection.

## `code_11_npe_confused_deputy_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 13]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 5.7 Non-Person Entity (NPE) hardening with aws:SourceAccount locks and 1h session caps.
- **Threat Mitigation:** Blocks automated service-principal confused deputy hijacking and long-lived bot credential abuse.
- **Trade-Off:** Trade-off: Automated background agents must handle frequent STS credential refreshes.
- **Interview Q&A:** Q1: Why aws:SourceAccount on NPE trust policies? Ensures AWS services only assume roles for your account. | Q2: Why 3600s MaxSessionDuration? Limits blast radius if a bot token leaks.

## `code_12_mobile_posture_root_quarantine.py`
- **Linked Notes:** `Subject-24 -> Notes [7, 8, 9]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 3.1.7 & 4.2.1 Continuous mobile posture validation backed by AWS Systems Manager.
- **Threat Mitigation:** Blocks rooted, jailbroken, or unpatched mobile devices from accessing enterprise sessions.
- **Trade-Off:** Trade-off: Requires lightweight MDM/MTD telemetry reporting on managed endpoints.
- **Interview Q&A:** Q1: Why quarantine rooted/jailbroken devices? OS privilege escalation breaks app sandboxes and keystores. | Q2: How does SSM integrate with ZTA? Stores real-time compliance flags queried by the Policy Engine.

## `code_13_rogue_cert_mitm_eavesdrop_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 3.1.6 & 3.1.8 Enterprise ECDSA certificate pinning and TLS 1.2/1.3 enforcement.
- **Threat Mitigation:** Blocks unauthorized rogue root CA profiles and public WiFi Man-in-the-Middle SSL stripping.
- **Trade-Off:** Trade-off: Strict certificate pinning requires coordinated mobile app updates during key rotation.
- **Interview Q&A:** Q1: How do rogue root CAs compromise mobile apps? Attackers install fake CAs to decrypt TLS traffic. | Q2: Why EC_prime256v1? Delivers strong cryptographic security with minimal mobile battery drain.

## `code_14_mam_app_vetting_allowlist.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 10]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 4.2.2 & 4.2.4 Mobile Application Management (MAM) allowlisting with SHA-256 verification.
- **Threat Mitigation:** Blocks sideloaded APKs/IPAs and tampered binaries lacking valid 64-character SHA-256 digests.
- **Trade-Off:** Trade-off: Security vetting pipeline adds release delay before approving new third-party app updates.
- **Interview Q&A:** Q1: Why block sideloaded apps? Bypassing vetted stores exposes devices to trojans and spyware. | Q2: Why verify SHA-256 digests? Cryptographically proves the binary matches the audited build.

## `code_15_vmi_remote_sandbox_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 9]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 4.2.5 & SP 800-207 Sec 3.2.4 Virtual Mobile Infrastructure (VMI) zero-local-data policy.
- **Threat Mitigation:** Blocks local file downloads and clipboard copy-paste exfiltration on BYOD or untrusted phones.
- **Trade-Off:** Trade-off: Requires continuous low-latency network connectivity to stream remote UI pixels.
- **Interview Q&A:** Q1: Why disable clipboard & local storage? Prevents corporate data from leaking into personal phone apps. | Q2: How does VMI accelerate BYOD? Zero sensitive data ever resides on the physical handset.

## `code_16_hardware_fips_lockscreen_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 3.1.3, 3.1.10 & 4.3.4 FIPS 140-3 CMVP hardware attestation and lock-screen baseline.
- **Threat Mitigation:** Blocks supply-chain hardware tampering, >5m idle lock bypasses, and lock-screen OTP shoulder-surfing.
- **Trade-Off:** Trade-off: Frequent biometric/PIN unlocks create minor friction for field personnel.
- **Interview Q&A:** Q1: Why hide lock-screen notifications? Prevents attackers from reading MFA codes on a locked device. | Q2: Why require CMVP validation? Ensures keys live inside tamper-resistant hardware enclaves.

## `code_17_emm_admin_phishing_mfa_lock.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 3.2.2 & 4.3.13 NIST SP 800-63-3 phishing-resistant MFA (<=15m age) for EMM remote wipe.
- **Threat Mitigation:** Blocks compromised EMM administrator accounts from executing mass-wipe Denial-of-Service across the fleet.
- **Trade-Off:** Trade-off: Requires step-up hardware MFA verification before destructive administrative commands.
- **Interview Q&A:** Q1: Why MultiFactorAuthAge <= 900s? Prevents session hijackers from abusing stale admin logins. | Q2: What threat is mitigated? Mass-wipe fleet sabotage via EMM admin account takeover.

## `code_18_byod_cope_personal_sync_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10, 11]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 3.1.12, 5.1.3 & 5.3.4.1 Work-container isolation across GFE, COPE, BYOD, and CYOD.
- **Threat Mitigation:** Blocks personal email auto-sync, Shadow IT cloud backups, and unauthorized USB host data transfers.
- **Trade-Off:** Trade-off: Friction when employees attempt to share files between personal and work profiles.
- **Interview Q&A:** Q1: Why block personal email sync? Prevents employees from retaining corporate emails post-offboarding. | Q2: Why disable USB sync? Mitigates juice-jacking and unencrypted laptop backups.

## `code_19_cdm_privacy_telemetry_audit.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 11]`
- **Architecture & NIST Mapping:** NIST SP 800-207 Sec 6.2/6.6 & SP 800-124r2 Sec 5.4 Privacy-preserving DHS CDM asset telemetry logs.
- **Threat Mitigation:** Blocks raw employee GPS/PII harvesting while retaining >=90-day security posture audit trails.
- **Trade-Off:** Trade-off: Limits granular physical geolocation tracking of lost devices to protect employee privacy.
- **Interview Q&A:** Q1: Why block raw GPS PII collection? Aligns with GDPR and NIST Privacy Framework principles. | Q2: How does this support DHS CDM? Audits device software/hardware posture without invasive surveillance.

## `code_20_nist_800_88_cryptographic_erase.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 11, 12]`
- **Architecture & NIST Mapping:** NIST SP 800-124r2 Sec 4.3.3 & 5.5 NIST SP 800-88 Cryptographic Erase via KMS key destruction (7-30d window).
- **Threat Mitigation:** Blocks forensic data recovery from retired/recycled flash devices where magnetic degaussing fails.
- **Trade-Off:** Trade-off: Irreversible data destruction once the scheduled KMS deletion window expires.
- **Interview Q&A:** Q1: Why Cryptographic Erase over degaussing? Magnetic degaussing cannot erase solid-state NAND flash. | Q2: Why a 7-30 day KMS window? Guards against accidental instant wipe while guaranteeing sanitization.

