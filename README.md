# Subject-24: Zero Trust & Remote/Mobile Architecture

Production-hardened AWS Zero Trust (NIST SP 800-207/207A/233, SP 1800-35/37) & Mobile Security (SP 800-124r2) guardrails (`HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`).

## Architect X-Ray Manual

### `code_01_verified_access_trust_provider.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 2, 3]`
- **Architecture:** Establishes OIDC Identity Trust Provider for AWS Verified Access as ZTA Policy Engine source. Blocks unauthenticated bypasses. Trade-off: external IdP dependency.
- **Q1:** Why reject raw http://? Prevents MitM token spoofing.
- **Q2:** Why ClientToken? Guarantees idempotent retries.

### `code_02_verified_access_endpoint_pep.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Architecture:** Deploys Verified Access Instance, Group & HTTPS Endpoint as per-session PEP using Cedar. Blocks unverified emails & 0.0.0.0. Trade-off: hourly endpoint billing.
- **Q1:** Why group-level Cedar? Prevents policy drift.
- **Q2:** What if ACM cert expires? TLS blocks all sessions.

### `code_03_verified_permissions_policy_engine.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 5]`
- **Architecture:** Builds Amazon Verified Permissions Cedar Policy Store as dynamic PDP. Blocks vault reads without MFA/posture. Trade-off: schema upkeep.
- **Q1:** Why STRICT mode? Rejects malformed Cedar rules.
- **Q2:** How decouple policy? Apps call is_authorized centrally.

### `code_04_vpc_lattice_microsegmentation.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 13]`
- **Architecture:** Configures VPC Lattice Service Network with IAM auth & org-scoped policy for micro-segmentation. Blocks east-west lateral movement. Trade-off: SigV4 signing required.
- **Q1:** Why AWS_IAM auth? Forces workload identity check.
- **Q2:** Why aws:PrincipalOrgID? Blocks external AWS accounts.

### `code_05_control_data_plane_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [1, 3, 4]`
- **Architecture:** Creates isolated VPC & Security Groups separating ZTA Control Plane from Data Plane. Blocks 0.0.0.0/0 ingress. Trade-off: dual SG rule management.
- **Q1:** Why separate SGs? Stops compromised apps commanding PDP.
- **Q2:** Why reject /0 CIDRs? Enforces strict ZTA boundaries.

### `code_06_contextual_trust_score_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [2, 3, 4]`
- **Architecture:** Combines GuardDuty findings with Contextual Trust Algorithm to score sessions continuously. Revokes access below threshold. Trade-off: travel false positives.
- **Q1:** How beat static rules? Tracks behavioral baselines.
- **Q2:** What revokes access? Each finding cuts 20 points.

### `code_07_spiffe_workload_mtls_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 13]`
- **Architecture:** Enforces NIST SP 800-207A/233 SPIFFE workload ID tagging & strict Sidecar PEP mTLS policy. Blocks invalid spiffe:// URIs. Trade-off: PKI rotation overhead.
- **Q1:** Why spiffe:// URIs? Binds crypto ID over mutable IPs.
- **Q2:** Why strict mTLS? Encrypts east-west sidecar traffic.

### `code_08_multicloud_satellite_direct_zta.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Architecture:** Configures direct-to-cloud ZTA federation for branches & multi-cloud peers with ExternalId. Eliminates legacy VPN hairpinning. Trade-off: cross-cloud IAM upkeep.
- **Q1:** Why block VPN backhaul? Cuts latency without losing auth.
- **Q2:** Why sts:ExternalId? Stops multi-cloud confused deputy.

### `code_09_contractor_federated_db_isolation.py`
- **Linked Notes:** `Subject-24 -> Notes [4]`
- **Architecture:** Enforces scoped federated access to shared DB1 while explicitly denying internal DB2 & LAN scans. Blocks contractor lateral movement. Trade-off: per-DB IAM roles.
- **Q1:** Why explicit Deny DB2? Overrides any accidental Allow.
- **Q2:** How protect against contractors? Scopes to 1 read-only user.

### `code_10_immutable_telemetry_tls13_vault.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 13]`
- **Architecture:** Creates S3 Object Lock COMPLIANCE vault for ZTA logs & SP 1800-37 TLS 1.3 visibility metadata. Blocks admin log deletion. Trade-off: locked storage cost.
- **Q1:** Why COMPLIANCE mode? Even root cannot delete logs early.
- **Q2:** How solve TLS 1.3 visibility? Stores flow metadata safely.

### `code_11_npe_confused_deputy_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 13]`
- **Architecture:** Hardens Non-Person Entities (NPE) with aws:SourceAccount locks & 1h session caps. Blocks service-principal hijacking. Trade-off: frequent bot token refresh.
- **Q1:** Why aws:SourceAccount? Restricts service role assumption.
- **Q2:** Why 3600s max session? Limits leaked bot token blast radius.

### `code_12_mobile_posture_root_quarantine.py`
- **Linked Notes:** `Subject-24 -> Notes [7, 8, 9]`
- **Architecture:** Enforces NIST SP 800-124r2 continuous mobile posture checks, quarantining rooted/jailbroken or unpatched phones. Trade-off: requires endpoint telemetry agent.
- **Q1:** Why block rooted phones? Root breaks OS app sandboxing.
- **Q2:** How does SSM help? Feeds real-time posture to PDP.

### `code_13_rogue_cert_mitm_eavesdrop_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Architecture:** Enforces trusted ECDSA certificates & TLS 1.2/1.3 pinning for mobile APIs. Blocks rogue root CA profiles & public WiFi MitM. Trade-off: coordinated app updates.
- **Q1:** Why block rogue CAs? Prevents fake root CA TLS decryption.
- **Q2:** Why EC_prime256v1? Strong security with low battery drain.

### `code_14_mam_app_vetting_allowlist.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 10]`
- **Architecture:** Implements MAM allowlisting with 64-char SHA-256 binary digest verification. Blocks sideloaded malware apps. Trade-off: vetting delay for new app releases.
- **Q1:** Why block sideloading? Prevents trojans bypassing stores.
- **Q2:** Why SHA-256 digests? Guarantees vetted binary integrity.

### `code_15_vmi_remote_sandbox_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [3, 9]`
- **Architecture:** Configures Virtual Mobile Infrastructure (VMI) stream-only policies blocking local download & clipboard. Stops BYOD data leaks. Trade-off: needs live network.
- **Q1:** Why block clipboard? Stops copy-paste into personal apps.
- **Q2:** Why VMI for BYOD? Zero corporate data stored on phone.

### `code_16_hardware_fips_lockscreen_guard.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 9]`
- **Architecture:** Validates FIPS 140-3 CMVP hardware, <=5m lock timeout & hidden lock notifications. Blocks shoulder-surfing & supply-chain tampering. Trade-off: frequent unlocks.
- **Q1:** Why hide lock notifications? Hides OTP codes on lockscreen.
- **Q2:** Why CMVP validation? Protects keys in hardware enclaves.

### `code_17_emm_admin_phishing_mfa_lock.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10]`
- **Architecture:** Enforces NIST SP 800-63-3 phishing-resistant MFA (<=15m age) on EMM remote-wipe commands. Blocks mass-wipe admin takeover. Trade-off: step-up MFA prompt.
- **Q1:** Why MultiFactorAuthAge <= 900s? Stops stale session abuse.
- **Q2:** What threat mitigated? SP 800-124r2 Sec 3.2.2 EMM takeover.

### `code_18_byod_cope_personal_sync_blocker.py`
- **Linked Notes:** `Subject-24 -> Notes [8, 10, 11]`
- **Architecture:** Enforces work-container isolation across GFE/COPE/BYOD/CYOD while blocking personal email & USB sync. Stops Shadow IT leaks. Trade-off: cross-app share friction.
- **Q1:** Why block personal email? Prevents post-exit data retention.
- **Q2:** Why disable USB sync? Blocks juice-jacking & PC backups.

### `code_19_cdm_privacy_telemetry_audit.py`
- **Linked Notes:** `Subject-24 -> Notes [4, 5, 11]`
- **Architecture:** Creates privacy-safe DHS CDM asset logs (>=90d retention) while blocking raw GPS/PII harvesting. Aligns with GDPR & NIST Privacy. Trade-off: no raw GPS tracking.
- **Q1:** Why block raw GPS PII? Complies with GDPR & Privacy rules.
- **Q2:** How support DHS CDM? Audits posture without spying.

### `code_20_nist_800_88_cryptographic_erase.py`
- **Linked Notes:** `Subject-24 -> Notes [9, 11, 12]`
- **Architecture:** Executes NIST SP 800-88 Cryptographic Erase via KMS key deletion (7-30d window) for mobile flash disposal. Replaces ineffective degaussing. Trade-off: irreversible wipe.
- **Q1:** Why Cryptographic Erase? Degaussing fails on NAND flash.
- **Q2:** Why 7-30d window? Prevents accidental instant deletion.

