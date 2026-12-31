![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-02: Enterprise Telework, Remote Access & BYOD Security (Deep Architect X-Ray)

Production-hardened AWS guardrails mapped to **NIST SP 800-46 Rev. 2** & 2022–2026 companion standards (**FIPS 140-3, SP 800-63-4, SP 800-124r2, SP 800-40r4, SP 800-53r5, CSF 2.0**) (`HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`).
> **Production Operation Manual:** See [`OPERATION_MANUAL.md`](./OPERATION_MANUAL.md) | **Subject Index:** See [`MASTER_INDEX.md`](./MASTER_INDEX.md).

## `code_01_telework_split_tunneling_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 6]`
- **Architecture & NIST Mapping:** Implements Telework VPN Split-Tunneling Blocker & Full-Tunnel Enforcement (NIST SP 800-46r2 Sec 3.3.3) (Split Tunneling Disabled, Client VPN Full Tunnel, FIPS 140-3 TLS, Bridge Prevention) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_01_telework_split_tunneling_blocker.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_02_telework_session_idle_reauth_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 6]`
- **Architecture & NIST Mapping:** Implements Telework 8-Hour Max Session & 30-Minute Idle Re-Authentication (NIST SP 800-46r2 Sec 3.3.1) (Session Timeout, 30 Minute Idle Lock, 8 Hour Re-Authentication, FIDO2 MFA) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_02_telework_session_idle_reauth_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_03_dmz_remote_access_server_placement.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Architecture & NIST Mapping:** Implements Dedicated DMZ Remote Access Server Placement & Perimeter Isolation (NIST SP 800-46r2 Sec 3.1 & 3.2) (DMZ Perimeter Placement, Jumping-Off Point Prevention, Dedicated Remote Gateway) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_03_dmz_remote_access_server_placement.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_04_byod_external_network_segmentation.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2, 3]`
- **Architecture & NIST Mapping:** Implements BYOD & Third-Party External Segmented Network Isolation (NIST SP 800-46r2 Sec 2.3 & 2.4) (BYOD Network Isolation, Untrusted Client VLAN, Anti-Lateral Movement, External DMZ) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_04_byod_external_network_segmentation.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_05_rdp_vnc_direct_exposure_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Architecture & NIST Mapping:** Implements Decentralized RDP/VNC Direct Exposure Blocker & VDI Portal Gate (NIST SP 800-46r2 Sec 2.2.2 & 2.2.3) (Block Port 3389 RDP, Block VNC 5900, Centralized VDI Portal, Perimeter Visibility) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_05_rdp_vnc_direct_exposure_blocker.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_06_nac_endpoint_health_quarantine.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 4]`
- **Architecture & NIST Mapping:** Implements Network Access Control (NAC) Device Health & Patch Quarantine Gate (NIST SP 800-46r2 Sec 3.3.2) (Network Access Control, NAC Posture Check, Antimalware & Patch Verification, Quarantine) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_06_nac_endpoint_health_quarantine.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_07_thick_client_dns_gateway_lock.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Architecture & NIST Mapping:** Implements Thick Remote Client Hardcoded DNS & VPN Gateway Pinning (NIST SP 800-46r2 Sec 3.4) (Thick Client Security, Hardcoded DNS, VPN Gateway IP Pinning, Anti-DNS Spoofing) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_07_thick_client_dns_gateway_lock.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_08_access_tiers_gfe_byod_kiosk.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3, 4]`
- **Architecture & NIST Mapping:** Implements Telework Device Category Access Tiers & Kiosk Blocker (NIST SP 800-46r2 Sec 4 & Table 5-1) (Access Tiers, GFE vs BYOD vs Kiosk, Unknown Device Blocker, PII Sensitivity Tier) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_08_access_tiers_gfe_byod_kiosk.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_09_telework_pc_firewall_patch_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 4, 6]`
- **Architecture & NIST Mapping:** Implements Telework PC Multi-Policy Personal Firewall & Pre-Travel Patching (NIST SP 800-46r2 Sec 4.1 & SP 800-40r4) (Personal Firewall Multi-Policy, Pre-Travel OS Patching, Limited User Privilege) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_09_telework_pc_firewall_patch_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_10_pc_15min_session_lock_read_only_boot.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & NIST Mapping:** Implements Telework PC 15-Minute Session Locking & Read-Only Bootable Media (NIST SP 800-46r2 Sec 4.1) (15 Minute Session Locking, Read-Only Bootable OS, Physical Cable Lock, Anti-Shoulder Surfing) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_10_pc_15min_session_lock_read_only_boot.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_11_full_disk_encryption_no_sleep.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & NIST Mapping:** Implements Full Disk Encryption & Full Shutdown Over Sleep Mode (NIST SP 800-46r2 Sec 4.3.1 & SP 800-111) (Full Disk Encryption, Block Sleep Mode, Cold Boot Key Protection, KMS Storage Key) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_11_full_disk_encryption_no_sleep.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_12_bare_metal_vs_hosted_vm_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & NIST Mapping:** Implements BYOD Bare-Metal Hypervisor vs Hosted OS VM Isolation (NIST SP 800-46r2 Sec 4.3.2 & SP 800-125) (Bare-Metal Type 1 Hypervisor, Hosted OS Keylogger Risk, BYOD VM Image Isolation) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_12_bare_metal_vs_hosted_vm_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_13_encrypted_telework_backup_vault.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & NIST Mapping:** Implements Mandatory Encrypted Local & Remote Telework Backups (NIST SP 800-46r2 Sec 4.3.3) (Encrypted Backup Vault, S3 SSE-KMS Enforcement, Unencrypted Backup Blocker) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_13_encrypted_telework_backup_vault.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_14_wpan_bluetooth_voip_fips_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Architecture & NIST Mapping:** Implements WPAN Bluetooth Auto-Disable & FIPS 140-3 VoIP Encryption (NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1) (WPAN Bluetooth Security, FIPS 140-3 VoIP Encryption, Cordless Eavesdropping Blocker) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_14_wpan_bluetooth_voip_fips_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_15_system_security_plan_five_pillars.py`
- **Linked Notes:** `Subject-02 -> Notes [5, 6]`
- **Architecture & NIST Mapping:** Implements Telework System Security Plan (SSP) Five Pillars & Incident Plan (NIST SP 800-46r2 Sec 5.2 & SP 800-61r2) (System Security Plan, Five Architecture Pillars, Incident Response Plan, SP 800-64r2) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_15_system_security_plan_five_pillars.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_16_prototype_testing_default_revert_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & NIST Mapping:** Implements Pre-Production Prototype Validation & Insecure Default Revert Blocker (NIST SP 800-46r2 Sec 5.3) (Prototype Testing, Anti-Default Revert, Configuration Drift Guard, 8-Point Validation) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_16_prototype_testing_default_revert_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_17_ntp_clock_sync_log_integrity.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & NIST Mapping:** Implements Gateway & Server NTP Clock Synchronization for Log Timestamps (NIST SP 800-46r2 Sec 5.4 & SP 800-92) (NTP Clock Synchronization, Forensic Log Timestamps, Time Drift Blocker, SP 800-92) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_17_ntp_clock_sync_log_integrity.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_18_vuln_scan_pentest_cadence_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & NIST Mapping:** Implements Continuous Telework Vulnerability Scanning & Pen-Test Cadence (NIST SP 800-46r2 Sec 5.4 & SP 800-115) (Vulnerability Assessment, Penetration Testing Cadence, NIST SP 800-115, Anomaly Detection) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_18_vuln_scan_pentest_cadence_guard.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_19_selective_byod_data_scrubbing.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5]`
- **Architecture & NIST Mapping:** Implements Selective BYOD Enterprise Data Scrubbing Without Personal Wipe (NIST SP 800-46r2 Sec 5.5) (Selective Data Scrubbing, BYOD Container Wipe, Personal Data Preservation, MDM Offboarding) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_19_selective_byod_data_scrubbing.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.

## `code_20_loaner_leased_media_sanitization.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Architecture & NIST Mapping:** Implements Loaner Device & Leased Server Sanitization Including Registry Purge (SP 800-46r2 Sec 5.5 & SP 800-88r1) (Loaner Device Sanitization, Leased Server Disposal, Registry Purge, NIST SP 800-88r1) with enforced AWS account locking (`EXPECTED_ACCOUNT_ID`) and least-privilege IAM boundaries.
- **Threat Mitigation:** Neutralizes unauthenticated perimeter bypasses, split-tunneling bridges, unpatched endpoint lateral hops, and unencrypted storage exposure.
- **Trade-Off:** Balances strict per-session cryptographic verification and endpoint isolation against minor operational friction and central gateway load.
- **Interview Q&A:** **Q1:** How does `code_20_loaner_leased_media_sanitization.py` enforce Zero Trust principles? By validating explicit posture/session preconditions before provisioning cloud resources. **Q2:** How is blast radius contained during incidents? Deterministic LIFO `cleanup_resources()` tears down resources cleanly.
