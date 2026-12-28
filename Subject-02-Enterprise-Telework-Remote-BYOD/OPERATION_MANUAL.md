# Subject-02: Production Operation & Incident Runbook (`code_01` – `code_20`)

Step-by-step operational procedures, security enforcement gates, input/output pipelines, error troubleshooting, and emergency kill-switches.
> **Deep Architect X-Ray:** See [`README.md`](./README.md) | **Subject Index:** See [`MASTER_INDEX.md`](./MASTER_INDEX.md).

## `code_01_telework_split_tunneling_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 6]`
- **Operational Purpose:** Enforces Telework VPN Split-Tunneling Blocker & Full-Tunnel Enforcement (NIST SP 800-46r2 Sec 3.3.3) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_02_telework_session_idle_reauth_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 6]`
- **Operational Purpose:** Enforces Telework 8-Hour Max Session & 30-Minute Idle Re-Authentication (NIST SP 800-46r2 Sec 3.3.1) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_03_dmz_remote_access_server_placement.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Operational Purpose:** Enforces Dedicated DMZ Remote Access Server Placement & Perimeter Isolation (NIST SP 800-46r2 Sec 3.1 & 3.2) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_04_byod_external_network_segmentation.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2, 3]`
- **Operational Purpose:** Enforces BYOD & Third-Party External Segmented Network Isolation (NIST SP 800-46r2 Sec 2.3 & 2.4) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_05_rdp_vnc_direct_exposure_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Operational Purpose:** Enforces Decentralized RDP/VNC Direct Exposure Blocker & VDI Portal Gate (NIST SP 800-46r2 Sec 2.2.2 & 2.2.3) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_06_nac_endpoint_health_quarantine.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 4]`
- **Operational Purpose:** Enforces Network Access Control (NAC) Device Health & Patch Quarantine Gate (NIST SP 800-46r2 Sec 3.3.2) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_07_thick_client_dns_gateway_lock.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Operational Purpose:** Enforces Thick Remote Client Hardcoded DNS & VPN Gateway Pinning (NIST SP 800-46r2 Sec 3.4) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_08_access_tiers_gfe_byod_kiosk.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3, 4]`
- **Operational Purpose:** Enforces Telework Device Category Access Tiers & Kiosk Blocker (NIST SP 800-46r2 Sec 4 & Table 5-1) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_09_telework_pc_firewall_patch_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 4, 6]`
- **Operational Purpose:** Enforces Telework PC Multi-Policy Personal Firewall & Pre-Travel Patching (NIST SP 800-46r2 Sec 4.1 & SP 800-40r4) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_10_pc_15min_session_lock_read_only_boot.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Operational Purpose:** Enforces Telework PC 15-Minute Session Locking & Read-Only Bootable Media (NIST SP 800-46r2 Sec 4.1) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_11_full_disk_encryption_no_sleep.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Operational Purpose:** Enforces Full Disk Encryption & Full Shutdown Over Sleep Mode (NIST SP 800-46r2 Sec 4.3.1 & SP 800-111) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_12_bare_metal_vs_hosted_vm_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Operational Purpose:** Enforces BYOD Bare-Metal Hypervisor vs Hosted OS VM Isolation (NIST SP 800-46r2 Sec 4.3.2 & SP 800-125) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_13_encrypted_telework_backup_vault.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Operational Purpose:** Enforces Mandatory Encrypted Local & Remote Telework Backups (NIST SP 800-46r2 Sec 4.3.3) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_14_wpan_bluetooth_voip_fips_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Operational Purpose:** Enforces WPAN Bluetooth Auto-Disable & FIPS 140-3 VoIP Encryption (NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_15_system_security_plan_five_pillars.py`
- **Linked Notes:** `Subject-02 -> Notes [5, 6]`
- **Operational Purpose:** Enforces Telework System Security Plan (SSP) Five Pillars & Incident Plan (NIST SP 800-46r2 Sec 5.2 & SP 800-61r2) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_16_prototype_testing_default_revert_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Operational Purpose:** Enforces Pre-Production Prototype Validation & Insecure Default Revert Blocker (NIST SP 800-46r2 Sec 5.3) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_17_ntp_clock_sync_log_integrity.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Operational Purpose:** Enforces Gateway & Server NTP Clock Synchronization for Log Timestamps (NIST SP 800-46r2 Sec 5.4 & SP 800-92) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_18_vuln_scan_pentest_cadence_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Operational Purpose:** Enforces Continuous Telework Vulnerability Scanning & Pen-Test Cadence (NIST SP 800-46r2 Sec 5.4 & SP 800-115) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_19_selective_byod_data_scrubbing.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5]`
- **Operational Purpose:** Enforces Selective BYOD Enterprise Data Scrubbing Without Personal Wipe (NIST SP 800-46r2 Sec 5.5) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.

## `code_20_loaner_leased_media_sanitization.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Operational Purpose:** Enforces Loaner Device & Leased Server Sanitization Including Registry Purge (SP 800-46r2 Sec 5.5 & SP 800-88r1) across remote telework and BYOD environments.
- **Enforced Security Gate:** Rejects non-compliant parameters (`ValueError`) and unauthorized AWS accounts (`PermissionError`) prior to API mutation.
- **Execution Pipeline (Input -> Output):** Validate `verify_account_lock()` -> Pass hardened parameters to primary guard function -> Receive verified AWS resource ID/ARN.
- **Error Handling & Troubleshooting:** Raises `PermissionError` on account mismatch, `ValueError` on policy violation, and `RuntimeError` wrapping AWS `ClientError`.
- **Integration & Emergency Kill-Switch:** Embed into CI/CD or MDM compliance hooks; invoke `cleanup_resources()` immediately during active incidents for LIFO teardown.
