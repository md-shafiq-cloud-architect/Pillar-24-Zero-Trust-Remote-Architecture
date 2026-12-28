# Subject-02: Production Operation & Incident Runbook (`code_01` – `code_20`)

Step-by-step execution pipelines, security gates, error handling, and emergency kill-switches.
> **Deep Architect X-Ray:** See [`README.md`](./README.md).

## `code_01_telework_split_tunneling_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 6]`
- **Control Objective:** Telework VPN Split-Tunneling Blocker & Full-Tunnel Enforcement (NIST SP 800-46r2 Sec 3.3.3)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_02_telework_session_idle_reauth_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 6]`
- **Control Objective:** Telework 8-Hour Max Session & 30-Minute Idle Re-Authentication (NIST SP 800-46r2 Sec 3.3.1)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_03_dmz_remote_access_server_placement.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Control Objective:** Dedicated DMZ Remote Access Server Placement & Perimeter Isolation (NIST SP 800-46r2 Sec 3.1 & 3.2)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_04_byod_external_network_segmentation.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2, 3]`
- **Control Objective:** BYOD & Third-Party External Segmented Network Isolation (NIST SP 800-46r2 Sec 2.3 & 2.4)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_05_rdp_vnc_direct_exposure_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Control Objective:** Decentralized RDP/VNC Direct Exposure Blocker & VDI Portal Gate (NIST SP 800-46r2 Sec 2.2.2 & 2.2.3)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_06_nac_endpoint_health_quarantine.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 4]`
- **Control Objective:** Network Access Control (NAC) Device Health & Patch Quarantine Gate (NIST SP 800-46r2 Sec 3.3.2)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_07_thick_client_dns_gateway_lock.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Control Objective:** Thick Remote Client Hardcoded DNS & VPN Gateway Pinning (NIST SP 800-46r2 Sec 3.4)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_08_access_tiers_gfe_byod_kiosk.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3, 4]`
- **Control Objective:** Telework Device Category Access Tiers & Kiosk Blocker (NIST SP 800-46r2 Sec 4 & Table 5-1)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_09_telework_pc_firewall_patch_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 4, 6]`
- **Control Objective:** Telework PC Multi-Policy Personal Firewall & Pre-Travel Patching (NIST SP 800-46r2 Sec 4.1 & SP 800-40r4)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_10_pc_15min_session_lock_read_only_boot.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Control Objective:** Telework PC 15-Minute Session Locking & Read-Only Bootable Media (NIST SP 800-46r2 Sec 4.1)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_11_full_disk_encryption_no_sleep.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Control Objective:** Full Disk Encryption & Full Shutdown Over Sleep Mode (NIST SP 800-46r2 Sec 4.3.1 & SP 800-111)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_12_bare_metal_vs_hosted_vm_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Control Objective:** BYOD Bare-Metal Hypervisor vs Hosted OS VM Isolation (NIST SP 800-46r2 Sec 4.3.2 & SP 800-125)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_13_encrypted_telework_backup_vault.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Control Objective:** Mandatory Encrypted Local & Remote Telework Backups (NIST SP 800-46r2 Sec 4.3.3)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_14_wpan_bluetooth_voip_fips_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Control Objective:** WPAN Bluetooth Auto-Disable & FIPS 140-3 VoIP Encryption (NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_15_system_security_plan_five_pillars.py`
- **Linked Notes:** `Subject-02 -> Notes [5, 6]`
- **Control Objective:** Telework System Security Plan (SSP) Five Pillars & Incident Plan (NIST SP 800-46r2 Sec 5.2 & SP 800-61r2)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_16_prototype_testing_default_revert_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Control Objective:** Pre-Production Prototype Validation & Insecure Default Revert Blocker (NIST SP 800-46r2 Sec 5.3)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_17_ntp_clock_sync_log_integrity.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Control Objective:** Gateway & Server NTP Clock Synchronization for Log Timestamps (NIST SP 800-46r2 Sec 5.4 & SP 800-92)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_18_vuln_scan_pentest_cadence_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Control Objective:** Continuous Telework Vulnerability Scanning & Pen-Test Cadence (NIST SP 800-46r2 Sec 5.4 & SP 800-115)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_19_selective_byod_data_scrubbing.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5]`
- **Control Objective:** Selective BYOD Enterprise Data Scrubbing Without Personal Wipe (NIST SP 800-46r2 Sec 5.5)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

## `code_20_loaner_leased_media_sanitization.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Control Objective:** Loaner Device & Leased Server Sanitization Including Registry Purge (SP 800-46r2 Sec 5.5 & SP 800-88r1)
- **Execution & Kill-Switch:** Run `verify_account_lock()` first, invoke the primary guard function with hardened parameters, and execute `cleanup_resources()` for immediate LIFO teardown during incidents.

