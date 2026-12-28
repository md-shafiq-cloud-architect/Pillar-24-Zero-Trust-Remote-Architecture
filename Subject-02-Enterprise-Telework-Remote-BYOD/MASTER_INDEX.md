# MASTER INDEX: Subject-02-Enterprise-Telework-Remote-BYOD

| Script | Linked Notes | NIST Control & Topic |
| :--- | :--- | :--- |
| [`code_01_telework_split_tunneling_blocker.py`](./code_01_telework_split_tunneling_blocker.py) | `Subject-02 -> Notes [2, 3, 6]` | Telework VPN Split-Tunneling Blocker & Full-Tunnel Enforcement (NIST SP 800-46r2 Sec 3.3.3) |
| [`code_02_telework_session_idle_reauth_guard.py`](./code_02_telework_session_idle_reauth_guard.py) | `Subject-02 -> Notes [3, 6]` | Telework 8-Hour Max Session & 30-Minute Idle Re-Authentication (NIST SP 800-46r2 Sec 3.3.1) |
| [`code_03_dmz_remote_access_server_placement.py`](./code_03_dmz_remote_access_server_placement.py) | `Subject-02 -> Notes [1, 3]` | Dedicated DMZ Remote Access Server Placement & Perimeter Isolation (NIST SP 800-46r2 Sec 3.1 & 3.2) |
| [`code_04_byod_external_network_segmentation.py`](./code_04_byod_external_network_segmentation.py) | `Subject-02 -> Notes [1, 2, 3]` | BYOD & Third-Party External Segmented Network Isolation (NIST SP 800-46r2 Sec 2.3 & 2.4) |
| [`code_05_rdp_vnc_direct_exposure_blocker.py`](./code_05_rdp_vnc_direct_exposure_blocker.py) | `Subject-02 -> Notes [2]` | Decentralized RDP/VNC Direct Exposure Blocker & VDI Portal Gate (NIST SP 800-46r2 Sec 2.2.2 & 2.2.3) |
| [`code_06_nac_endpoint_health_quarantine.py`](./code_06_nac_endpoint_health_quarantine.py) | `Subject-02 -> Notes [2, 3, 4]` | Network Access Control (NAC) Device Health & Patch Quarantine Gate (NIST SP 800-46r2 Sec 3.3.2) |
| [`code_07_thick_client_dns_gateway_lock.py`](./code_07_thick_client_dns_gateway_lock.py) | `Subject-02 -> Notes [3]` | Thick Remote Client Hardcoded DNS & VPN Gateway Pinning (NIST SP 800-46r2 Sec 3.4) |
| [`code_08_access_tiers_gfe_byod_kiosk.py`](./code_08_access_tiers_gfe_byod_kiosk.py) | `Subject-02 -> Notes [1, 3, 4]` | Telework Device Category Access Tiers & Kiosk Blocker (NIST SP 800-46r2 Sec 4 & Table 5-1) |
| [`code_09_telework_pc_firewall_patch_guard.py`](./code_09_telework_pc_firewall_patch_guard.py) | `Subject-02 -> Notes [3, 4, 6]` | Telework PC Multi-Policy Personal Firewall & Pre-Travel Patching (NIST SP 800-46r2 Sec 4.1 & SP 800-40r4) |
| [`code_10_pc_15min_session_lock_read_only_boot.py`](./code_10_pc_15min_session_lock_read_only_boot.py) | `Subject-02 -> Notes [4]` | Telework PC 15-Minute Session Locking & Read-Only Bootable Media (NIST SP 800-46r2 Sec 4.1) |
| [`code_11_full_disk_encryption_no_sleep.py`](./code_11_full_disk_encryption_no_sleep.py) | `Subject-02 -> Notes [4]` | Full Disk Encryption & Full Shutdown Over Sleep Mode (NIST SP 800-46r2 Sec 4.3.1 & SP 800-111) |
| [`code_12_bare_metal_vs_hosted_vm_guard.py`](./code_12_bare_metal_vs_hosted_vm_guard.py) | `Subject-02 -> Notes [4]` | BYOD Bare-Metal Hypervisor vs Hosted OS VM Isolation (NIST SP 800-46r2 Sec 4.3.2 & SP 800-125) |
| [`code_13_encrypted_telework_backup_vault.py`](./code_13_encrypted_telework_backup_vault.py) | `Subject-02 -> Notes [4]` | Mandatory Encrypted Local & Remote Telework Backups (NIST SP 800-46r2 Sec 4.3.3) |
| [`code_14_wpan_bluetooth_voip_fips_guard.py`](./code_14_wpan_bluetooth_voip_fips_guard.py) | `Subject-02 -> Notes [4, 5, 6]` | WPAN Bluetooth Auto-Disable & FIPS 140-3 VoIP Encryption (NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1) |
| [`code_15_system_security_plan_five_pillars.py`](./code_15_system_security_plan_five_pillars.py) | `Subject-02 -> Notes [5, 6]` | Telework System Security Plan (SSP) Five Pillars & Incident Plan (NIST SP 800-46r2 Sec 5.2 & SP 800-61r2) |
| [`code_16_prototype_testing_default_revert_guard.py`](./code_16_prototype_testing_default_revert_guard.py) | `Subject-02 -> Notes [5]` | Pre-Production Prototype Validation & Insecure Default Revert Blocker (NIST SP 800-46r2 Sec 5.3) |
| [`code_17_ntp_clock_sync_log_integrity.py`](./code_17_ntp_clock_sync_log_integrity.py) | `Subject-02 -> Notes [5]` | Gateway & Server NTP Clock Synchronization for Log Timestamps (NIST SP 800-46r2 Sec 5.4 & SP 800-92) |
| [`code_18_vuln_scan_pentest_cadence_guard.py`](./code_18_vuln_scan_pentest_cadence_guard.py) | `Subject-02 -> Notes [5]` | Continuous Telework Vulnerability Scanning & Pen-Test Cadence (NIST SP 800-46r2 Sec 5.4 & SP 800-115) |
| [`code_19_selective_byod_data_scrubbing.py`](./code_19_selective_byod_data_scrubbing.py) | `Subject-02 -> Notes [4, 5]` | Selective BYOD Enterprise Data Scrubbing Without Personal Wipe (NIST SP 800-46r2 Sec 5.5) |
| [`code_20_loaner_leased_media_sanitization.py`](./code_20_loaner_leased_media_sanitization.py) | `Subject-02 -> Notes [4, 5, 6]` | Loaner Device & Leased Server Sanitization Including Registry Purge (SP 800-46r2 Sec 5.5 & SP 800-88r1) |
