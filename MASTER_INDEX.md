# MASTER INDEX: Subject-24-Zero-Trust-Remote-Architecture

| File | Linked Notes | Topic |
| :--- | :--- | :--- |
| `code_01_verified_access_trust_provider.py` | `Notes [1, 2, 3]` | Zero Trust Policy Engine & Identity Trust Provider (NIST SP 800-207 Sec 3.1) |
| `code_02_verified_access_endpoint_pep.py` | `Notes [2, 3, 4]` | Zero Trust Policy Enforcement Point & Per-Session PEP (NIST SP 800-207 Sec 2.1 & 3) |
| `code_03_verified_permissions_policy_engine.py` | `Notes [2, 3, 5]` | Dynamic Cedar Policy Engine Decision Point (NIST SP 800-207 Sec 3.1.1 & 3.3) |
| `code_04_vpc_lattice_microsegmentation.py` | `Notes [2, 3, 13]` | Service-to-Service Micro-Segmentation & Enclave PEP (NIST SP 800-207 Sec 3.1.2 & 3.2.2) |
| `code_05_control_data_plane_isolation.py` | `Notes [1, 3, 4]` | Zero-Trust Control Plane vs Data Plane Network Isolation (NIST SP 800-207 Sec 3.4) |
| `code_06_contextual_trust_score_guard.py` | `Notes [2, 3, 4]` | Contextual Trust Algorithm & Continuous Risk Step-Up (NIST SP 800-207 Sec 3.3.1) |
| `code_07_spiffe_workload_mtls_guard.py` | `Notes [3, 13]` | Cloud-Native SPIFFE Workload Identity & Sidecar mTLS (NIST SP 800-207A & SP 800-233) |
| `code_08_multicloud_satellite_direct_zta.py` | `Notes [4, 13]` | Multi-Cloud & Satellite Direct-to-Cloud ZTA Routing (NIST SP 800-207 Sec 4.1 & 4.2) |
| `code_09_contractor_federated_db_isolation.py` | `Notes [4]` | Non-Employee Contractor & Cross-Enterprise DB Isolation (NIST SP 800-207 Sec 4.3 & 4.4) |
| `code_10_immutable_telemetry_tls13_vault.py` | `Notes [4, 13]` | Tamper-Proof ZTA Telemetry Vault & TLS 1.3 Metadata Audit (SP 800-207 Sec 5.5 & SP 1800-37) |
| `code_11_npe_confused_deputy_guard.py` | `Notes [4, 5, 13]` | Non-Person Entity (NPE) & Service Account Confused Deputy Guard (NIST SP 800-207 Sec 5.7) |
| `code_12_mobile_posture_root_quarantine.py` | `Notes [7, 8, 9]` | Mobile Device Posture & Root/Jailbreak Quarantine Guard (NIST SP 800-124r2 Sec 3.1.7 & 4.2.1) |
| `code_13_rogue_cert_mitm_eavesdrop_blocker.py` | `Notes [8, 9]` | Unauthorized Root Certificate & Wireless MitM Eavesdropping Blocker (SP 800-124r2 Sec 3.1.6 & 3.1.8) |
| `code_14_mam_app_vetting_allowlist.py` | `Notes [9, 10]` | Mobile Application Management (MAM) & App Vetting Allowlist Gate (SP 800-124r2 Sec 4.2.2 & 4.2.4) |
| `code_15_vmi_remote_sandbox_guard.py` | `Notes [3, 9]` | Virtual Mobile Infrastructure (VMI) & Remote App Sandboxing (SP 800-124r2 Sec 4.2.5 & SP 800-207 Sec 3.2.4) |
| `code_16_hardware_fips_lockscreen_guard.py` | `Notes [8, 9]` | Supply-Chain FIPS 140-3 Hardware Attestation & Lock-Screen Guard (SP 800-124r2 Sec 3.1.3, 3.1.10 & 4.3.4) |
| `code_17_emm_admin_phishing_mfa_lock.py` | `Notes [8, 10]` | EMM Admin Phishing-Resistant MFA & Wipe Blast-Radius Guard (SP 800-124r2 Sec 3.2.2 & 4.3.13) |
| `code_18_byod_cope_personal_sync_blocker.py` | `Notes [8, 10, 11]` | BYOD vs COPE Deployment Profile & Personal Sync Leakage Blocker (SP 800-124r2 Sec 3.1.12, 5.1.3 & 5.3.4.1) |
| `code_19_cdm_privacy_telemetry_audit.py` | `Notes [4, 5, 11]` | Continuous Diagnostics (CDM) & GDPR-Safe Privacy Telemetry Audit (SP 800-207 Sec 6.2/6.6 & SP 800-124r2 Sec 5.4) |
| `code_20_nist_800_88_cryptographic_erase.py` | `Notes [9, 11, 12]` | NIST SP 800-88 Cryptographic Erase & Remote Device Disposal (SP 800-124r2 Sec 4.3.3 & 5.5) |
