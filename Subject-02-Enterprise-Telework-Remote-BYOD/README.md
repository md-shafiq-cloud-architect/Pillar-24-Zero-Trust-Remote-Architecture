# Subject-02: Enterprise Telework, Remote Access & BYOD Security (Deep Architect X-Ray)

Production-hardened AWS guardrails mapped to **NIST SP 800-46 Rev. 2** & 2022–2026 companion standards (**FIPS 140-3, SP 800-63-4, SP 800-124r2, SP 800-40r4, SP 800-53r5, CSF 2.0**) (`HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`).
> **Production Operation Manual:** See [`OPERATION_MANUAL.md`](./OPERATION_MANUAL.md).

## `code_01_telework_split_tunneling_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 3.3.3 Full-Tunnel Client VPN enforcement prohibiting split-tunneling network bridges. Trade-off: higher central gateway bandwidth load. Q1: Why block split tunneling? Stops attackers bridging untrusted home WiFi into corporate LAN. Q2: Why mutual cert auth? Verifies both endpoint and gateway.

## `code_02_telework_session_idle_reauth_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 3.3.1 & SP 800-63-4 Phishing-Resistant MFA with max 8h session and 30m idle re-authentication. Trade-off: periodic re-login friction. Q1: Why 30m idle timeout? Limits unattended session hijacking. Q2: Why SP 800-63-4? Enforces FIDO2/Passkey resistance against phishing.

## `code_03_dmz_remote_access_server_placement.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 3.1 & 3.2 Dedicated DMZ Perimeter Gateway placement preventing internal jumping-off attacks. Trade-off: additional DMZ firewall rule upkeep. Q1: Why keep remote servers out of internal LAN? Compromised gateways cannot reach internal hosts directly. Q2: Why dedicated hosts? Prevents co-tenant workload lateral hops.

## `code_04_byod_external_network_segmentation.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2, 3]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 2.3 & 2.4 External quarantine VPC & Security Group isolating BYOD/third-party devices from core LAN and peer endpoints. Trade-off: extra proxy hops for internal resources. Q1: Why block peer-to-peer BYOD traffic? Prevents one infected personal laptop attacking others. Q2: Why isolate outside DMZ? Protects core enterprise reputation and assets.

## `code_05_rdp_vnc_direct_exposure_blocker.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 2.2.2 & 2.2.3 Blocks decentralized RDP (3389) and VNC (5900) ports in favor of centralized HTTPS VDI Portals. Trade-off: VDI infrastructure sizing. Q1: Why avoid direct RDP? Decentralized PCs bypass perimeter IDS visibility. Q2: How do VDI portals help? Ephemeral sessions destroy state on logout.

## `code_06_nac_endpoint_health_quarantine.py`
- **Linked Notes:** `Subject-02 -> Notes [2, 3, 4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 3.3.2 Network Access Control (NAC) posture check verifying active antimalware and current OS patches before granting access. Trade-off: agent telemetry overhead. Q1: Why not trust NAC blindly? Sophisticated rootkits can spoof checks; pair with quarantine VLANs. Q2: What happens on failure? Host is routed to remediation quarantine.

## `code_07_thick_client_dns_gateway_lock.py`
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 3.4 Thick remote client profile pinning internal enterprise DNS and VPN gateway IP while forcing full-tunnel routing. Trade-off: manual client profile updates on IP change. Q1: Why thick over thin browser clients? Captures all OS traffic and prevents public DNS hijacking.

## `code_08_access_tiers_gfe_byod_kiosk.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 3, 4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4 & Table 5-1 Device-tier access control blocking unknown/hotel kiosk PCs and restricting BYOD from high-sensitivity PII. Trade-off: strict GFE issuance for PII roles. Q1: Why block hotel kiosks? Unmanaged public terminals harbor keyloggers. Q2: How are tiers split? GFE gets full PII; BYOD gets low-sensitivity portals.

## `code_09_telework_pc_firewall_patch_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [3, 4, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4.1 & SP 800-40r4 Multi-policy personal firewall, pre-travel OS patching, and non-admin daily user privilege baseline. Trade-off: separate admin elevation workflow. Q1: Why patch before travel? Untrusted hotel networks exploit unpatched services immediately. Q2: Why multi-policy firewall? Adapts rules between home and public WiFi.

## `code_10_pc_15min_session_lock_read_only_boot.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4.1 Enforces max 15-minute PC idle screen locking and read-only bootable OS media for high-risk travel. Trade-off: read-only media prevents local file persistence. Q1: Why 15m screen lock? Stops physical shoulder-surfing in cafes. Q2: Why read-only boot media? Guarantees malware cannot persist across reboots.

## `code_11_full_disk_encryption_no_sleep.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4.3.1 & SP 800-111 Full Disk Encryption paired with mandatory full shutdown (Sleep Mode disabled) to protect RAM keys. Trade-off: slower cold boot times. Q1: Why forbid Sleep Mode? Cold-boot and DMA attacks can extract encryption keys from suspended RAM.

## `code_12_bare_metal_vs_hosted_vm_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4.3.2 & SP 800-125 Enforces Type-1 Bare-Metal Hypervisors over Type-2 Hosted VMs on untrusted BYOD PCs. Trade-off: hardware compatibility requirements. Q1: Why Type-1 over Type-2? A compromised personal Host OS can keylog a Type-2 guest VM.

## `code_13_encrypted_telework_backup_vault.py`
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 4.3.3 Enforces AWS KMS encryption on all local and remote telework backup vaults matching source data protection. Trade-off: KMS key management overhead. Q1: Why encrypt backups identically? Unencrypted backups bypass endpoint Full Disk Encryption controls.

## `code_14_wpan_bluetooth_voip_fips_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1 Auto-disables idle WPAN/Bluetooth peripherals and mandates FIPS 140-3 encryption for remote VoIP. Trade-off: manual Bluetooth re-pairing. Q1: Why disable idle Bluetooth? Prevents BlueBorne and wireless peripheral sniffing. Q2: Why FIPS 140-3 VoIP? Stops voice eavesdropping.

## `code_15_system_security_plan_five_pillars.py`
- **Linked Notes:** `Subject-02 -> Notes [5, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.2 & SP 800-61r2 Validates Telework System Security Plan across all 5 pillars (Architecture, Auth, Crypto, Access Control, Endpoint) plus incident plan. Trade-off: upfront design documentation. Q1: Why tie SP 800-61r2? Ensures rapid containment of remote breaches.

## `code_16_prototype_testing_default_revert_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.3 Pre-production 8-point prototype validation gate blocking systems that revert to insecure vendor defaults. Trade-off: staging validation cycle before rollout. Q1: Why check default reverts? Firmware updates often reset hardened firewall or auth settings.

## `code_17_ntp_clock_sync_log_integrity.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.4 & SP 800-92 Enforces NTP clock synchronization (drift <=100ms) across remote gateways for forensic timestamp correlation. Trade-off: redundant NTP server dependency. Q1: Why strict clock sync? Unsynced timestamps break cross-gateway incident timelines.

## `code_18_vuln_scan_pentest_cadence_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.4 & SP 800-115 Enforces <=30-day vulnerability scanning and periodic penetration testing on perimeter remote access servers. Trade-off: scheduled scan window load. Q1: Why test perimeter servers continuously? Remote gateways face constant internet-wide exploit scanning.

## `code_19_selective_byod_data_scrubbing.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.5 Executes selective MDM container data scrubbing on BYOD offboarding while preserving employee personal partitions. Trade-off: strict container separation required upfront. Q1: Why selective scrub over full wipe? Protects personal photos/data and avoids legal liability.

## `code_20_loaner_leased_media_sanitization.py`
- **Linked Notes:** `Subject-02 -> Notes [4, 5, 6]`
- **Architecture & Interview Q&A:** NIST SP 800-46r2 Sec 5.5 & SP 800-88r1 Sanitizes returned loaner devices and leased servers including OS registry purge and KMS cryptographic erase. Trade-off: irreversible key destruction. Q1: Why purge registry? Cached credentials and VPN profiles persist in Windows Registry.

