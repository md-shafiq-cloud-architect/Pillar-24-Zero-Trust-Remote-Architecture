# Subject-24: জিরো ট্রাস্ট ও রিমোট আর্কিটেকচার — সম্পূর্ণ বাংলা অপারেশন ম্যানুয়াল

প্রতিটি কোডের সহজ বাংলা অপারেশনাল গাইড, সিকিউরিটি লক, ইনপুট-আউটপুট প্রবাহ, এরর সমাধান এবং বিপদে ডিসকানেক্ট (Kill-Switch) নির্দেশিকা।
> **English Architect X-Ray:** See `README.md` for deep English technical architecture & interview Q&A.

## `code_01_verified_access_trust_provider.py`
- **সোর্স নোট:** `Subject-24 -> Notes [1, 2, 3]`
- **কী ও কেন:** জিরো ট্রাস্ট প্রাসাদের প্রধান পরিচয় যাচাই কেন্দ্র (OIDC Trust Provider); এটি না থাকলে শুধু অফিসের নেটওয়ার্কে ঢুকেই হ্যাকার সব সার্ভারে ঘুরে বেড়াতে পারবে।
- **কোন দরজায় তালা:** বিনা পরিচয়ে নেটওয়ার্কে ঢোকার দরজায় এবং কাঁচা http:// আইডিপি ডোমেইনে কড়া তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** অফিসের issuer_host ইনপুট নেয় -> অ্যাকাউন্ট লক ও প্যাগিনেটর চেক করে -> VerifiedAccessTrustProviderId (vatp-...) আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** ভুল অ্যাকাউন্টে PermissionError, http:// দিলে ValueError, কোটা পূর্ণ হলে ClientError দেয়।
- **কানেকশন ও Kill-Switch:** deploy_trust_provider(issuer_host='তোমার-idp.com') চালিয়ে vatp আইডিটি code_02-তে যুক্ত করবে; বিপদে cleanup_resources() চালালে লগইন বন্ধ হবে।

## `code_02_verified_access_endpoint_pep.py`
- **সোর্স নোট:** `Subject-24 -> Notes [2, 3, 4]`
- **কী ও কেন:** অ্যাপ্লিকেশনের মূল দরজার সশস্ত্র দারোয়ান (PEP); প্রতি সেশনে Cedar পলিসি চেক করে ভেতরের লোড ব্যালেন্সারে ঢুকতে দেয়।
- **কোন দরজায় তালা:** ওয়াইল্ডকার্ড ডোমেইন (0.0.0.0), এনক্রিপশনহীন HTTP ও আনভেরিফায়েড ইমেইল সেশনের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** অ্যাপ ডোমেইন ও ACM সার্টিফিকেট ARN নেয় -> Instance -> Group -> HTTPS Endpoint বানিয়ে vae-... আইডি আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** সার্টিফিকেট ARN ভুল হলে ValueError, লোড ব্যালেন্সার বা সাবনেট ভুল হলে ClientError দেয়।
- **কানেকশন ও Kill-Switch:** deploy_pep_endpoint() চালিয়ে পাওয়া এন্ডপয়েন্ট ডোমেইন Route53 DNS-এ CNAME করবে; বিপদে cleanup_resources() চালালে সব সংযোগ কাটবে।

## `code_03_verified_permissions_policy_engine.py`
- **সোর্স নোট:** `Subject-24 -> Notes [2, 3, 5]`
- **কী ও কেন:** জিরো ট্রাস্ট প্রাসাদের প্রধান বিচারক (Dynamic PDP); অ্যাপ কোডে হার্ডকোডেড পারমিশন না রেখে কেন্দ্রীয় Cedar স্টোর থেকে রায় দেয়।
- **কোন দরজায় তালা:** MFA ছাড়া লগইন বা আনফিট ডিভাইস থেকে গোপন ভল্ট (ReadVault) পড়ার দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** mfa_verified ও device_compliant ইনপুট নেয় -> STRICT Policy Store বানায় -> is_authorized কল করে ALLOW/DENY যাচাই করে।
- **সম্ভাব্য এরর ও সমাধান:** MFA বা ডিভাইস False হলে ValueError, পলিসি না মিললে PermissionError দেয়।
- **কানেকশন ও Kill-Switch:** ব্যাকএন্ড এপিআই গেটওয়ে বা Lambda অথরাইজারে evaluate_zero_trust_decision() বসাবে; বিপদে cleanup_resources() চালাবে।

## `code_04_vpc_lattice_microsegmentation.py`
- **সোর্স নোট:** `Subject-24 -> Notes [2, 3, 13]`
- **কী ও কেন:** প্রাসাদের ভেতরের কক্ষগুলোর মাঝখানের দেয়াল বা মাইক্রো-সেগমেন্টেশন গার্ড (VPC Lattice); এক সার্ভার হ্যাক হলে পাশের সার্ভিসে যাওয়া আটকায়।
- **কোন দরজায় তালা:** বিনা পরিচয়ে বা বাইরের AWS অর্গানাইজেশন থেকে ইন্টারনাল এপিআই কল করার দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** এনক্লেভ নেটওয়ার্কের নাম নেয় -> AWS_IAM অথেনটিকেশন ও aws:PrincipalOrgID পলিসি বসিয়ে ServiceNetworkId (sn-...) দেয়।
- **সম্ভাব্য এরর ও সমাধান:** বিনা অথেনটিকেশনে চালালে ValueError, ভুল পলিসি JSON দিলে ClientError দেয়।
- **কানেকশন ও Kill-Switch:** build_microsegmented_enclave() চালিয়ে পাওয়া sn আইডির সাথে ECS/EKS সার্ভিস যুক্ত করবে; বিপদে cleanup_resources() চালাবে।

## `code_05_control_data_plane_isolation.py`
- **সোর্স নোট:** `Subject-24 -> Notes [1, 3, 4]`
- **কী ও কেন:** রাজদরবার (Control Plane) ও সাধারণ চলাচলের রাস্তা (Data Plane) আলাদা করার দেয়াল; অ্যাপ সার্ভার হ্যাক হলেও কন্ট্রোল রুম নিরাপদ থাকে।
- **কোন দরজায় তালা:** যেকোনো ওপেন 0.0.0.0/0 বা /0 পোর্টের দরজায় তালা দেয় এবং শুধু নির্দিষ্ট প্রাইভেট CIDR থেকে ৪৪৩ পোর্ট খোলা রাখে।
- **কাজের প্রবাহ (Input -> Output):** ingress_cidr ইনপুট নেয় -> আলাদা VPC ও দুটি Security Group (Control/Data Plane) বানিয়ে আইডিগুলো আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** 0.0.0.0/0 দিলে ValueError, VPC লিমিট পূর্ণ হলে ClientError দেয়।
- **কানেকশন ও Kill-Switch:** isolate_control_and_data_planes() চালিয়ে পাওয়া SG গুলো অ্যাপ ও পলিসি সার্ভারে বসাবে; বিপদে cleanup_resources() চালাবে।

## `code_06_contextual_trust_score_guard.py`
- **সোর্স নোট:** `Subject-24 -> Notes [2, 3, 4]`
- **কী ও কেন:** প্রাসাদের প্রধান গোয়েন্দা ও নম্বর কাটার মেশিন (Contextual Trust Algorithm + GuardDuty); আচরণ সন্দেহজনক হলেই সেশন বাতিল করে।
- **কোন দরজায় তালা:** অস্বাভাবিক আচরণ বা অ্যাক্টিভ থ্রেট ফাউন্ডিং থাকলে স্কোর কমিয়ে সেশনের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** base_score, anomaly_penalty ও GuardDuty ফাইন্ডিং হিসাব করে স্কোর ৭৫-এর নিচে নামলে সেশন ব্লক করে, নতুবা VERIFIED দেয়।
- **সম্ভাব্য এরর ও সমাধান:** স্কোর ৭৫-এর নিচে নামলে ValueError (Session Revoked), ডিটেক্টর কোটা পূর্ণ হলে ClientError দেয়।
- **কানেকশন ও Kill-Switch:** প্রতি এপিআই রিকোয়েস্টের আগে evaluate_contextual_trust_score() বসাবে; বিপদে cleanup_resources() চালাবে।

## `code_07_spiffe_workload_mtls_guard.py`
- **সোর্স নোট:** `Subject-24 -> Notes [3, 13]`
- **কী ও কেন:** ক্লাউড-নেটিভ মাইক্রোসার্ভিসের ডিজিটাল পরিচয়পত্র (SPIFFE) ও Sidecar Proxy mTLS দেহরক্ষী (NIST SP 800-207A & 233)।
- **কোন দরজায় তালা:** সঠিক spiffe:// আইডি ছাড়া বা এনক্রিপশনহীন (non-mTLS) মাইক্রোসার্ভিস যোগাযোগের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** spiffe_id ও mtls_strict ইনপুট নেয় -> ECS টাস্কের জন্য ক্রিপ্টোগ্রাফিক ট্যাগসহ IAM Role বানিয়ে ARN আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** ভুল spiffe:// ফরম্যাট বা mtls_strict=False দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** register_spiffe_workload() চালিয়ে পাওয়া Role ARN তোমার ECS/EKS সার্ভিস অ্যাকাউন্টে যুক্ত করবে; বিপদে cleanup_resources() চালাবে।

## `code_08_multicloud_satellite_direct_zta.py`
- **সোর্স নোট:** `Subject-24 -> Notes [4, 13]`
- **কী ও কেন:** শাখা অফিস ও মাল্টি-ক্লাউডের জন্য পুরনো VPN ঘুরপথ বাদ দিয়ে সরাসরি ক্লাউডে (Direct-to-Cloud) নিরাপদ প্রবেশপথ।
- **কোন দরজায় তালা:** পুরনো VPN ব্যাকহল ট্রাফিক এবং ExternalId ছাড়া ক্রস-ক্লাউড অনুপ্রবেশের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** external_cloud_id নেয় -> ExternalId কন্ডিশন ও ১ ঘণ্টার সেশন লিমিটসহ মাল্টি-ক্লাউড ফেডারেটেড রোল বানায়।
- **সম্ভাব্য এরর ও সমাধান:** use_legacy_vpn=True বা ফাঁকা ক্লাউড আইডি দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** configure_multicloud_direct_trust() চালিয়ে GCP/Azure ওয়ার্কলোড ফেডারেশনে যুক্ত করবে; বিপদে cleanup_resources() চালাবে।

## `code_09_contractor_federated_db_isolation.py`
- **সোর্স নোট:** `Subject-24 -> Notes [4]`
- **কী ও কেন:** বাইরের কন্ট্রাক্টর বা পার্টনারকে শুধু নির্দিষ্ট শেয়ার্ড ডেটাবেসে (DB1) ঢুকতে দিয়ে ভেতরের সব সিস্টেম আড়াল রাখার গার্ড।
- **কোন দরজায় তালা:** অফিসের ইন্টারনাল ডেটাবেস (DB2) এবং ইন্টারনাল নেটওয়ার্ক স্ক্যান করার দরজায় Explicit Deny তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** target_db ইনপুট নেয় -> শুধু db1-shared-এর রিড-অনলি অ্যাক্সেসসহ ১ ঘণ্টার স্কোপড রোল বানায়।
- **সম্ভাব্য এরর ও সমাধান:** অন্য ডেটাবেস বা LAN স্ক্যান চাইলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** provision_partner_scoped_access() চালিয়ে পার্টনার ফেডারেশন আইডিপিতে যুক্ত করবে; বিপদে cleanup_resources() চালাবে।

## `code_10_immutable_telemetry_tls13_vault.py`
- **সোর্স নোট:** `Subject-24 -> Notes [4, 13]`
- **কী ও কেন:** অপরিবর্তনীয় অডিট লগ ভল্ট ও TLS 1.3 ট্রাফিক মেটাডেটা নিরাপদে রাখার সিন্দুক (S3 Object Lock COMPLIANCE + SP 1800-37)।
- **কোন দরজায় তালা:** কম্প্রোমাইজড অ্যাডমিন বা হ্যাকারের লগ মুছে ফেলা বা রিটেনশন কমানোর দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** retention_days (>=90) নেয় -> Object Lock COMPLIANCE মোডসহ S3 ভল্ট বাকেট তৈরি করে নাম আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** Object Lock বন্ধ বা ৯০ দিনের কম রিটেনশন দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** create_immutable_telemetry_vault() চালিয়ে CloudTrail ও VPC Flow Logs এই বাকেটে পাঠাবে।

## `code_11_npe_confused_deputy_guard.py`
- **সোর্স নোট:** `Subject-24 -> Notes [4, 5, 13]`
- **কী ও কেন:** মানুষ নয় এমন বট বা অটোমেশন সার্ভিসের (Non-Person Entity) জন্য Confused Deputy আক্রমণ প্রতিরোধক বর্ম।
- **কোন দরজায় তালা:** aws:SourceAccount লক ছাড়া এবং অতিরিক্ত দীর্ঘমেয়াদী সার্ভিস অ্যাকাউন্ট টোকেনের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** agent_name নেয় -> নিজস্ব অ্যাকাউন্ট কন্ডিশন ও ৩৬০০ সেকেন্ডের সেশন লিমিটসহ NPE রোল বানায়।
- **সম্ভাব্য এরর ও সমাধান:** SourceAccount লক না থাকলে বা ভুল প্রিফিক্স দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** provision_hardened_npe() চালিয়ে অটোমেশন স্ক্রিপ্ট ও Lambda ফাংশনে যুক্ত করবে; বিপদে cleanup_resources() চালাবে।

## `code_12_mobile_posture_root_quarantine.py`
- **সোর্স নোট:** `Subject-24 -> Notes [7, 8, 9]`
- **কী ও কেন:** রিমোট কর্মীদের মোবাইলের স্বাস্থ্য পরীক্ষা (MDM/MTD Device Posture) ও রুট/জেলব্রেক কোয়ারেন্টাইন গার্ড (NIST SP 800-124r2)।
- **কোন দরজায় তালা:** রুটেড, জেলব্রোকেন বা সিকিউরিটি প্যাচহীন মোবাইল থেকে অফিসের সার্ভারে ঢোকার দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** device_id, is_rooted ও os_patched নেয় -> কমপ্লায়েন্স যাচাই করে SSM প্যারামিটারে TRUSTED স্ট্যাটাস সেভ করে।
- **সম্ভাব্য এরর ও সমাধান:** ডিভাইস রুটেড বা আনপ্যাচড হলে ValueError দিয়ে কোয়ারেন্টাইন করে।
- **কানেকশন ও Kill-Switch:** MDM ওয়েবхуক থেকে enforce_mobile_device_posture() কল করে Policy Engine-এর সাথে যুক্ত করবে।

## `code_13_rogue_cert_mitm_eavesdrop_blocker.py`
- **সোর্স নোট:** `Subject-24 -> Notes [8, 9]`
- **কী ও কেন:** পাবলিক কফি-শপ WiFi-এ আড়িপাতা (MitM) ও ভুয়া রুট সার্টিফিকেট ইনস্টল করে ডেটা চুরি ঠেকানোর বর্ম।
- **কোন দরজায় তালা:** ভুয়া রুট CA প্রোফাইল এবং দুর্বল TLS 1.0/1.1 কানেকশনের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** মোবাইল এপিআই ডোমেইন ও TLS ভার্সন নেয় -> ECDSA সার্টিফিকেট পিনিং যাচাই করে ACM ARN আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** rogue_ca=True বা দুর্বল TLS দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** validate_mobile_tls_pinning() চালিয়ে মোবাইল অ্যাপের Certificate Pinning কনফিগে যুক্ত করবে।

## `code_14_mam_app_vetting_allowlist.py`
- **সোর্স নোট:** `Subject-24 -> Notes [9, 10]`
- **কী ও কেন:** মোবাইল অ্যাপ ভেটিং ও অনুমোদিত অ্যাপ লিস্ট (MAM Allowlist) গার্ড; ম্যালওয়্যার বা সাইডলোডেড অ্যাপ আটকায়।
- **কোন দরজায় তালা:** অফিশিয়াল স্টোরের বাইরের সাইডলোডেড অ্যাপ এবং ভুয়া SHA-256 হ্যাশযুক্ত অ্যাপের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** app_id ও ৬৪-অক্ষরের SHA-256 ডাইজেস্ট নেয় -> যাচাই করে SSM MAM Allowlist-এ সেভ করে।
- **সম্ভাব্য এরর ও সমাধান:** sideloaded=True বা ভুল হ্যাশ দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** CI/CD অ্যাপ বিল্ড পাইপলাইনে approve_vetted_mobile_app() যুক্ত করে অটোমেটিক অনুমোদন দেবে।

## `code_15_vmi_remote_sandbox_guard.py`
- **সোর্স নোট:** `Subject-24 -> Notes [3, 9]`
- **কী ও কেন:** ভার্চুয়াল মোবাইল ইনফ্রাস্ট্রাকচার (VMI) স্যান্ডবক্স; ফোনে কোনো অফিস ডেটা সেভ না রেখে ক্লাউড থেকে স্ক্রিন স্ট্রিম করে।
- **কোন দরজায় তালা:** ব্যক্তিগত ফোনে ফাইল ডাউনলোড এবং ক্লিপবোর্ড কপি-পেস্ট করে ডেটা পাচারের দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** session_id নেয় -> লোকাল স্টোরেজ ও ক্লিপবোর্ড ব্লক করে VMI স্যান্ডবক্স পলিসি চালু করে।
- **সম্ভাব্য এরর ও সমাধান:** ডাউনলোড বা ক্লিপবোর্ড চালু করতে চাইলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** AWS AppStream / WorkSpaces লঞ্চ হওয়ার আগে launch_vmi_sandbox_policy() চালিয়ে সেশন লক করবে।

## `code_16_hardware_fips_lockscreen_guard.py`
- **সোর্স নোট:** `Subject-24 -> Notes [8, 9]`
- **কী ও কেন:** সাপ্লাই-চেইন হার্ডওয়্যার FIPS 140-3 যাচাই এবং লক-স্ক্রিন গোপনীয়তা গার্ড।
- **কোন দরজায় তালা:** নন-FIPS হার্ডওয়্যার, ৫ মিনিটের বেশি আইডল টাইমআউট এবং লক-স্ক্রিনে OTP নোটিফিকেশন দেখানোর দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** cmvp_validated, idle_timeout_sec ও show_lock_notif নেয় -> হার্ডওয়্যার বেসলাইন প্যারামিটার সেভ করে।
- **সম্ভাব্য এরর ও সমাধান:** CMVP মিথ্যা হলে বা লক-স্ক্রিন দুর্বল হলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** নতুন মোবাইল এনরোলমেন্টের সময় verify_hardware_and_lockscreen() চালিয়ে হার্ডওয়্যার যাচাই করবে।

## `code_17_emm_admin_phishing_mfa_lock.py`
- **সোর্স নোট:** `Subject-24 -> Notes [8, 10]`
- **কী ও কেন:** EMM অ্যাডমিন অ্যাকাউন্ট হাইজ্যাক করে পুরো অফিসের সব ফোন একসাথে রিমোট-ওয়াইপ (Mass Wipe) করা ঠেকানোর বর্ম।
- **কোন দরজায় তালা:** ফিশিং-প্রতিরোধী হার্ডওয়্যার MFA ছাড়া বা ১৫ মিনিটের পুরোনো সেশন দিয়ে রিমোট-ওয়াইপ কমান্ড চালানোর দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** mfa_enforced ও max_mfa_age (<=900s) নেয় -> AAL3 কন্ডিশনসহ IAM পলিসি বানিয়ে ARN আউটপুট দেয়।
- **সম্ভাব্য এরর ও সমাধান:** MFA না থাকলে বা ৯০০ সেকেন্ডের বেশি বয়স হলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** deploy_emm_admin_mfa_policy() চালিয়ে সব EMM অ্যাডমিন গ্রুপে যুক্ত করবে।

## `code_18_byod_cope_personal_sync_blocker.py`
- **সোর্স নোট:** `Subject-24 -> Notes [8, 10, 11]`
- **কী ও কেন:** BYOD ও COPE ফোনে অফিসের ওয়ার্ক কন্টেইনার আলাদা রাখা এবং ব্যক্তিগত ইমেইল বা USB সিঙ্ক বন্ধ রাখার গার্ড।
- **কোন দরজায় তালা:** ব্যক্তিগত ইমেইলে অফিস ফাইল সিঙ্ক করা এবং USB কেবল দিয়ে ডেটা কপি করার দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** ডিসিপ্লিন মোড (GFE/COPE/BYOD/CYOD) নেয় -> ওয়ার্ক কন্টেইনার আইসোলেশন পলিসি সেভ করে।
- **সম্ভাব্য এরর ও সমাধান:** ব্যক্তিগত ইমেইল বা USB সিঙ্ক চালু করতে চাইলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** configure_mobility_profile() চালিয়ে ইউজারের ধরন অনুযায়ী MDM প্রোফাইল পুশ করবে।

## `code_19_cdm_privacy_telemetry_audit.py`
- **সোর্স নোট:** `Subject-24 -> Notes [4, 5, 11]`
- **কী ও কেন:** কর্মীদের ব্যক্তিগত গোপনীয়তা (GDPR / NIST Privacy) বজায় রেখে DHS CDM অ্যাসেট টেলিমেট্রি অডিট করার গার্ড।
- **কোন দরজায় তালা:** কর্মীদের ব্যক্তিগত GPS লোকেশন বা raw PII ডেটা সংগ্রহ করার দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** collect_raw_gps_pii=False ও retention_days (>=90) নেয় -> প্রাইভেসি-সেফ CloudWatch Log Group বানায়।
- **সম্ভাব্য এরর ও সমাধান:** raw GPS/PII সংগ্রহ করতে চাইলে বা ৯০ দিনের কম রিটেনশন দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** create_privacy_safe_cdm_logs() চালিয়ে ডিভাইস ইনভেন্টরি ও প্যাচ লগ পাঠাবে।

## `code_20_nist_800_88_cryptographic_erase.py`
- **সোর্স নোট:** `Subject-24 -> Notes [9, 11, 12]`
- **কী ও কেন:** পুরোনো মোবাইল বা কর্মী চাকরি ছাড়লে NIST SP 800-88 নিয়মে KMS এনক্রিপশন কী ধ্বংস করে স্থায়ী Cryptographic Erase করার গার্ড।
- **কোন দরজায় তালা:** ফ্ল্যাশ মেমোরিতে অকার্যকর ডিগাউসিং ব্যবহার এবং অবসরপ্রাপ্ত ফোন থেকে ডেটা রিকভারির দরজায় তালা দেয়।
- **কাজের প্রবাহ (Input -> Output):** pending_days (৭-৩০ দিন) নেয় -> KMS কী তৈরি করে স্থায়ী ডিলিশন শিডিউল করে এবং DeletionDate দেয়।
- **সম্ভাব্য এরর ও সমাধান:** ডিগাউসিং চাইলে বা ৭-৩০ দিনের বাইরে উইন্ডো দিলে ValueError দেয়।
- **কানেকশন ও Kill-Switch:** অফবোর্ডিং ওয়ার্কফ্লোতে execute_cryptographic_erase() কল করে কন্টেইনার কী ধ্বংস করবে।

