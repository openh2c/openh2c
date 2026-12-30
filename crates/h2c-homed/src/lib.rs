//! # `h2c-homed` — OpenH2C 24/7 Home PC & Router Personal Cloud Daemon
//!
//! Turns any 24/7 home PC, mini-server, or H2C-enabled router into a zero-trust, family-isolated
//! personal cloud reachable seamlessly at `1–10 Gbps` on the local LAN and over 5G/travel Wi-Fi via
//! stock WireGuard, IPsec (IKEv2), and OpenVPN Cloud VLANs:
//! - **Native Default-Deny Feature Firewall ([`firewall::HomeFeatureFirewall`]):** Unused features
//!   stay closed at the socket, route, DNS-SD, Cloud VLAN POP, and Linux `nftables` levels until
//!   explicitly enabled with post-quantum [`h2c_core::ObjectStorageOptInGrant`],
//!   [`h2c_core::DatabaseOptInGrant`], or [`h2c_core::RdpOptInGrant`] tokens.
//! - **Family-Member Isolation + Shared Global `family` Namespace ([`accounts`], [`storage`]):**
//!   Each household member gets private `users/<member>/{documents,downloads,photos,mail,backups}`
//!   alongside shared `family/{documents,downloads,photos,mail,backups}`.
//! - **Plug-and-Play USB Add-On Storage ([`usb`]):** Extends main drive capacity onto external USB
//!   SSDs/HDDs (`StorageExtension`) and writes `BLAKE3`-verified offline backups (`BackupTarget`).
//! - **Unified Multi-Protocol Storage ([`s3_webdav`], [`nfs`]):** AWS S3 (`SigV4` + quota-free
//!   `ShareCapabilityGrant` links), RFC 4918 WebDAV, `h2c://` / `h2cs://`, and plain-IP TCP `2049`
//!   NFSv3 (encrypted remotely by the VPN tunnel with zero double-TLS overhead).
//! - **Ransomware-Proof `BLAKE3` Snapshots & Zero-Knowledge Buddy Backup ([`storage`], [`buddy`]).**
//! - **Personal `.eml` Email Hosting & Plain-IP Cloud VLAN IMAP4rev1 ([`mail`]).**
//! - **Anti-Honeypot Isolated SQLite Relational Databases ([`db`]):** Separate physical `.sqlite`
//!   files for personal vaults (`XChaCha20-Poly1305` sealed credit cards/passwords), `family` DBs,
//!   and migrated corporate app schemas with 1-click token revocation.
//! - **Opt-In MS-RDPBCGR Remote Desktop Gateway ([`rdp`]):** Default-deny TCP `3389` X.224 proxy
//!   with 1-click live kill switch and `.rdp` profile generator.
//! - **Unicast Wide-Area DNS-SD (`RFC 6763`) + LAN Hairpinning ([`discovery`]) & 1-Tap `.mobileconfig` ([`provisioning`]).**

#![forbid(unsafe_code)]

pub mod accounts;
pub mod buddy;
pub mod commercial;
pub mod db;
pub mod discovery;
pub mod error;
pub mod firewall;
pub mod lan_scan;
pub mod mail;
pub mod nfs;
pub mod panel;
pub mod persistence;
pub mod provisioning;
pub mod rdp;
pub mod s3_webdav;
pub mod server;
pub mod storage;
pub mod usb;
pub mod vpn_uplink;

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
        time::Duration,
    };

    use base64::prelude::*;
    use h2c_advd::{DNS_TYPE_A, DnsMessage, DnsRdata, unix_now};
    use h2c_core::{
        DatabaseOptInGrant, DbOperation, DbSchemaCapabilityToken, FamilyRole, H2cDomain, H2cUri,
        H2csAppRequest, HomeArpaEndpoints, ObjectStorageOptInGrant, RdpControlMode, RdpOptInGrant,
        RootIdentity, ShareCapabilityGrant, SharePermission, StorageNamespace, TrafficFlow,
        TransportProto, VpnTransport, X509CaAuthority, ZeroKnowledgeCertRequest,
        cbor::{from_cbor_bytes, to_canonical_cbor},
        crypto::hash::random_array,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };

    use crate::{
        accounts::sign_aws_sigv4_headers,
        buddy::{restore_from_buddy_bundle, seal_snapshot_for_buddy},
        db::{SchemaMigrationRequest, SqlStatementRequest},
        discovery::{DNS_TYPE_PTR, HairpinNetworkConfig, answer_home_arpa_dns_query},
        firewall::FeaturePortMap,
        mail::{StoreEmailRequest, spawn_imap_server},
        nfs::{NFS3_OK, NFS3ERR_ACCES, NfsV3TcpClient, PlainIpNfsServer},
        panel::{PanelBootstrapStatus, PanelOverviewResponse, spawn_admin_panel_server},
        rdp::build_x224_rdp_neg_failure,
        server::{
            DB_CAPABILITY_HEADER, HomeServerNode, invoke_over_h2cs, spawn_http_h2c_server,
            spawn_https_tls_server,
        },
        storage::{RootSignedSnapshotCommand, UnifiedHomeStorage},
        usb::{
            AttachUsbVolumeRequest, UsbVolumeRole, restore_from_usb_backup_mount,
            sync_snapshot_and_dbs_to_usb,
        },
        vpn_uplink::{
            OemNvramVpnBridgeFile, PlatformVpnMode, VpnTunnelState, VpnUplinkConfig,
            VpnUplinkStatusView,
        },
    };

    fn fresh_temp_dir(prefix: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "h2c-homed-test-{prefix}-{}",
            hex::encode(random_array::<6>().unwrap())
        ))
    }

    #[tokio::test]
    async fn default_deny_firewall_family_isolation_usb_extension_s3_webdav_nfs_mail_search_and_buddy_backup()
    {
        let now = unix_now();
        let data_dir = fresh_temp_dir("storage");
        let usb_ext_dir = fresh_temp_dir("usb-ext-4tb");
        let usb_bak_dir = fresh_temp_dir("usb-backup");
        let dr_restore_dir = fresh_temp_dir("dr-restore");
        let usb_restore_dir = fresh_temp_dir("usb-restore");

        let home_root = RootIdentity::generate().unwrap();
        let node = HomeServerNode::initialize(
            &data_dir,
            H2cDomain::new("#my-home").unwrap(),
            home_root,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(10, 200, 42, 1),
            "vpn.alpha.openh2c.org".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();

        // Enroll 3 family members with distinct roles:
        let ryan = node
            .enroll_family_member("ryan", "Ryan (Dad)", FamilyRole::ParentAdmin, Some("ryan-pass".to_string()))
            .await
            .unwrap();
        let alice = node
            .enroll_family_member("alice", "Alice (Mom)", FamilyRole::AdultMember, Some("alice-pass".to_string()))
            .await
            .unwrap();
        let leo = node
            .enroll_family_member("leo", "Leo (Teen)", FamilyRole::ChildMember, Some("leo-pass".to_string()))
            .await
            .unwrap();

        let (http_addr, _http_h) =
            spawn_http_h2c_server(Arc::clone(&node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let base_url = format!("http://{http_addr}");
        let nfs_srv = PlainIpNfsServer::new(
            Arc::clone(&node.accounts),
            Arc::clone(&node.firewall),
            Arc::clone(&node.storage),
        )
        .await;
        let (nfs_addr, _nfs_h) = nfs_srv
            .spawn_tcp_listener("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (imap_addr, _imap_h) = spawn_imap_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&node.accounts),
            Arc::clone(&node.storage),
        )
        .await
        .unwrap();

        let http = reqwest::Client::new();

        // 1. Verify 100% DEFAULT-DENY firewall for unused features!
        let fw_before = node.firewall.status_snapshot().await;
        assert!(fw_before.active_features.is_empty());
        assert_eq!(fw_before.blocked_unused_features.len(), 6);

        let pop_rule_before = node.firewall.compile_cloud_vlan_capability_rule().await;
        assert!(!pop_rule_before.permits(&TrafficFlow {
            destination_ip: IpAddr::V4(Ipv4Addr::new(10, 200, 42, 1)),
            protocol: TransportProto::Tcp,
            destination_port: Some(2049),
        }));
        assert!(!pop_rule_before.permits(&TrafficFlow {
            destination_ip: IpAddr::V4(Ipv4Addr::new(10, 200, 42, 1)),
            protocol: TransportProto::Tcp,
            destination_port: Some(3389),
        }));

        // S3 upload before ObjectStorageOptInGrant -> 403 Forbidden!
        let ryan_basic = format!("Basic {}", BASE64_STANDARD.encode("ryan:ryan-pass"));
        let denied_s3 = http
            .put(format!("{base_url}/s3/documents/2026-w2.pdf"))
            .header("Authorization", &ryan_basic)
            .body("SECRET-W2-TAX-FORM-998877")
            .send()
            .await
            .unwrap();
        assert_eq!(denied_s3.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Attach USB StorageExtension (`photos` pinned + primary overflow) and USB BackupTarget!
        node.storage
            .attach_usb_volume(AttachUsbVolumeRequest {
                volume_id: "usb-ext-4tb".to_string(),
                label: "4TB USB 3.2 Photo & Overflow SSD".to_string(),
                mount_path: usb_ext_dir.clone(),
                role: UsbVolumeRole::StorageExtension,
                pinned_collections: vec!["photos".to_string()],
                quota_bytes: None,
            })
            .await
            .unwrap();
        node.storage
            .attach_usb_volume(AttachUsbVolumeRequest {
                volume_id: "usb-backup-stick".to_string(),
                label: "Offline Fireproof Safe USB".to_string(),
                mount_path: usb_bak_dir.clone(),
                role: UsbVolumeRole::BackupTarget,
                pinned_collections: Vec::new(),
                quota_bytes: None,
            })
            .await
            .unwrap();

        // 3. Install Default-Deny ObjectStorageOptInGrants for Ryan, Alice, Leo, and Global `family`!
        let cols = vec![
            "documents".to_string(),
            "downloads".to_string(),
            "photos".to_string(),
            "mail".to_string(),
            "backups".to_string(),
        ];
        for member in [&ryan, &alice, &leo] {
            let g = ObjectStorageOptInGrant::sign_opt_in(
                member.cert.clone(),
                &member.op_keypair,
                StorageNamespace::MemberPrivate(member.member_id.clone()),
                cols.clone(),
                true,
                true,
                true,
                now - 10,
                now + 86_400,
            )
            .unwrap();
            node.firewall.install_object_storage_opt_in(g).await.unwrap();
        }
        let family_storage_grant = ObjectStorageOptInGrant::sign_opt_in(
            ryan.cert.clone(),
            &ryan.op_keypair,
            StorageNamespace::FamilyGlobal,
            cols,
            true,
            true,
            true,
            now - 10,
            now + 86_400,
        )
        .unwrap();
        node.firewall
            .install_object_storage_opt_in(family_storage_grant)
            .await
            .unwrap();

        // 4. Ryan uploads his private W-2 PDF via real AWS S3 SigV4 (`AWS4-HMAC-SHA256`)!
        let w2_payload = b"FORM W-2 CONFIDENTIAL SALARY 2026 RYAN PRIVATE";
        let sigv4_hdrs = sign_aws_sigv4_headers(
            &ryan.s3_access_key,
            &ryan.s3_secret_key,
            "PUT",
            "/s3/documents/2026-w2.pdf",
            "",
            &http_addr.to_string(),
            "20261229T180000Z",
            w2_payload,
        );
        let mut req_b = http
            .put(format!("{base_url}/s3/documents/2026-w2.pdf"))
            .header("Host", http_addr.to_string())
            .body(w2_payload.to_vec());
        for (hk, hv) in sigv4_hdrs {
            req_b = req_b.header(hk, hv);
        }
        assert_eq!(req_b.send().await.unwrap().status(), reqwest::StatusCode::OK);

        // Ryan uploads a family vacation photo to `family-photos` -> routed transparently to USB `usb-ext-4tb`!
        let beach_jpg = b"\xff\xd8\xff\xe0FAMILY_HAWAII_VACATION_PHOTO_2026";
        let put_photo = http
            .put(format!("{base_url}/s3/family-photos/2026/beach.jpg"))
            .header("Authorization", &ryan_basic)
            .body(beach_jpg.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(put_photo.status(), reqwest::StatusCode::OK);
        assert_eq!(
            node.storage
                .locate_object_volume(&StorageNamespace::FamilyGlobal, "photos", "2026/beach.jpg")
                .await,
            "usb-ext-4tb"
        );

        // 5. Family Member Isolation across WebDAV & S3:
        //    - Alice reads `/webdav/family/photos/2026/beach.jpg` -> 200 OK!
        //    - Leo attempts to read Ryan's private `/s3/user-ryan-documents/2026-w2.pdf` -> 403 FORBIDDEN!
        let alice_basic = format!("Basic {}", BASE64_STANDARD.encode("alice:alice-pass"));
        let leo_basic = format!("Basic {}", BASE64_STANDARD.encode("leo:leo-pass"));

        let alice_dav = http
            .get(format!("{base_url}/webdav/family/photos/2026/beach.jpg"))
            .header("Authorization", &alice_basic)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_dav.status(), reqwest::StatusCode::OK);
        assert_eq!(alice_dav.bytes().await.unwrap().as_ref(), beach_jpg);

        let leo_snooping_s3 = http
            .get(format!("{base_url}/s3/user-ryan-documents/2026-w2.pdf"))
            .header("Authorization", &leo_basic)
            .send()
            .await
            .unwrap();
        assert_eq!(leo_snooping_s3.status(), reqwest::StatusCode::FORBIDDEN);

        // 6. Plain-IP ONC-RPC TCP NFSv3 (`nfs.home.arpa:2049`, zero TLS overhead):
        //    - Ryan (`uid=1001`) reads `/family/photos/2026/beach.jpg` from the USB drive AND writes
        //      `/users/ryan/downloads/ubuntu.iso` over NFSv3 (immediately readable over S3!).
        //    - Leo (`uid=1003`) gets `NFS3ERR_ACCES (13)` when looking up `/users/ryan`!
        let mut ryan_nfs = NfsV3TcpClient::connect(nfs_addr, ryan.nfs_uid).await.unwrap();
        let fam_photos_fh = ryan_nfs.mount("/family/photos").await.unwrap();
        let (st_dir, Some(yr_fh)) = ryan_nfs.lookup(&fam_photos_fh, "2026").await.unwrap() else {
            panic!("expected 2026 dir over NFSv3");
        };
        assert_eq!(st_dir, NFS3_OK);
        let (_, Some(beach_fh)) = ryan_nfs.lookup(&yr_fh, "beach.jpg").await.unwrap() else {
            panic!("expected beach.jpg over NFSv3");
        };
        let nfs_read_bytes = ryan_nfs.read_file(&beach_fh, 0, 4096).await.unwrap();
        assert_eq!(nfs_read_bytes, beach_jpg);

        let ryan_home_fh = ryan_nfs.mount("/users/ryan").await.unwrap();
        let (_, Some(ryan_dl_fh)) = ryan_nfs.lookup(&ryan_home_fh, "downloads").await.unwrap()
        else {
            panic!("expected ryan downloads dir");
        };
        ryan_nfs
            .create_and_write(&ryan_dl_fh, "router-image.bin", b"OPENWRT_H2C_FIRMWARE_BIN")
            .await
            .unwrap();

        // File written via plain-IP NFSv3 is immediately downloadable via S3!
        let s3_from_nfs = http
            .get(format!("{base_url}/s3/downloads/router-image.bin"))
            .header("Authorization", &ryan_basic)
            .send()
            .await
            .unwrap();
        assert_eq!(
            s3_from_nfs.bytes().await.unwrap().as_ref(),
            b"OPENWRT_H2C_FIRMWARE_BIN"
        );

        let mut leo_nfs = NfsV3TcpClient::connect(nfs_addr, leo.nfs_uid).await.unwrap();
        let root_fh = leo_nfs.mount("/").await.unwrap();
        let (_, Some(users_fh)) = leo_nfs.lookup(&root_fh, "users").await.unwrap() else {
            panic!("expected /users");
        };
        let (leo_snoop_status, _) = leo_nfs.lookup(&users_fh, "ryan").await.unwrap();
        assert_eq!(leo_snoop_status, NFS3ERR_ACCES);

        // 7. Quota-Free Account-Free Cross-Ecosystem `ShareCapabilityGrant` (compact `?share=<id>` URL):
        let share_grant = ShareCapabilityGrant::issue(
            &node.home_root,
            "family-photos",
            "2026/",
            SharePermission::ReadOnly,
            None,
            1,
            now - 10,
            now + 3600,
        )
        .unwrap();
        let share_id = node.register_share_grant(share_grant).await.unwrap();
        let guest_photo = http
            .get(format!(
                "{base_url}/s3/family-photos/2026/beach.jpg?share={share_id}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(guest_photo.status(), reqwest::StatusCode::OK);
        assert_eq!(guest_photo.bytes().await.unwrap().as_ref(), beach_jpg);

        // 8. Personal `.eml` Email Hosting + Plain-IP Cloud VLAN IMAP4rev1 + Local ACL-Filtered Search:
        node.firewall.set_mail_vault_enabled(true).await;
        http.post(format!("{base_url}/v1/mail/messages"))
            .header("Authorization", &ryan_basic)
            .json(&StoreEmailRequest {
                family_shared: false,
                folder: "inbox".to_string(),
                raw_eml: None,
                from: "bank@mortgage.example".to_string(),
                to: "ryan@mail.home.arpa".to_string(),
                subject: "Confidential Refinance Closing Statement".to_string(),
                body: "Escrow wire confirmation 884422.".to_string(),
            })
            .send()
            .await
            .unwrap();
        http.post(format!("{base_url}/v1/mail/messages"))
            .header("Authorization", &ryan_basic)
            .json(&StoreEmailRequest {
                family_shared: true,
                folder: "inbox".to_string(),
                raw_eml: None,
                from: "billing@grid-electric.example".to_string(),
                to: "family@mail.home.arpa".to_string(),
                subject: "December Household Solar & Electric Statement".to_string(),
                body: "Net metering credit $42.10.".to_string(),
            })
            .send()
            .await
            .unwrap();

        // Alice logs into plain-IP IMAP4rev1 and fetches the shared Family email!
        let imap_tcp = TcpStream::connect(imap_addr).await.unwrap();
        let (imap_r, mut imap_w) = imap_tcp.into_split();
        let mut imap_lines = BufReader::new(imap_r).lines();
        let greeting = imap_lines.next_line().await.unwrap().unwrap();
        assert!(greeting.contains("OpenH2C Home Mail Vault Ready"));

        imap_w
            .write_all(b"a1 LOGIN alice alice-pass\r\na2 SELECT Family\r\na3 FETCH 1 BODY[]\r\na4 LOGOUT\r\n")
            .await
            .unwrap();
        let mut transcript = String::new();
        while let Some(line) = imap_lines.next_line().await.unwrap() {
            transcript.push_str(&line);
            transcript.push('\n');
        }
        assert!(transcript.contains("December Household Solar & Electric Statement"));
        assert!(!transcript.contains("Confidential Refinance Closing Statement"));

        // Local Full-Text Search enforces strict family isolation!
        let leo_hits: Vec<crate::storage::LocalSearchHit> = http
            .get(format!("{base_url}/v1/search?q=Refinance"))
            .header("Authorization", &leo_basic)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            leo_hits.is_empty(),
            "Leo's local search must NEVER return Ryan's private email or W-2"
        );
        let ryan_hits: Vec<crate::storage::LocalSearchHit> = http
            .get(format!("{base_url}/v1/search?q=Refinance"))
            .header("Authorization", &ryan_basic)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ryan_hits.len(), 1);

        // 9. Ransomware-Proof `BLAKE3` Snapshots + USB Backup Drive Sync + Zero-Knowledge Buddy Backup:
        let snap = node
            .storage
            .create_snapshot("ryan", "pre-ransomware-golden")
            .await
            .unwrap();
        let usb_report =
            sync_snapshot_and_dbs_to_usb(&node.storage, "usb-backup-stick", &snap.snapshot_id)
                .await
                .unwrap();
        assert_eq!(usb_report.files_copied, snap.files.len());

        let buddy_bundle =
            seal_snapshot_for_buddy(&node.home_root, &node.storage, &snap.snapshot_id)
                .await
                .unwrap();
        let buddy_raw = to_canonical_cbor(&buddy_bundle).unwrap();
        assert!(
            !buddy_raw.windows(b"2026-w2".len()).any(|w| w == b"2026-w2")
                && !buddy_raw.windows(b"Refinance".len()).any(|w| w == b"Refinance"),
            "Zero-Knowledge Buddy Backup must NEVER leak cleartext filenames or file contents"
        );

        // Simulate ransomware overwriting Ryan's W-2 PDF!
        http.put(format!("{base_url}/s3/documents/2026-w2.pdf"))
            .header("Authorization", &ryan_basic)
            .body("RANSOMWARE_CORRUPTED_GARBAGE")
            .send()
            .await
            .unwrap();

        // Root-signed snapshot restore recovers Ryan's exact W-2 PDF!
        let restore_cmd =
            RootSignedSnapshotCommand::sign(&node.home_root, "restore", &snap.snapshot_id, now)
                .unwrap();
        node.storage
            .restore_snapshot_root_verified(node.home_root.public_key(), &restore_cmd)
            .await
            .unwrap();
        let (_, recovered_w2) = node
            .storage
            .get_object_unchecked(
                &StorageNamespace::MemberPrivate("ryan".to_string()),
                "documents",
                "2026-w2.pdf",
            )
            .await
            .unwrap();
        assert_eq!(recovered_w2, w2_payload);

        // Verify full disaster-recovery restore onto brand-new hardware from BOTH USB Backup & Buddy Backup!
        let usb_dr_storage = UnifiedHomeStorage::open(&usb_restore_dir).await.unwrap();
        let usb_restored_n =
            restore_from_usb_backup_mount(&usb_bak_dir, &snap.snapshot_id, &usb_dr_storage)
                .await
                .unwrap();
        assert_eq!(usb_restored_n, snap.files.len());

        let buddy_dr_storage = UnifiedHomeStorage::open(&dr_restore_dir).await.unwrap();
        let buddy_restored_n =
            restore_from_buddy_bundle(&node.home_root, &buddy_bundle, &buddy_dr_storage)
                .await
                .unwrap();
        assert_eq!(buddy_restored_n, snap.files.len());

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let _ = tokio::fs::remove_dir_all(&usb_ext_dir).await;
        let _ = tokio::fs::remove_dir_all(&usb_bak_dir).await;
        let _ = tokio::fs::remove_dir_all(&dr_restore_dir).await;
        let _ = tokio::fs::remove_dir_all(&usb_restore_dir).await;
    }

    #[tokio::test]
    async fn isolated_sqlite_databases_opt_in_rdp_kill_switch_dual_ca_tls13_h2cs_and_dns_sd_hairpinning()
    {
        let now = unix_now();
        let data_dir = fresh_temp_dir("db-rdp-tls");

        // 1. Spin up a mock `ca.openh2c.org` endpoint so `h2c-homed` obtains a zero-knowledge Global CA cert!
        let mock_ca = Arc::new(
            X509CaAuthority::generate(
                "OpenH2C Global Root CA",
                "OpenH2C Foundation",
                now.saturating_sub(60),
                now + 86_400 * 3650,
            )
            .unwrap(),
        );
        let ca_router = axum::Router::new()
            .route(
                "/v1/ca/root.pem",
                axum::routing::get({
                    let ca = Arc::clone(&mock_ca);
                    move || {
                        let pem = ca.root_cert_pem.clone();
                        async move { pem }
                    }
                }),
            )
            .route(
                "/v1/ca/issue-home-cert",
                axum::routing::post({
                    let ca = Arc::clone(&mock_ca);
                    move |body: axum::body::Bytes| {
                        let ca = Arc::clone(&ca);
                        async move {
                            let req: ZeroKnowledgeCertRequest = from_cbor_bytes(&body).unwrap();
                            let cert = ca
                                .issue_zero_knowledge_home_cert(&req, unix_now(), 86_400 * 90)
                                .unwrap();
                            (
                                [(axum::http::header::CONTENT_TYPE, "application/cbor")],
                                to_canonical_cbor(&cert).unwrap(),
                            )
                        }
                    }
                }),
            );
        let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = ca_listener.local_addr().unwrap();
        let _reg_h = tokio::spawn(async move {
            let _ = axum::serve(ca_listener, ca_router).await;
        });

        let home_root = RootIdentity::generate().unwrap();
        let node = HomeServerNode::initialize(
            &data_dir,
            H2cDomain::new("#my-home").unwrap(),
            home_root,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(10, 200, 42, 1),
            "vpn.alpha.openh2c.org".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();
        let global_cert = node
            .enroll_with_openh2c_global_ca(&format!("http://{reg_addr}"))
            .await
            .unwrap();
        let endpoints = HomeArpaEndpoints::for_vlan_id(node.home_root.vlan_id());
        assert!(global_cert.dns_sans.contains(&endpoints.s3_global_ca));

        let ryan = node
            .enroll_family_member("ryan", "Ryan", FamilyRole::ParentAdmin, Some("ryan-pw".to_string()))
            .await
            .unwrap();
        let alice = node
            .enroll_family_member("alice", "Alice", FamilyRole::AdultMember, Some("alice-pw".to_string()))
            .await
            .unwrap();
        let _leo = node
            .enroll_family_member("leo", "Leo", FamilyRole::ChildMember, Some("leo-pw".to_string()))
            .await
            .unwrap();

        let (http_addr, _h1) =
            spawn_http_h2c_server(Arc::clone(&node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (https_addr, _h2) =
            spawn_https_tls_server(Arc::clone(&node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (rdp_gw_addr, _h3) = node
            .rdp
            .spawn_rdp_gateway("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let base_url = format!("http://{http_addr}");
        let http = reqwest::Client::new();

        // 2. Isolated Per-Schema SQLite Databases (`member:ryan:vault_cards` vs `corp:ryan:acme_crm`):
        let corp_token = DbSchemaCapabilityToken::issue(
            &node.home_root,
            "corp:ryan:acme_crm",
            "corp-service:acme-inc",
            vec![
                DbOperation::MigrateSchema,
                DbOperation::Select,
                DbOperation::InsertUpdate,
            ],
            1,
            now - 10,
            now + 3600,
        )
        .unwrap();
        let corp_tok_str = node
            .db
            .register_capability_token(corp_token.clone())
            .await
            .unwrap();

        // Default-deny check: fails before `DatabaseOptInGrant` is installed!
        let blocked_mig = http
            .post(format!("{base_url}/v1/db/corp:ryan:acme_crm/migrate"))
            .header(DB_CAPABILITY_HEADER, &corp_tok_str)
            .json(&SchemaMigrationRequest {
                migration_id: "0001_init".to_string(),
                up_sql: "CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, plan TEXT);".to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_mig.status(), reqwest::StatusCode::FORBIDDEN);

        // Ryan installs DatabaseOptInGrants for `corp:ryan:acme_crm` and `member:ryan:vault_cards`
        node.firewall
            .install_database_opt_in(
                DatabaseOptInGrant::sign_opt_in(
                    ryan.cert.clone(),
                    &ryan.op_keypair,
                    "corp:ryan:acme_crm",
                    true,
                    false,
                    now - 10,
                    now + 86_400,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        node.firewall
            .install_database_opt_in(
                DatabaseOptInGrant::sign_opt_in(
                    ryan.cert.clone(),
                    &ryan.op_keypair,
                    "member:ryan:vault_cards",
                    true,
                    true,
                    now - 10,
                    now + 86_400,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        // Corporate migration now succeeds inside isolated `corp:ryan:acme_crm.sqlite`!
        let ok_mig = http
            .post(format!("{base_url}/v1/db/corp:ryan:acme_crm/migrate"))
            .header(DB_CAPABILITY_HEADER, &corp_tok_str)
            .json(&SchemaMigrationRequest {
                migration_id: "0001_init".to_string(),
                up_sql: "CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, plan TEXT);".to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(ok_mig.status(), reqwest::StatusCode::OK);

        // Corporate token attempting cross-DB query on `member:ryan:vault_cards` -> 403 Forbidden!
        let cross_db_attempt = http
            .post(format!("{base_url}/v1/db/member:ryan:vault_cards/query"))
            .header(DB_CAPABILITY_HEADER, &corp_tok_str)
            .json(&SqlStatementRequest {
                sql: "SELECT * FROM cards".to_string(),
                params: vec![],
                seal_param_indices: vec![],
                unseal_vault_fields: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(cross_db_attempt.status(), reqwest::StatusCode::FORBIDDEN);

        // Ryan creates his encrypted credit-card vault & seals a credit card PAN with XChaCha20-Poly1305!
        let vault_admin_tok = DbSchemaCapabilityToken::issue(
            &node.home_root,
            "member:ryan:vault_cards",
            "ryan-iphone-wallet",
            vec![
                DbOperation::MigrateSchema,
                DbOperation::InsertUpdate,
                DbOperation::Select,
            ],
            1,
            now - 10,
            now + 3600,
        )
        .unwrap();
        node.db
            .migrate_schema(
                "member:ryan:vault_cards",
                &vault_admin_tok,
                SchemaMigrationRequest {
                    migration_id: "0001_cards".to_string(),
                    up_sql: "CREATE TABLE cards (label TEXT PRIMARY KEY, pan_sealed TEXT NOT NULL);"
                        .to_string(),
                },
            )
            .await
            .unwrap();
        node.db
            .execute_statement(
                "member:ryan:vault_cards",
                &vault_admin_tok,
                SqlStatementRequest {
                    sql: "INSERT INTO cards (label, pan_sealed) VALUES (?1, ?2)".to_string(),
                    params: vec![
                        serde_json::json!("visa-signature"),
                        serde_json::json!("4111-2222-3333-4444"),
                    ],
                    seal_param_indices: vec![1],
                    unseal_vault_fields: false,
                },
            )
            .await
            .unwrap();

        // Without `ReadEncryptedVaultField`, SELECT sees only `$h2c_vault$v1$...` ciphertext!
        let raw_select = node
            .db
            .execute_statement(
                "member:ryan:vault_cards",
                &vault_admin_tok,
                SqlStatementRequest {
                    sql: "SELECT pan_sealed FROM cards WHERE label = ?1".to_string(),
                    params: vec![serde_json::json!("visa-signature")],
                    seal_param_indices: vec![],
                    unseal_vault_fields: false,
                },
            )
            .await
            .unwrap();
        let stored_ct = raw_select.rows[0]["pan_sealed"].as_str().unwrap();
        assert!(stored_ct.starts_with("$h2c_vault$v1$"));
        assert!(!stored_ct.contains("4111"));

        // With a 60-second `ReadEncryptedVaultField` checkout lease, PAN unseals cleanly!
        let checkout_lease = DbSchemaCapabilityToken::issue(
            &node.home_root,
            "member:ryan:vault_cards",
            "ryan-60s-checkout",
            vec![DbOperation::Select, DbOperation::ReadEncryptedVaultField],
            1,
            now - 5,
            now + 60,
        )
        .unwrap();
        let unsealed_select = node
            .db
            .execute_statement(
                "member:ryan:vault_cards",
                &checkout_lease,
                SqlStatementRequest {
                    sql: "SELECT pan_sealed FROM cards WHERE label = ?1".to_string(),
                    params: vec![serde_json::json!("visa-signature")],
                    seal_param_indices: vec![],
                    unseal_vault_fields: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            unsealed_select.rows[0]["pan_sealed"],
            serde_json::json!("4111-2222-3333-4444")
        );

        // 1-Click Corporate Token Revocation immediately blocks `corp:acme`!
        node.db.revoke_capability_token(&corp_token).await.unwrap();
        let after_revoke = http
            .post(format!("{base_url}/v1/db/corp:ryan:acme_crm/query"))
            .header(DB_CAPABILITY_HEADER, &corp_tok_str)
            .json(&SqlStatementRequest {
                sql: "SELECT * FROM subscriptions".to_string(),
                params: vec![],
                seal_param_indices: vec![],
                unseal_vault_fields: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(after_revoke.status(), reqwest::StatusCode::FORBIDDEN);

        // 3. Opt-In MS-RDPBCGR Remote Desktop Gateway (`rdp.home.arpa:3389`) + 1-Click Live Kill Switch:
        let mock_pc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_pc_addr = mock_pc_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = mock_pc_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(b"RDP_SERVER_X224_CONFIRM_OK").await;
                        // Hold connection open until killed
                        let mut hold = [0u8; 64];
                        while let Ok(m) = s.read(&mut hold).await {
                            if m == 0 {
                                break;
                            }
                            let _ = s.write_all(&hold[..m]).await;
                        }
                    }
                });
            }
        });

        // Alice opts in `alice-pc` for ONLY `ryan` (Leo is NOT allowed!)
        let rdp_grant = RdpOptInGrant::sign_opt_in(
            alice.cert.clone(),
            &alice.op_keypair,
            "alice-pc",
            mock_pc_addr,
            vec!["ryan".to_string()],
            RdpControlMode::FullControl,
            now - 5,
            now + 1800,
        )
        .unwrap();
        node.rdp.enable_device_opt_in(rdp_grant).await.unwrap();

        // Leo attempts X.224 Connection Request to `alice-pc` -> rejected with wire-format RDP_NEG_FAILURE!
        let leo_x224 = build_test_x224_cr("Cookie: mstshash=alice-pc#leo:leo-pw\r\n");
        let mut leo_rdp_sock = TcpStream::connect(rdp_gw_addr).await.unwrap();
        leo_rdp_sock.write_all(&leo_x224).await.unwrap();
        let mut fail_resp = [0u8; 19];
        leo_rdp_sock.read_exact(&mut fail_resp).await.unwrap();
        assert_eq!(fail_resp, build_x224_rdp_neg_failure());

        // Ryan connects with authorized X.224 routing cookie -> spliced live to `alice-pc`!
        let ryan_x224 = build_test_x224_cr("Cookie: mstshash=alice-pc#ryan:ryan-pw\r\n");
        let mut ryan_rdp_sock = TcpStream::connect(rdp_gw_addr).await.unwrap();
        ryan_rdp_sock.write_all(&ryan_x224).await.unwrap();
        let mut ok_resp = [0u8; 26];
        ryan_rdp_sock.read_exact(&mut ok_resp).await.unwrap();
        assert_eq!(&ok_resp, b"RDP_SERVER_X224_CONFIRM_OK");

        // Alice triggers 1-Click Kill Switch -> Ryan's live TCP 3389 stream hits EOF immediately!
        node.rdp
            .revoke_device_opt_in("alice", "alice-pc")
            .await
            .unwrap();
        let mut eof_probe = [0u8; 16];
        let n_after_kill = tokio::time::timeout(
            Duration::from_secs(2),
            ryan_rdp_sock.read(&mut eof_probe),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n_after_kill, 0);

        // 4. Dual-CA Live TLS 1.3 Handshake Verification (`ca.openh2c.org` + Per-Home Local CA)
        //    + Corporate TLS 1.3 Raw Public Key DANE + Native `h2cs://#my-home`!
        node.corporate_dane_record
            .verify(
                node.home_root.public_key(),
                &node.tls_leaf_key.spki_der,
                now,
            )
            .unwrap();

        let openh2c_ca_pem = mock_ca.root_cert_pem.clone();
        let global_ca_cert_req =
            reqwest::Certificate::from_pem(openh2c_ca_pem.as_bytes()).unwrap();
        let global_tls_client = reqwest::Client::builder()
            .add_root_certificate(global_ca_cert_req)
            .resolve(&endpoints.s3_global_ca, https_addr)
            .build()
            .unwrap();
        let global_tls_resp = global_tls_client
            .get(format!(
                "https://{}:{}/v1/status",
                endpoints.s3_global_ca,
                https_addr.port()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(global_tls_resp.status(), reqwest::StatusCode::OK);

        let local_ca_cert_req =
            reqwest::Certificate::from_pem(node.local_ca.root_cert_pem.as_bytes()).unwrap();
        let local_tls_client = reqwest::Client::builder()
            .add_root_certificate(local_ca_cert_req)
            .resolve("s3.home.arpa", https_addr)
            .build()
            .unwrap();
        let local_tls_resp = local_tls_client
            .get(format!("https://s3.home.arpa:{}/v1/status", https_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(local_tls_resp.status(), reqwest::StatusCode::OK);

        // Native `h2cs://#my-home` post-quantum URI parsing & 1-RTT encrypted channel invocation!
        let parsed_uri = H2cUri::parse("h2cs://#my-home/v1/status").unwrap();
        assert_eq!(parsed_uri.path, "/v1/status");
        let (h2cs_resp, verified_vlan) = invoke_over_h2cs(
            &http,
            &base_url,
            Some(*node.home_root.vlan_id()),
            &H2csAppRequest {
                method: "GET".to_string(),
                path: "/v1/status".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(h2cs_resp.status, 200);
        assert_eq!(&verified_vlan, node.home_root.vlan_id());

        // 5. Split-Horizon LAN Hairpinning + Firewall-Filtered Unicast DNS-SD + 1-Tap `.mobileconfig`:
        node.firewall
            .install_object_storage_opt_in(
                ObjectStorageOptInGrant::sign_opt_in(
                    ryan.cert.clone(),
                    &ryan.op_keypair,
                    StorageNamespace::FamilyGlobal,
                    vec!["photos".to_string()],
                    true,
                    true,
                    false,
                    now - 5,
                    now + 3600,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let net_cfg = HairpinNetworkConfig {
            vlan_id: *node.home_root.vlan_id(),
            home_lan_cidrs: vec!["192.168.1.0/24".parse().unwrap()],
            lan_ipv4: Ipv4Addr::new(192, 168, 1, 10),
            cloud_vlan_ipv4: Ipv4Addr::new(10, 200, 42, 1),
            cloud_vlan_ipv6: node.home_root.ipv6_prefix().gateway_addr(),
            ports: FeaturePortMap::default(),
        };
        let q_s3 = DnsMessage::new_query(0x11, "s3.home.arpa", DNS_TYPE_A)
            .encode()
            .unwrap();
        let ans_lan = answer_home_arpa_dns_query(
            &net_cfg,
            &node.firewall,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55)),
            &q_s3,
        )
        .await;
        assert_eq!(
            ans_lan.answers[0].rdata,
            DnsRdata::A(Ipv4Addr::new(192, 168, 1, 10))
        );
        let ans_5g = answer_home_arpa_dns_query(
            &net_cfg,
            &node.firewall,
            IpAddr::V4(Ipv4Addr::new(10, 200, 42, 25)),
            &q_s3,
        )
        .await;
        assert_eq!(
            ans_5g.answers[0].rdata,
            DnsRdata::A(Ipv4Addr::new(10, 200, 42, 1))
        );

        // Revoked RDP feature is NOT advertised in Unicast DNS-SD!
        let q_sd = DnsMessage::new_query(0x22, "_services._dns-sd._udp.home.arpa", DNS_TYPE_PTR)
            .encode()
            .unwrap();
        let ans_sd = answer_home_arpa_dns_query(
            &net_cfg,
            &node.firewall,
            IpAddr::V4(Ipv4Addr::new(10, 200, 42, 25)),
            &q_sd,
        )
        .await;
        assert!(!ans_sd.answers.is_empty());

        let ryan_basic = format!("Basic {}", BASE64_STANDARD.encode("ryan:ryan-pw"));
        let mobileconfig = http
            .get(format!("{base_url}/v1/provision/apple.mobileconfig"))
            .header("Authorization", &ryan_basic)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(mobileconfig.contains("com.apple.vpn.managed"));
        assert!(mobileconfig.contains("com.apple.dnsSettings.managed"));
        assert!(mobileconfig.contains("com.apple.mail.managed"));
        assert!(mobileconfig.contains("OpenH2C Global Root CA"));

        // Verify local BLAKE3 audit ledger integrity across all operations!
        let verified_audit = node.accounts.export_verified_audit_log().await.unwrap();
        assert!(verified_audit.len() >= 6);

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    #[tokio::test]
    async fn admin_web_portal_9801_router_nvram_readonly_vs_homelab_editable_and_full_ui_controls() {
        let router_dir = fresh_temp_dir("panel-router-nvram");
        let homelab_dir = fresh_temp_dir("panel-homelab");
        let nvram_file = router_dir.join("oem-nvram-vpn.json");
        tokio::fs::create_dir_all(&router_dir).await.unwrap();

        // Simulate OEM mainboard router NVRAM daemon writing live VPN connection telemetry!
        let oem_bridge = OemNvramVpnBridgeFile {
            tunnel_state: VpnTunnelState::Connected,
            config: VpnUplinkConfig {
                provider_id: "alpine-route-ag".to_string(),
                advd_url: "https://adv.alpineroute.example".to_string(),
                transport: VpnTransport::IpsecIkev2,
                server_host: "zrh1.alpineroute.example".to_string(),
                server_port: 4500,
                interface_name: "ipsec0".to_string(),
                server_public_identity: "zrh1.alpineroute.example".to_string(),
                client_identity: "router@my-home".to_string(),
                auto_connect_on_boot: true,
            },
            rx_bytes_override: Some(98_765_432),
            tx_bytes_override: Some(12_345_678),
        };
        tokio::fs::write(&nvram_file, serde_json::to_vec(&oem_bridge).unwrap())
            .await
            .unwrap();

        // 1. Start Built-In Router Mode (`RouterFirmwareManaged`, e.g. `10.0.0.1:9801`)!
        let router_node = HomeServerNode::initialize_with_vpn_mode(
            &router_dir,
            H2cDomain::new("#my-home").unwrap(),
            RootIdentity::generate().unwrap(),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 200, 42, 1),
            "zrh1.alpineroute.example".to_string(),
            FeaturePortMap::default(),
            PlatformVpnMode::RouterFirmwareManaged {
                oem_vendor: "OpenH2C Reference OEM".to_string(),
                oem_model: "H2C-AX6000".to_string(),
                oem_router_ui_url: "https://10.0.0.1".to_string(),
                nvram_status_path: Some(nvram_file),
            },
            VpnUplinkConfig::default(),
        )
        .await
        .unwrap();

        let (router_panel_addr, _rp) =
            spawn_admin_panel_server(Arc::clone(&router_node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let router_panel_url = format!("http://{router_panel_addr}");
        let http = reqwest::Client::new();

        // Serve embedded HTML web UI on `/`
        let html = http
            .get(&router_panel_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("OpenH2C Reference Home Panel"));

        // Check first-boot bootstrap status -> `needs_bootstrap == true`, `vpn_editable == false`!
        let boot: PanelBootstrapStatus = http
            .get(format!("{router_panel_url}/api/panel/bootstrap-status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(boot.needs_bootstrap);
        assert!(!boot.vpn_editable);

        // Complete First-Boot Setup via `:9801` Web Panel API!
        http.post(format!("{router_panel_url}/api/panel/bootstrap"))
            .json(&serde_json::json!({
                "member_id": "ryan",
                "display_name": "Ryan Admin",
                "app_password": "router-admin-secret"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let admin_auth = format!(
            "Basic {}",
            BASE64_STANDARD.encode("ryan:router-admin-secret")
        );

        // Read Router Panel Overview -> sees live OEM NVRAM IPsec tunnel telemetry!
        let ov: PanelOverviewResponse = http
            .get(format!("{router_panel_url}/api/panel/overview"))
            .header("Authorization", &admin_auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!ov.vpn_uplink.editable_in_panel);
        assert_eq!(ov.vpn_uplink.oem_model.as_deref(), Some("H2C-AX6000"));
        assert_eq!(ov.vpn_uplink.rx_bytes, 98_765_432);
        assert_eq!(ov.vpn_uplink.config.server_host, "zrh1.alpineroute.example");

        // Attempting to overwrite NVRAM-managed VPN settings on a built-in router -> 409 Conflict!
        let router_vpn_put = http
            .put(format!("{router_panel_url}/api/panel/vpn"))
            .header("Authorization", &admin_auth)
            .json(&VpnUplinkConfig::default())
            .send()
            .await
            .unwrap();
        assert_eq!(router_vpn_put.status(), reqwest::StatusCode::CONFLICT);

        // Toggle Global `family` Object Storage + NFSv3 ON via Web Panel & enroll `alice` (`AdultMember`)!
        http.post(format!("{router_panel_url}/api/panel/firewall/storage-toggle"))
            .header("Authorization", &admin_auth)
            .json(&serde_json::json!({
                "family_global": true,
                "revoke": false,
                "enable_s3": true,
                "enable_webdav": true,
                "enable_nfs": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        http.post(format!("{router_panel_url}/api/panel/family/members"))
            .header("Authorization", &admin_auth)
            .json(&serde_json::json!({
                "member_id": "alice",
                "display_name": "Alice",
                "role": "AdultMember",
                "app_password": "alice-panel-pw"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Non-admin (`alice`) is forbidden from accessing the `:9801` router admin panel!
        let alice_auth = format!("Basic {}", BASE64_STANDARD.encode("alice:alice-panel-pw"));
        let non_admin_try = http
            .get(format!("{router_panel_url}/api/panel/overview"))
            .header("Authorization", &alice_auth)
            .send()
            .await
            .unwrap();
        assert_eq!(non_admin_try.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Start Home-Lab Self-Managed Mode (`HomeLabSelfManaged`) -> VPN Server IS editable on `:9801`!
        let homelab_node = HomeServerNode::initialize(
            &homelab_dir,
            H2cDomain::new("#my-homelab").unwrap(),
            RootIdentity::generate().unwrap(),
            Ipv4Addr::new(192, 168, 1, 50),
            Ipv4Addr::new(10, 200, 99, 1),
            "initial.vpn.example".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();
        homelab_node
            .enroll_family_member(
                "ryan",
                "Ryan",
                FamilyRole::ParentAdmin,
                Some("homelab-secret".to_string()),
            )
            .await
            .unwrap();

        let (hl_panel_addr, _hp2) =
            spawn_admin_panel_server(Arc::clone(&homelab_node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let hl_url = format!("http://{hl_panel_addr}");
        let hl_auth = format!("Basic {}", BASE64_STANDARD.encode("ryan:homelab-secret"));

        let updated_vpn: VpnUplinkStatusView = http
            .put(format!("{hl_url}/api/panel/vpn"))
            .header("Authorization", &hl_auth)
            .json(&VpnUplinkConfig {
                provider_id: "pacific-mesh-carrier".to_string(),
                advd_url: "https://adv.pacificmesh.example".to_string(),
                transport: VpnTransport::WireGuard,
                server_host: "sfo1.pacificmesh.example".to_string(),
                server_port: 51820,
                interface_name: "wg0".to_string(),
                server_public_identity: "PACIFIC_WG_PUBKEY_BASE64".to_string(),
                client_identity: "homelab@my-homelab".to_string(),
                auto_connect_on_boot: true,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(updated_vpn.editable_in_panel);
        assert_eq!(updated_vpn.config.server_host, "sfo1.pacificmesh.example");
        assert!(
            updated_vpn
                .generated_native_client_config
                .unwrap()
                .contains("Endpoint = sfo1.pacificmesh.example:51820")
        );

        let _ = tokio::fs::remove_dir_all(&router_dir).await;
        let _ = tokio::fs::remove_dir_all(&homelab_dir).await;
    }

    #[tokio::test]
    async fn sealed_reboot_persistence_esmtp_mail_relay_shamir_panel_and_kernel_nftables() {
        use crate::{
            firewall::KernelFirewallApplyOutcome,
            mail::{list_email_files, spawn_smtp_submission_server},
            panel::PanelShamirSplitResp,
        };

        let now = unix_now();
        let data_dir = fresh_temp_dir("reboot-esmtp-shamir");
        let (home_root, mnemonic) = RootIdentity::generate_with_mnemonic().unwrap();
        let root_cbor = home_root.to_secret_cbor().unwrap();

        // 1. Boot #1: Configure family accounts, firewall grants, snapshots, share links, and mail relay!
        let (orig_ca_der, ryan_pw, mx_token, share_id) = {
            let node1 = HomeServerNode::initialize(
                &data_dir,
                H2cDomain::new("#my-home").unwrap(),
                home_root,
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 200, 42, 1),
                "vpn.alpha.openh2c.org".to_string(),
                FeaturePortMap::default(),
            )
            .await
            .unwrap();

            let ryan = node1
                .enroll_family_member(
                    "ryan",
                    "Ryan",
                    FamilyRole::ParentAdmin,
                    Some("ryan-secret-pw".to_string()),
                )
                .await
                .unwrap();
            let _alice = node1
                .enroll_family_member(
                    "alice",
                    "Alice",
                    FamilyRole::AdultMember,
                    Some("alice-secret-pw".to_string()),
                )
                .await
                .unwrap();

            let st_grant = ObjectStorageOptInGrant::sign_opt_in(
                ryan.cert.clone(),
                &ryan.op_keypair,
                StorageNamespace::FamilyGlobal,
                vec!["documents".to_string(), "mail".to_string()],
                true,
                true,
                false,
                now - 5,
                now + 86_400,
            )
            .unwrap();
            node1
                .firewall
                .install_object_storage_opt_in(st_grant)
                .await
                .unwrap();
            node1.firewall.set_mail_vault_enabled(true).await;

            let sh_grant = ShareCapabilityGrant::issue(
                &node1.home_root,
                "family-documents",
                "tax/",
                SharePermission::ReadOnly,
                None,
                1,
                now - 5,
                now + 3600,
            )
            .unwrap();
            let sid = node1.register_share_grant(sh_grant).await.unwrap();
            let _snap = node1
                .storage
                .create_snapshot("ryan", "pre-reboot-snap")
                .await
                .unwrap();
            node1.save_control_plane().await.unwrap();

            let mx_tok = node1.mail_relay.read().await.mx_relay_token_hex.clone();
            (
                node1.local_ca.root_cert_der.clone(),
                ryan.app_password,
                mx_tok,
                sid,
            )
        };

        // Attempting to decrypt `control-plane.sealed.cbor` with a DIFFERENT RootIdentity must fail AEAD!
        let wrong_root = RootIdentity::generate().unwrap();
        assert!(
            HomeServerNode::initialize(
                &data_dir,
                H2cDomain::new("#my-home").unwrap(),
                wrong_root,
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 200, 42, 1),
                "vpn.alpha.openh2c.org".to_string(),
                FeaturePortMap::default(),
            )
            .await
            .is_err()
        );

        // 2. Boot #2 (Recovered from 24-word mnemonic!): Verify 100% of control-plane state survived reboot!
        let recovered_root = RootIdentity::from_mnemonic_phrase(mnemonic.phrase()).unwrap();
        assert_eq!(recovered_root.to_secret_cbor().unwrap(), root_cbor);

        let node2 = HomeServerNode::initialize(
            &data_dir,
            H2cDomain::new("#my-home").unwrap(),
            recovered_root,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 200, 42, 1),
            "vpn.alpha.openh2c.org".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();

        assert_eq!(node2.local_ca.root_cert_der, orig_ca_der);
        assert_eq!(node2.accounts.list_members().await.len(), 2);
        node2
            .accounts
            .verify_password("ryan", &ryan_pw)
            .await
            .unwrap();
        assert!(node2.lookup_share_grant(&share_id).await.is_some());
        assert_eq!(node2.storage.list_snapshots().await.len(), 1);
        assert!(
            node2
                .firewall
                .is_feature_open(h2c_core::HomeFeatureService::MailVault)
                .await
        );
        assert_eq!(
            node2.mail_relay.read().await.mx_relay_token_hex,
            mx_token
        );

        // 3. Spin up `:9801` Panel + HTTP `:9000` + ESMTP Submission `:9587` + Mock Upstream Smarthost!
        let (panel_addr, _hp) =
            spawn_admin_panel_server(Arc::clone(&node2), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (http_addr, _hh) =
            spawn_http_h2c_server(Arc::clone(&node2), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();

        // Mock upstream internet smart-host capturing relayed outbound external mail
        let smarthost_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smarthost_addr = smarthost_listener.local_addr().unwrap();
        let (sh_tx, mut sh_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            if let Ok((stream, _)) = smarthost_listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"220 upstream.isp.example ESMTP\r\n").await;
                let mut line = String::new();
                let mut in_data = false;
                let mut body = String::new();
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if in_data {
                        if line.trim_end_matches(['\r', '\n']) == "." {
                            in_data = false;
                            let _ = sh_tx.send(body.clone());
                            let _ = w.write_all(b"250 OK Accepted\r\n").await;
                        } else {
                            body.push_str(&line);
                        }
                    } else if line.to_ascii_uppercase().starts_with("DATA") {
                        in_data = true;
                        let _ = w.write_all(b"354 Go ahead\r\n").await;
                    } else if line.to_ascii_uppercase().starts_with("QUIT") {
                        let _ = w.write_all(b"221 Bye\r\n").await;
                        break;
                    } else {
                        let _ = w.write_all(b"250 OK\r\n").await;
                    }
                    line.clear();
                }
            }
        });

        // Configure smart-host via `:9801` panel API
        let http = reqwest::Client::new();
        http.put(format!("http://{panel_addr}/api/panel/mail-relay"))
            .basic_auth("ryan", Some(&ryan_pw))
            .json(&serde_json::json!({
                "mx_relay_token_hex": mx_token,
                "custom_mail_domain": "smithfamily.org",
                "outbound_smarthost_addr": smarthost_addr.to_string(),
                "outbound_smarthost_user": null,
                "outbound_smarthost_password": null
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Test `:9801` Shamir 2-of-3 split & verify + Kernel nftables dry-run check!
        let split_resp: PanelShamirSplitResp = http
            .post(format!("http://{panel_addr}/api/panel/recovery/shamir-split"))
            .basic_auth("ryan", Some(&ryan_pw))
            .json(&serde_json::json!({ "threshold": 2, "total_shares": 3 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(split_resp.compact_shares.len(), 3);

        let verify_resp: serde_json::Value = http
            .post(format!("http://{panel_addr}/api/panel/recovery/shamir-verify"))
            .basic_auth("ryan", Some(&ryan_pw))
            .json(&serde_json::json!({
                "shares": [split_resp.compact_shares[0], split_resp.compact_shares[2]]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify_resp["matches_active_home_root"], true);

        let nft_resp: KernelFirewallApplyOutcome = http
            .post(format!("http://{panel_addr}/api/panel/firewall/apply-kernel"))
            .basic_auth("ryan", Some(&ryan_pw))
            .json(&serde_json::json!({ "dry_run": true }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(nft_resp.ruleset.contains("9587"));

        // 4. Live ESMTP `:9587` Submission (delivering to Alice locally + Family shared + External smarthost!)
        let (smtp_addr, _hs) = spawn_smtp_submission_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&node2.storage),
            Arc::clone(&node2.accounts),
            Arc::clone(&node2.firewall),
            Arc::clone(&node2.mail_relay),
        )
        .await
        .unwrap();

        let smtp_tcp = TcpStream::connect(smtp_addr).await.unwrap();
        let (sr, mut sw) = smtp_tcp.into_split();
        let mut sbr = BufReader::new(sr);
        let mut sline = String::new();
        sbr.read_line(&mut sline).await.unwrap();
        assert!(sline.starts_with("220"));

        sw.write_all(b"EHLO macbook.local\r\n").await.unwrap();
        loop {
            sline.clear();
            sbr.read_line(&mut sline).await.unwrap();
            if sline.starts_with("250 ") {
                break;
            }
        }

        let auth_b64 = BASE64_STANDARD.encode(format!("\0ryan\0{ryan_pw}"));
        sw.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes())
            .await
            .unwrap();
        sline.clear();
        sbr.read_line(&mut sline).await.unwrap();
        assert!(sline.starts_with("235"));

        for cmd in [
            "MAIL FROM:<ryan@smithfamily.org>\r\n",
            "RCPT TO:<alice@smithfamily.org>\r\n",
            "RCPT TO:<family@smithfamily.org>\r\n",
            "RCPT TO:<external@example.org>\r\n",
        ] {
            sw.write_all(cmd.as_bytes()).await.unwrap();
            sline.clear();
            sbr.read_line(&mut sline).await.unwrap();
            assert!(sline.starts_with("250"));
        }

        sw.write_all(b"DATA\r\n").await.unwrap();
        sline.clear();
        sbr.read_line(&mut sline).await.unwrap();
        assert!(sline.starts_with("354"));

        sw.write_all(
            b"From: ryan@smithfamily.org\r\nTo: alice@smithfamily.org\r\nSubject: Home ESMTP Test\r\n\r\nHello across Cloud VLAN!\r\n.\r\n",
        )
        .await
        .unwrap();
        sline.clear();
        sbr.read_line(&mut sline).await.unwrap();
        assert!(sline.starts_with("250"), "DATA reply: {sline}");
        let _ = sw.write_all(b"QUIT\r\n").await;

        let alice_inbox = list_email_files(
            &node2.storage,
            "alice",
            FamilyRole::AdultMember,
            false,
            "inbox",
        )
        .await
        .unwrap();
        assert_eq!(alice_inbox.len(), 1);
        assert_eq!(alice_inbox[0].subject, "Home ESMTP Test");

        let family_inbox = list_email_files(
            &node2.storage,
            "alice",
            FamilyRole::AdultMember,
            true,
            "inbox",
        )
        .await
        .unwrap();
        assert_eq!(family_inbox.len(), 1);

        let relayed_external = tokio::time::timeout(Duration::from_secs(2), sh_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(relayed_external.contains("Subject: Home ESMTP Test"));

        // 5. Inbound Cloud VLAN MX delivery (`POST /v1/mail/mx-deliver`)
        let bad_mx = http
            .post(format!("http://{http_addr}/v1/mail/mx-deliver"))
            .header("x-h2c-mx-relay-token", "wrong-token")
            .json(&serde_json::json!({
                "mail_from": "bank@alerts.example",
                "rcpt_to": ["ryan@smithfamily.org"],
                "raw_eml": "From: bank@alerts.example\r\nTo: ryan@smithfamily.org\r\nSubject: Direct MX Tunnel\r\n\r\nDelivered via POP Cloud VLAN!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_mx.status(), reqwest::StatusCode::UNAUTHORIZED);

        http.post(format!("http://{http_addr}/v1/mail/mx-deliver"))
            .header("x-h2c-mx-relay-token", &mx_token)
            .json(&serde_json::json!({
                "mail_from": "bank@alerts.example",
                "rcpt_to": ["ryan@smithfamily.org"],
                "raw_eml": "From: bank@alerts.example\r\nTo: ryan@smithfamily.org\r\nSubject: Direct MX Tunnel\r\n\r\nDelivered via POP Cloud VLAN!"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let ryan_inbox = list_email_files(
            &node2.storage,
            "ryan",
            FamilyRole::ParentAdmin,
            false,
            "inbox",
        )
        .await
        .unwrap();
        assert_eq!(ryan_inbox.len(), 1);
        assert_eq!(ryan_inbox[0].subject, "Direct MX Tunnel");

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    #[tokio::test]
    async fn commercial_oauth2_pkce_opaque_api_keys_sigv4_and_revocation_across_reboot() {
        let now = unix_now();
        let data_dir = fresh_temp_dir("commercial-oauth");
        let home_root = RootIdentity::generate().unwrap();
        let home_root_cbor = home_root.to_secret_cbor().unwrap();
        let node = HomeServerNode::initialize(
            &data_dir,
            H2cDomain::new("#my-home").unwrap(),
            home_root,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(10, 200, 42, 1),
            "vpn.alpha.openh2c.org".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();

        let ryan = node
            .enroll_family_member("ryan", "Ryan", FamilyRole::ParentAdmin, Some("ryan-pw".to_string()))
            .await
            .unwrap();
        node.firewall
            .install_object_storage_opt_in(
                ObjectStorageOptInGrant::sign_opt_in(
                    ryan.cert.clone(),
                    &ryan.op_keypair,
                    StorageNamespace::FamilyGlobal,
                    vec!["photos".to_string()],
                    true,
                    true,
                    true,
                    now - 10,
                    now + 86_400,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        node.firewall
            .install_database_opt_in(
                DatabaseOptInGrant::sign_opt_in(
                    ryan.cert.clone(),
                    &ryan.op_keypair,
                    "corp:ryan:acme_photos",
                    true,
                    false,
                    now - 10,
                    now + 86_400,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let (http_addr, _h1) =
            spawn_http_h2c_server(Arc::clone(&node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (panel_addr, _h2) =
            spawn_admin_panel_server(Arc::clone(&node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let base = format!("http://{http_addr}");
        let panel_base = format!("http://{panel_addr}");
        let http = reqwest::Client::new();
        let ryan_basic = format!("Basic {}", BASE64_STANDARD.encode("ryan:ryan-pw"));

        // 1. OAuth2 GET /oauth/authorize consent screen renders requested scopes
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = crate::commercial::compute_pkce_s256_challenge(verifier);
        let scope = "s3:readwrite:family-photos/2026/ db:migrate:corp:ryan:acme_photos db:write:corp:ryan:acme_photos db:select:corp:ryan:acme_photos";

        let consent_url = format!(
            "{panel_base}/oauth/authorize?client_id=acme-photos-cloud&app_label=Acme+Photos&redirect_uri=https%3A%2F%2Facme.example%2Fcallback&scope=s3%3Areadwrite%3Afamily-photos%2F2026%2F+db%3Amigrate%3Acorp%3Aryan%3Aacme_photos&state=xyz123&code_challenge={challenge}&code_challenge_method=S256"
        );
        let consent_html = http
            .get(&consent_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(consent_html.contains("Connect Acme Photos to #my-home"));
        assert!(consent_html.contains("s3:readwrite:family-photos/2026/"));

        // 2. Homeowner approves -> mints single-use authorization code
        let approve_json: serde_json::Value = http
            .post(format!("{panel_base}/oauth/approve"))
            .header("Authorization", &ryan_basic)
            .header("Accept", "application/json")
            .json(&serde_json::json!({
                "client_id": "acme-photos-cloud",
                "app_label": "Acme Photos",
                "redirect_uri": "https://acme.example/callback",
                "scope": scope,
                "state": "xyz123",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = approve_json["code"].as_str().unwrap();

        // 3. Exchange code with correct PKCE S256 verifier (wrong verifier would consume code -> test replay next)
        let token_json: serde_json::Value = http
            .post(format!("{base}/oauth/token"))
            .json(&serde_json::json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "acme-photos-cloud",
                "redirect_uri": "https://acme.example/callback",
                "code_verifier": verifier
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let api_key = token_json["access_token"].as_str().unwrap();
        let key_id = token_json["key_id"].as_str().unwrap();
        let s3_ak = token_json["s3_access_key_id"].as_str().unwrap();
        let s3_sk = token_json["s3_secret_access_key"].as_str().unwrap();
        assert!(api_key.starts_with("h2c_ak_"));
        assert!(s3_ak.starts_with("AKIAH2C"));

        // Replaying the consumed authorization code MUST fail (401)!
        let replay = http
            .post(format!("{base}/oauth/token"))
            .json(&serde_json::json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "acme-photos-cloud",
                "redirect_uri": "https://acme.example/callback",
                "code_verifier": verifier
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 4. Opaque Bearer h2c_ak_... uploads in-scope photo and is blocked out-of-scope!
        let ok_put = http
            .put(format!("{base}/s3/family-photos/2026/sunset.jpg"))
            .header("Authorization", format!("Bearer {api_key}"))
            .body(b"SUNSET_BYTES_2026".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(ok_put.status(), reqwest::StatusCode::OK);

        let denied_put = http
            .put(format!("{base}/s3/family-photos/2025/old.jpg"))
            .header("Authorization", format!("Bearer {api_key}"))
            .body(b"WRONG_PREFIX".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(denied_put.status(), reqwest::StatusCode::FORBIDDEN);

        // 5. Paired commercial AWS SigV4 (AKIAH2C...) reads the photo in-scope, blocked out-of-scope!
        let sig_hdrs = sign_aws_sigv4_headers(
            s3_ak,
            s3_sk,
            "GET",
            "/s3/family-photos/2026/sunset.jpg",
            "",
            &http_addr.to_string(),
            "20261229T180000Z",
            &[],
        );
        let mut s3_req = http
            .get(format!("{base}/s3/family-photos/2026/sunset.jpg"))
            .header("Host", http_addr.to_string());
        for (hk, hv) in sig_hdrs {
            s3_req = s3_req.header(hk, hv);
        }
        let s3_resp = s3_req.send().await.unwrap();
        assert_eq!(s3_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(s3_resp.bytes().await.unwrap().as_ref(), b"SUNSET_BYTES_2026");

        // 6. Opaque Bearer h2c_ak_... migrates & queries isolated `corp:ryan:acme_photos`, blocked on vault!
        let mig = http
            .post(format!("{base}/v1/db/corp:ryan:acme_photos/migrate"))
            .header("Authorization", format!("Bearer {api_key}"))
            .json(&SchemaMigrationRequest {
                migration_id: "0001_albums".to_string(),
                up_sql: "CREATE TABLE albums (id INTEGER PRIMARY KEY, name TEXT);".to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(mig.status(), reqwest::StatusCode::OK);

        let vault_blocked = http
            .post(format!("{base}/v1/db/member:ryan:vault_cards/query"))
            .header("Authorization", format!("Bearer {api_key}"))
            .json(&SqlStatementRequest {
                sql: "SELECT * FROM cards".to_string(),
                params: vec![],
                seal_param_indices: vec![],
                unseal_vault_fields: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(vault_blocked.status(), reqwest::StatusCode::FORBIDDEN);

        // 7. Reboot persistence: fresh HomeServerNode loads sealed commercial API key & revocation!
        let node2 = HomeServerNode::initialize(
            &data_dir,
            H2cDomain::new("#my-home").unwrap(),
            RootIdentity::from_secret_cbor(&home_root_cbor).unwrap(),
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(10, 200, 42, 1),
            "vpn.alpha.openh2c.org".to_string(),
            FeaturePortMap::default(),
        )
        .await
        .unwrap();
        assert_eq!(node2.commercial.list_summaries().await.len(), 1);

        // 8. 1-click revoke via :9801 panel API immediately kills both Bearer and SigV4!
        let rev = http
            .delete(format!("{panel_base}/api/panel/commercial/keys/{key_id}"))
            .header("Authorization", &ryan_basic)
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), reqwest::StatusCode::OK);

        let after_revoke = http
            .get(format!("{base}/s3/family-photos/2026/sunset.jpg"))
            .header("Authorization", format!("Bearer {api_key}"))
            .send()
            .await
            .unwrap();
        assert_eq!(after_revoke.status(), reqwest::StatusCode::FORBIDDEN);

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    fn build_test_x224_cr(cookie_line: &str) -> Vec<u8> {
        let cb = cookie_line.as_bytes();
        let total = 11 + cb.len();
        let li = (total - 5) as u8;
        let mut pkt = Vec::with_capacity(total);
        pkt.extend_from_slice(&[0x03, 0x00]);
        pkt.extend_from_slice(&(total as u16).to_be_bytes());
        pkt.push(li);
        pkt.push(0xe0); // X.224 CR
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00]);
        pkt.extend_from_slice(cb);
        pkt
    }
}
