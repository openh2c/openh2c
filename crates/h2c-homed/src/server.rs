//! Unified `h2c-homed` Application Router, Dual-CA TLS 1.3 SNI Server (`ca.openh2c.org` +
//! Per-Home Local CA), and Native Post-Quantum `h2cs://#my-home` Session Dispatcher.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post, put},
};
use h2c_advd::unix_now;
use h2c_core::{
    CorporateTlsDaneRecord, DatabaseOptInGrant, DbSchemaCapabilityToken, H2cDomain,
    H2csAppRequest, H2csAppResponse, H2csClientHandshake, H2csClientHello, H2csEncryptedRecord,
    H2csServerHello, H2csSession, HomeArpaEndpoints, HomeFeatureService, IssuedX509Cert,
    ObjectStorageOptInGrant, RdpOptInGrant, RootIdentity, ShareCapabilityGrant, SuiteId,
    TlsLeafKeyMaterial, VlanId, X509CaAuthority, ZeroKnowledgeCertRequest,
    accept_h2cs_client_hello,
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::domain_hash,
};
use http_body_util::BodyExt;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperConnBuilder,
    service::TowerToHyperService,
};
use rustls::{
    ServerConfig as TlsServerConfig,
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, sync::RwLock};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::warn;

use crate::{
    accounts::{AuditLogEntry, FamilyMemberSummary, HouseholdDirectory},
    buddy::{
        EncryptedBuddyBundle, HostedBuddyVaultStore, restore_from_buddy_bundle,
        seal_snapshot_for_buddy,
    },
    commercial::{
        CommercialAccessRegistry, CommercialCaller, render_oauth_consent_html,
    },
    db::{
        IsolatedHomeDbEngine, SchemaMigrationOutcome, SchemaMigrationRequest, SqlStatementRequest,
        SqlStatementResponse,
    },
    error::{HomeError, Result},
    firewall::{FeaturePortMap, FirewallStatusSnapshot, HomeFeatureFirewall},
    mail::{
        HostedEmailSummary, InboundMxDeliverRequest, InboundMxDeliverResponse,
        MX_RELAY_TOKEN_HEADER, MailRelayConfig, StoreEmailRequest, deliver_inbound_mx_email,
        list_email_files, read_raw_eml, store_email_file,
    },
    persistence::{
        PersistedHomeControlPlane, load_sealed_control_plane, save_sealed_control_plane,
    },
    provisioning::{
        CrossPlatformOnboardingBundle, DeviceProvisioningParams, generate_apple_mobileconfig,
        generate_cross_platform_bundle,
    },
    rdp::{ActiveRdpSessionInfo, OptInRdpBroker},
    s3_webdav::{handle_s3_list_bucket, handle_s3_object, handle_webdav},
    storage::{
        LocalSearchHit, RootSignedSnapshotCommand, SnapshotManifest, UnifiedHomeStorage,
    },
    usb::{
        AttachUsbVolumeRequest, AttachedUsbVolume, DetectedUsbMountCandidate, UsbBackupSyncReport,
        detect_linux_usb_mount_candidates, sync_snapshot_and_dbs_to_usb,
    },
    vpn_uplink::{PlatformVpnMode, VpnUplinkConfig, VpnUplinkManager},
};

/// Header carrying a root-signed [`DbSchemaCapabilityToken`] on `/v1/db/{db_scope}/*` calls.
pub const DB_CAPABILITY_HEADER: &str = "x-h2c-db-token";

/// Shared state of a 24/7 `h2c-homed` Home PC / Router Server.
pub struct HomeServerNode {
    pub data_dir: PathBuf,
    pub home_domain: H2cDomain,
    pub home_root: RootIdentity,
    pub lan_ipv4: Ipv4Addr,
    pub cloud_vlan_ipv4: Ipv4Addr,
    pub vpn_server_host: String,
    pub ports: FeaturePortMap,
    pub vpn_uplink: Arc<VpnUplinkManager>,
    pub accounts: Arc<HouseholdDirectory>,
    pub firewall: Arc<HomeFeatureFirewall>,
    pub storage: Arc<UnifiedHomeStorage>,
    pub db: Arc<IsolatedHomeDbEngine>,
    pub rdp: Arc<OptInRdpBroker>,
    pub buddy_vaults: Arc<HostedBuddyVaultStore>,
    pub commercial: Arc<CommercialAccessRegistry>,
    pub mail_relay: Arc<RwLock<MailRelayConfig>>,
    pub local_ca: X509CaAuthority,
    pub tls_leaf_key: TlsLeafKeyMaterial,
    pub local_tls_cert: IssuedX509Cert,
    pub global_ca_cert: RwLock<Option<(IssuedX509Cert, Vec<u8>, String)>>, // (leaf, root_ca_der, root_ca_pem)
    pub corporate_dane_record: CorporateTlsDaneRecord,
    share_grants: RwLock<BTreeMap<String, ShareCapabilityGrant>>,
    h2cs_sessions: RwLock<BTreeMap<[u8; 32], H2csSession>>,
}

/// Public telemetry returned by `GET /v1/status`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HomeServerStatus {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    pub endpoints: HomeArpaEndpoints,
    pub corporate_tls_dane_txt: String,
    pub firewall: FirewallStatusSnapshot,
    pub enrolled_family_members: Vec<FamilyMemberSummary>,
    pub attached_usb_volumes: Vec<AttachedUsbVolume>,
    pub snapshots_count: usize,
}

impl HomeServerNode {
    /// Initialize a complete `HomeServerNode` at `data_dir` with 100% default-deny feature firewalling
    /// and default Home-Lab VPN uplink management.
    pub async fn initialize(
        data_dir: &Path,
        home_domain: H2cDomain,
        home_root: RootIdentity,
        lan_ipv4: Ipv4Addr,
        cloud_vlan_ipv4: Ipv4Addr,
        vpn_server_host: String,
        ports: FeaturePortMap,
    ) -> Result<Arc<Self>> {
        let mode = PlatformVpnMode::HomeLabSelfManaged {
            config_persist_path: data_dir.join("homelab-vpn-uplink.json"),
        };
        let initial_vpn = VpnUplinkConfig {
            server_host: vpn_server_host.clone(),
            ..VpnUplinkConfig::default()
        };
        Self::initialize_with_vpn_mode(
            data_dir,
            home_domain,
            home_root,
            lan_ipv4,
            cloud_vlan_ipv4,
            vpn_server_host,
            ports,
            mode,
            initial_vpn,
        )
        .await
    }

    /// Initialize a `HomeServerNode` with an explicit [`PlatformVpnMode`] (`RouterFirmwareManaged`
    /// for built-in H2C routers vs `HomeLabSelfManaged` for standalone 24/7 PCs/home labs).
    #[allow(clippy::too_many_arguments)]
    pub async fn initialize_with_vpn_mode(
        data_dir: &Path,
        home_domain: H2cDomain,
        home_root: RootIdentity,
        lan_ipv4: Ipv4Addr,
        cloud_vlan_ipv4: Ipv4Addr,
        vpn_server_host: String,
        ports: FeaturePortMap,
        vpn_mode: PlatformVpnMode,
        initial_vpn_config: VpnUplinkConfig,
    ) -> Result<Arc<Self>> {
        let now = unix_now();
        let vpn_uplink = Arc::new(VpnUplinkManager::open(vpn_mode, initial_vpn_config).await?);
        let accounts = Arc::new(HouseholdDirectory::new(&home_root)?);
        let firewall = Arc::new(HomeFeatureFirewall::new_default_deny(
            home_root.public_key().clone(),
            ports,
        ));
        let storage = Arc::new(UnifiedHomeStorage::open(data_dir).await?);
        let db = Arc::new(
            IsolatedHomeDbEngine::open(
                data_dir,
                home_root.public_key().clone(),
                Arc::clone(&accounts),
                Arc::clone(&firewall),
            )
            .await?,
        );
        let rdp = Arc::new(OptInRdpBroker::new(
            home_root.public_key().clone(),
            Arc::clone(&accounts),
            Arc::clone(&firewall),
        ));
        let buddy_vaults = Arc::new(HostedBuddyVaultStore::default());
        let commercial = Arc::new(CommercialAccessRegistry::new());

        // Restore encrypted control-plane state across reboots if `<data_dir>/control-plane.sealed.cbor` exists!
        if let Some(cp) = load_sealed_control_plane(data_dir, &home_root).await? {
            let local_ca = X509CaAuthority::from_secret_cbor(&cp.local_ca_cbor)?;
            accounts.import_persisted_state(cp.household).await?;
            firewall.import_persisted_state(cp.firewall).await;
            db.import_persisted_state(cp.db_control).await;
            storage.import_persisted_state(cp.storage_meta).await;
            commercial.import_persisted_state(cp.commercial).await;

            return Ok(Arc::new(Self {
                data_dir: data_dir.to_path_buf(),
                home_domain,
                home_root,
                lan_ipv4,
                cloud_vlan_ipv4,
                vpn_server_host,
                ports,
                vpn_uplink,
                accounts,
                firewall,
                storage,
                db,
                rdp,
                buddy_vaults,
                commercial,
                mail_relay: Arc::new(RwLock::new(cp.mail_relay)),
                local_ca,
                tls_leaf_key: cp.tls_leaf_key,
                local_tls_cert: cp.local_tls_cert,
                global_ca_cert: RwLock::new(cp.global_ca_cert),
                corporate_dane_record: cp.corporate_dane_record,
                share_grants: RwLock::new(cp.share_grants),
                h2cs_sessions: RwLock::new(BTreeMap::new()),
            }));
        }

        // Fresh first-time initialization: generate Per-Home Local CA + Leaf TLS keypair + Corporate DANE record
        let local_ca = X509CaAuthority::generate(
            format!("OpenH2C Home Local CA ({})", &home_root.vlan_id().to_string()[..12]),
            "OpenH2C Household Trust",
            now.saturating_sub(86_400),
            now + 86_400 * 3650,
        )?;
        let tls_leaf_key = TlsLeafKeyMaterial::generate()?;
        let endpoints = HomeArpaEndpoints::for_vlan_id(home_root.vlan_id());
        let local_tls_cert = local_ca.sign_tls_server_cert(
            &tls_leaf_key.public_point,
            endpoints.local_tls_dns_sans(),
            vec![
                IpAddr::V4(lan_ipv4),
                IpAddr::V4(cloud_vlan_ipv4),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
            Some(home_root.vlan_id()),
            now.saturating_sub(300),
            now + 86_400 * 365,
        )?;
        let corporate_dane_record = CorporateTlsDaneRecord::issue(
            &home_root,
            &tls_leaf_key.spki_der,
            now.saturating_sub(60),
            now + 86_400 * 365,
        )?;

        let node = Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            home_domain,
            home_root,
            lan_ipv4,
            cloud_vlan_ipv4,
            vpn_server_host,
            ports,
            vpn_uplink,
            accounts,
            firewall,
            storage,
            db,
            rdp,
            buddy_vaults,
            commercial,
            mail_relay: Arc::new(RwLock::new(MailRelayConfig::default())),
            local_ca,
            tls_leaf_key,
            local_tls_cert,
            global_ca_cert: RwLock::new(None),
            corporate_dane_record,
            share_grants: RwLock::new(BTreeMap::new()),
            h2cs_sessions: RwLock::new(BTreeMap::new()),
        });
        node.save_control_plane().await?;
        Ok(node)
    }

    /// Atomically seal (`XChaCha20-Poly1305`) and persist all `h2c-homed` control-plane state to
    /// `<data_dir>/control-plane.sealed.cbor` so every account, CA cert, firewall grant, USB mount,
    /// snapshot, and token survives router/host reboots.
    pub async fn save_control_plane(&self) -> Result<()> {
        let state = PersistedHomeControlPlane {
            local_ca_cbor: self.local_ca.to_secret_cbor()?,
            tls_leaf_key: self.tls_leaf_key.clone(),
            local_tls_cert: self.local_tls_cert.clone(),
            global_ca_cert: self.global_ca_cert.read().await.clone(),
            corporate_dane_record: self.corporate_dane_record.clone(),
            household: self.accounts.export_persisted_state().await?,
            firewall: self.firewall.export_persisted_state().await,
            db_control: self.db.export_persisted_state().await,
            storage_meta: self.storage.export_persisted_state().await,
            share_grants: self.share_grants.read().await.clone(),
            mail_relay: self.mail_relay.read().await.clone(),
            commercial: self.commercial.export_persisted_state().await,
        };
        save_sealed_control_plane(&self.data_dir, &self.home_root, &state).await
    }

    /// Register a root-signed post-quantum [`ShareCapabilityGrant`] and return a compact 32-hex
    /// `share_id` suitable for short `?share=<share_id>` cross-ecosystem sharing URLs!
    pub async fn register_share_grant(&self, grant: ShareCapabilityGrant) -> Result<String> {
        let cbor = to_canonical_cbor(&grant)?;
        let digest = domain_hash("H2C-v1-COMPACT-SHARE-ID", &[&cbor]);
        let share_id = hex::encode(&digest[..16]);
        self.share_grants
            .write()
            .await
            .insert(share_id.clone(), grant);
        self.save_control_plane().await?;
        Ok(share_id)
    }

    /// Look up a registered post-quantum [`ShareCapabilityGrant`] by its compact `share_id`.
    pub async fn lookup_share_grant(&self, share_id: &str) -> Option<ShareCapabilityGrant> {
        self.share_grants.read().await.get(share_id).cloned()
    }

    /// Enroll a family member (`ryan`, `alice`, `leo`) and initialize their isolated directories.
    pub async fn enroll_family_member(
        &self,
        member_id: impl Into<String>,
        display_name: impl Into<String>,
        role: h2c_core::FamilyRole,
        app_password: Option<String>,
    ) -> Result<crate::accounts::EnrolledFamilyMember> {
        let enrolled = self
            .accounts
            .enroll_member(&self.home_root, member_id, display_name, role, app_password)
            .await?;
        self.storage
            .init_member_directories(&enrolled.member_id)
            .await?;
        self.save_control_plane().await?;
        Ok(enrolled)
    }

    /// Obtain and install a zero-knowledge, cross-home MITM-proof TLS certificate
    /// (`*.<vlan_prefix>.home.arpa`) from `ca.openh2c.org`.
    pub async fn enroll_with_openh2c_global_ca(
        &self,
        ca_base_url: &str,
    ) -> Result<IssuedX509Cert> {
        let base = h2c_advd::store::normalize_peer_url(ca_base_url)
            .map_err(|e| HomeError::BadRequest(format!("invalid ca.openh2c.org URL: {e}")))?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| HomeError::Io(format!("HTTP client init failed: {e}")))?;

        let csr =
            ZeroKnowledgeCertRequest::sign(&self.home_root, &self.tls_leaf_key, unix_now())?;
        let csr_cbor = to_canonical_cbor(&csr)?;

        let cert_resp = http
            .post(format!("{base}/v1/ca/issue-home-cert"))
            .header(reqwest::header::CONTENT_TYPE, "application/cbor")
            .header(reqwest::header::ACCEPT, "application/cbor")
            .body(csr_cbor)
            .send()
            .await
            .map_err(|e| HomeError::Io(format!("ca.openh2c.org cert issuance failed: {e}")))?;
        if !cert_resp.status().is_success() {
            let status = cert_resp.status();
            let detail = cert_resp.text().await.unwrap_or_default();
            return Err(HomeError::Io(format!(
                "ca.openh2c.org cert issuance HTTP {status}: {detail}"
            )));
        }
        let cert_bytes = cert_resp
            .bytes()
            .await
            .map_err(|e| HomeError::Io(format!("read ca.openh2c.org response failed: {e}")))?;
        let issued: IssuedX509Cert = from_cbor_bytes(&cert_bytes)?;

        let root_resp = http
            .get(format!("{base}/v1/ca/root.pem"))
            .send()
            .await
            .map_err(|e| HomeError::Io(format!("fetch ca.openh2c.org root.pem failed: {e}")))?;
        if !root_resp.status().is_success() {
            return Err(HomeError::Io(format!(
                "fetch ca.openh2c.org root.pem HTTP {}",
                root_resp.status()
            )));
        }
        let root_pem = root_resp
            .text()
            .await
            .map_err(|e| HomeError::Io(format!("decode ca.openh2c.org root.pem failed: {e}")))?;
        let root_der = pem_to_der_bytes(&root_pem)?;
        *self.global_ca_cert.write().await = Some((issued.clone(), root_der, root_pem));
        self.save_control_plane().await?;
        Ok(issued)
    }
}

/// Build the unified `axum::Router` serving `h2c://`, `https://`, and post-quantum `h2cs://` frames.
pub fn build_home_router(node: Arc<HomeServerNode>) -> Router {
    Router::new()
        .route("/v1/health", get(|| async { (StatusCode::OK, "ok") }))
        .route("/v1/status", get(handle_status))
        .route("/v1/audit", get(handle_get_audit_log))
        // Default-Deny Feature Firewall & Opt-In Grant Endpoints
        .route("/v1/firewall/status", get(handle_firewall_status))
        .route("/v1/firewall/nftables", get(handle_firewall_nftables))
        .route("/v1/opt-in/storage", put(handle_opt_in_storage))
        .route("/v1/opt-in/database", put(handle_opt_in_database))
        .route(
            "/v1/opt-in/rdp",
            get(handle_list_rdp_sessions).put(handle_opt_in_rdp),
        )
        .route(
            "/v1/opt-in/rdp/{device_id}",
            delete(handle_revoke_rdp_opt_in),
        )
        .route(
            "/v1/rdp/connect/{device_id}",
            get(handle_download_rdp_file),
        )
        // USB Add-On Storage Extension & Local USB Backup Endpoints
        .route("/v1/usb/candidates", get(handle_usb_candidates))
        .route(
            "/v1/usb/volumes",
            get(handle_list_usb_volumes).post(handle_attach_usb_volume),
        )
        .route(
            "/v1/usb/volumes/{volume_id}/detach",
            post(handle_detach_usb_volume),
        )
        .route(
            "/v1/usb/volumes/{volume_id}/backup/{snapshot_id}",
            post(handle_usb_backup_sync),
        )
        // Ransomware-Proof Snapshots & Zero-Knowledge Buddy Backup
        .route(
            "/v1/snapshots",
            get(handle_list_snapshots).post(handle_create_snapshot),
        )
        .route("/v1/snapshots/restore", post(handle_restore_snapshot))
        .route(
            "/v1/buddy/export/{snapshot_id}",
            post(handle_export_buddy_bundle),
        )
        .route(
            "/v1/buddy/vaults/{vlan_id}/{bundle_id}",
            get(handle_get_hosted_buddy_bundle).put(handle_put_hosted_buddy_bundle),
        )
        // Isolated Per-Schema SQLite Relational Databases (`db.home.arpa`)
        .route("/v1/db/{db_scope}/migrate", post(handle_db_migrate))
        .route("/v1/db/{db_scope}/query", post(handle_db_query))
        .route("/v1/db/revoke-token", post(handle_db_revoke_token))
        // Personal & Family `.eml` Email Vault (`mail.home.arpa`) & Cloud VLAN MX Delivery
        .route(
            "/v1/mail/messages",
            get(handle_list_mail).post(handle_store_mail),
        )
        .route(
            "/v1/mail/messages/{folder}/{message_id}/raw",
            get(handle_get_raw_mail),
        )
        .route("/v1/mail/mx-deliver", post(handle_inbound_mx_deliver))
        // 100% Local ACL-Filtered Full-Text Search
        .route("/v1/search", get(handle_local_search))
        // Local L2 LAN Device Discovery (`arp` + DHCP leases + collision-free NETMAP aliases)
        .route("/v1/lan/devices", get(handle_lan_devices))
        // 1-Tap Per-Member Device Config Generators (`.mobileconfig` & Cross-Platform JSON)
        .route(
            "/v1/provision/apple.mobileconfig",
            get(handle_apple_mobileconfig),
        )
        .route(
            "/v1/provision/bundle.json",
            get(handle_cross_platform_bundle),
        )
        // Native `h2cs://#my-home` 1-RTT Post-Quantum Channel
        .route("/v1/h2cs/handshake", post(handle_h2cs_handshake))
        .route("/v1/h2cs/invoke", post(handle_h2cs_invoke))
        // OAuth2 / "Connect My Home Cloud" Consent & Token Exchange
        .route("/oauth/authorize", get(handle_oauth_authorize))
        .route("/oauth/approve", post(handle_oauth_approve))
        .route("/oauth/token", post(handle_oauth_token))
        // S3-Compatible Object Storage (`s3.home.arpa`) & RFC 4918 WebDAV (`files.home.arpa`)
        .route("/s3/{bucket}", get(handle_s3_list_bucket))
        .route("/s3/{bucket}/{*key}", any(handle_s3_object))
        .route("/webdav", any(handle_webdav))
        .route("/webdav/", any(handle_webdav))
        .route("/webdav/{*dav_path}", any(handle_webdav))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(node)
}

/// Bind a plain-IP `h2c://` HTTP listener (used inside the VPN-encrypted Cloud VLAN / local LAN).
pub async fn spawn_http_h2c_server(
    node: Arc<HomeServerNode>,
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_home_router(node);
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            warn!(%err, "h2c-homed HTTP server exited");
        }
    });
    Ok((local_addr, handle))
}

/// Bind a Dual-CA TLS 1.3 (`https://`) server presenting:
/// - `ca.openh2c.org`'s `OpenH2C Global Root CA`-signed leaf certificate for `*.<vlan_prefix>.home.arpa` SNI!
/// - `#my-home`'s `Per-Home Local CA`-signed leaf certificate for `*.home.arpa` (`s3.home.arpa`, etc.) & IP literals!
pub async fn spawn_https_tls_server(
    node: Arc<HomeServerNode>,
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let signing_key = any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        node.tls_leaf_key.pkcs8_der.clone(),
    )))
    .map_err(|e| HomeError::Io(format!("load TLS ECDSA P-256 key: {e}")))?;

    let local_certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(node.local_tls_cert.cert_der.clone())],
        Arc::clone(&signing_key),
    ));

    let global_certified = node
        .global_ca_cert
        .read()
        .await
        .as_ref()
        .map(|(cert, _, _)| {
            Arc::new(CertifiedKey::new(
                vec![CertificateDer::from(cert.cert_der.clone())],
                Arc::clone(&signing_key),
            ))
        });

    let vlan_suffix = format!(
        ".{}.home.arpa",
        HomeArpaEndpoints::for_vlan_id(node.home_root.vlan_id()).vlan_subdomain_prefix
    );
    let resolver = Arc::new(DualCaSniResolver {
        vlan_suffix,
        local_certified,
        global_certified,
    });

    let mut tls_cfg = TlsServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| HomeError::Io(format!("TLS protocol config: {e}")))?
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_home_router(node);

    let handle = tokio::spawn(async move {
        while let Ok((tcp_stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let app = router.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acc.accept(tcp_stream).await {
                    let io = TokioIo::new(tls_stream);
                    let svc = TowerToHyperService::new(app);
                    let _ = HyperConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });
    Ok((local_addr, handle))
}

#[derive(Debug)]
struct DualCaSniResolver {
    vlan_suffix: String,
    local_certified: Arc<CertifiedKey>,
    global_certified: Option<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for DualCaSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name()
            && sni.to_ascii_lowercase().ends_with(&self.vlan_suffix)
            && let Some(global) = &self.global_certified
        {
            return Some(Arc::clone(global));
        }
        Some(Arc::clone(&self.local_certified))
    }
}

// ============================================================================
// Client Helper for Native `h2cs://#my-home` Post-Quantum Calls
// ============================================================================

/// Execute a 1-RTT hybrid post-quantum `h2cs://` session against `base_http_url`, verifying
/// `#my-home`'s `Ed448 + SLH-DSA-SHAKE-256f` root key and encrypting the application request/response
/// end-to-end with `X448 + ML-KEM-1024` + `XChaCha20-Poly1305`!
pub async fn invoke_over_h2cs(
    http: &reqwest::Client,
    base_http_url: &str,
    expected_vlan_id: Option<VlanId>,
    app_req: &H2csAppRequest,
) -> Result<(H2csAppResponse, VlanId)> {
    let (hs, client_hello) = H2csClientHandshake::initiate(expected_vlan_id)?;
    let hello_bytes = to_canonical_cbor(&client_hello)?;
    let hs_resp = http
        .post(format!("{base_http_url}/v1/h2cs/handshake"))
        .header(reqwest::header::CONTENT_TYPE, "application/cbor")
        .body(hello_bytes)
        .send()
        .await
        .map_err(|e| HomeError::Io(format!("h2cs handshake transport: {e}")))?;
    if !hs_resp.status().is_success() {
        return Err(HomeError::Unauthorized(format!(
            "h2cs handshake failed: {}",
            hs_resp.status()
        )));
    }
    let srv_hello: H2csServerHello = from_cbor_bytes(
        &hs_resp
            .bytes()
            .await
            .map_err(|e| HomeError::Io(e.to_string()))?,
    )?;
    let (mut session, verified_vlan) = hs.finalize(&srv_hello)?;

    let sealed_req = session.seal_message(app_req)?;
    let inv_resp = http
        .post(format!("{base_http_url}/v1/h2cs/invoke"))
        .header(reqwest::header::CONTENT_TYPE, "application/cbor")
        .body(to_canonical_cbor(&sealed_req)?)
        .send()
        .await
        .map_err(|e| HomeError::Io(format!("h2cs invoke transport: {e}")))?;
    if !inv_resp.status().is_success() {
        return Err(HomeError::BadRequest(format!(
            "h2cs invoke HTTP {}",
            inv_resp.status()
        )));
    }
    let sealed_resp: H2csEncryptedRecord = from_cbor_bytes(
        &inv_resp
            .bytes()
            .await
            .map_err(|e| HomeError::Io(e.to_string()))?,
    )?;
    let app_resp: H2csAppResponse = session.open_message(&sealed_resp)?;
    Ok((app_resp, verified_vlan))
}

// ============================================================================
// Route Handlers
// ============================================================================

async fn handle_status(State(node): State<Arc<HomeServerNode>>) -> Result<Json<HomeServerStatus>> {
    let status = HomeServerStatus {
        suite: SuiteId::Suite1Curve448HybridPq,
        vlan_id: *node.home_root.vlan_id(),
        endpoints: HomeArpaEndpoints::for_vlan_id(node.home_root.vlan_id()),
        corporate_tls_dane_txt: node.corporate_dane_record.to_dns_txt_value()?,
        firewall: node.firewall.status_snapshot().await,
        enrolled_family_members: node.accounts.list_members().await,
        attached_usb_volumes: node.storage.list_usb_volumes().await,
        snapshots_count: node.storage.list_snapshots().await.len(),
    };
    Ok(Json(status))
}

async fn handle_get_audit_log(
    State(node): State<Arc<HomeServerNode>>,
) -> Result<Json<Vec<AuditLogEntry>>> {
    Ok(Json(node.accounts.export_verified_audit_log().await?))
}

async fn handle_firewall_status(
    State(node): State<Arc<HomeServerNode>>,
) -> Json<FirewallStatusSnapshot> {
    Json(node.firewall.status_snapshot().await)
}

async fn handle_firewall_nftables(State(node): State<Arc<HomeServerNode>>) -> impl IntoResponse {
    let rules = node.firewall.render_linux_nftables_ruleset(53).await;
    (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], rules)
}

async fn handle_opt_in_storage(
    State(node): State<Arc<HomeServerNode>>,
    Json(grant): Json<ObjectStorageOptInGrant>,
) -> Result<Json<FirewallStatusSnapshot>> {
    node.firewall.install_object_storage_opt_in(grant).await?;
    node.save_control_plane().await?;
    Ok(Json(node.firewall.status_snapshot().await))
}

async fn handle_opt_in_database(
    State(node): State<Arc<HomeServerNode>>,
    Json(grant): Json<DatabaseOptInGrant>,
) -> Result<Json<FirewallStatusSnapshot>> {
    node.firewall.install_database_opt_in(grant).await?;
    node.save_control_plane().await?;
    Ok(Json(node.firewall.status_snapshot().await))
}

async fn handle_list_rdp_sessions(
    State(node): State<Arc<HomeServerNode>>,
) -> Json<Vec<ActiveRdpSessionInfo>> {
    Json(node.rdp.list_active_sessions().await)
}

async fn handle_opt_in_rdp(
    State(node): State<Arc<HomeServerNode>>,
    Json(grant): Json<RdpOptInGrant>,
) -> Result<Json<ActiveRdpSessionInfo>> {
    let info = node.rdp.enable_device_opt_in(grant).await?;
    node.save_control_plane().await?;
    Ok(Json(info))
}

async fn handle_revoke_rdp_opt_in(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(device_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let caller = node
        .accounts
        .authenticate_http_headers("DELETE", "/v1/opt-in/rdp", "", &headers, &[])
        .await?;
    node.rdp
        .revoke_device_opt_in(&caller.member_id, &device_id)
        .await?;
    node.save_control_plane().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_download_rdp_file(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(raw_device): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/rdp/connect", "", &headers, &[])
        .await?;
    let enrolled = node
        .accounts
        .get_member(&caller.member_id)
        .await
        .ok_or_else(|| HomeError::Unauthorized("unknown member".to_string()))?;
    let device_id = raw_device.trim_end_matches(".rdp");
    let rdp_content = node
        .rdp
        .generate_rdp_connection_file(
            &enrolled.member_id,
            &enrolled.app_password,
            device_id,
            "rdp.home.arpa",
            node.ports.rdp_port,
        )
        .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-rdp")],
        rdp_content,
    )
        .into_response())
}

async fn handle_usb_candidates() -> Json<Vec<DetectedUsbMountCandidate>> {
    Json(detect_linux_usb_mount_candidates())
}

async fn handle_lan_devices(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<crate::lan_scan::LanDevicesSnapshot>> {
    let _caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/lan/devices", "", &headers, &[])
        .await?;
    Ok(Json(crate::lan_scan::discover_local_lan_devices(
        node.cloud_vlan_ipv4,
    )))
}

async fn handle_list_usb_volumes(
    State(node): State<Arc<HomeServerNode>>,
) -> Json<Vec<AttachedUsbVolume>> {
    Json(node.storage.list_usb_volumes().await)
}

async fn handle_attach_usb_volume(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<AttachUsbVolumeRequest>,
) -> Result<Json<AttachedUsbVolume>> {
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/usb/volumes", "", &headers, &[])
        .await?;
    if caller.role != h2c_core::FamilyRole::ParentAdmin {
        return Err(HomeError::Forbidden(
            "only a ParentAdmin may attach or manage USB storage drives".to_string(),
        ));
    }
    let vol = node.storage.attach_usb_volume(req).await?;
    let _ = node
        .accounts
        .record_audit(
            &caller.member_id,
            "usb_storage",
            &vol.volume_id,
            &format!("attached_usb(role={:?})", vol.role),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(vol))
}

async fn handle_detach_usb_volume(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(volume_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<AttachedUsbVolume>> {
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/usb/volumes/detach", "", &headers, &[])
        .await?;
    if caller.role != h2c_core::FamilyRole::ParentAdmin {
        return Err(HomeError::Forbidden(
            "only a ParentAdmin may detach USB storage drives".to_string(),
        ));
    }
    let detached = node.storage.detach_usb_volume(&volume_id).await?;
    node.save_control_plane().await?;
    Ok(Json(detached))
}

async fn handle_usb_backup_sync(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath((volume_id, snapshot_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<UsbBackupSyncReport>> {
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/usb/backup", "", &headers, &[])
        .await?;
    if caller.role != h2c_core::FamilyRole::ParentAdmin {
        return Err(HomeError::Forbidden(
            "only a ParentAdmin may trigger full USB backups".to_string(),
        ));
    }
    let report = sync_snapshot_and_dbs_to_usb(&node.storage, &volume_id, &snapshot_id).await?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotReq {
    label: String,
}

async fn handle_list_snapshots(
    State(node): State<Arc<HomeServerNode>>,
) -> Json<Vec<SnapshotManifest>> {
    Json(node.storage.list_snapshots().await)
}

async fn handle_create_snapshot(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<CreateSnapshotReq>,
) -> Result<Json<SnapshotManifest>> {
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/snapshots", "", &headers, &[])
        .await?;
    let snap = node
        .storage
        .create_snapshot(&caller.member_id, req.label)
        .await?;
    node.save_control_plane().await?;
    Ok(Json(snap))
}

async fn handle_restore_snapshot(
    State(node): State<Arc<HomeServerNode>>,
    Json(cmd): Json<RootSignedSnapshotCommand>,
) -> Result<Json<serde_json::Value>> {
    let restored = node
        .storage
        .restore_snapshot_root_verified(node.home_root.public_key(), &cmd)
        .await?;
    node.save_control_plane().await?;
    Ok(Json(serde_json::json!({ "restored_files": restored })))
}

async fn handle_export_buddy_bundle(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(snapshot_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<EncryptedBuddyBundle>> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::BuddyBackup)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: Buddy Backup feature is disabled".to_string(),
        ));
    }
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/buddy/export", "", &headers, &[])
        .await?;
    if caller.role != h2c_core::FamilyRole::ParentAdmin {
        return Err(HomeError::Forbidden(
            "only ParentAdmin may export Buddy Backup disaster-recovery bundles".to_string(),
        ));
    }
    let bundle = seal_snapshot_for_buddy(&node.home_root, &node.storage, &snapshot_id).await?;
    let _ = restore_from_buddy_bundle; // exported in crate API
    Ok(Json(bundle))
}

async fn handle_put_hosted_buddy_bundle(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath((_vlan_id, _bundle_id)): AxumPath<(String, String)>,
    Json(bundle): Json<EncryptedBuddyBundle>,
) -> Result<StatusCode> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::BuddyBackup)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: Buddy Backup feature is disabled".to_string(),
        ));
    }
    node.buddy_vaults.store_bundle(bundle).await;
    Ok(StatusCode::CREATED)
}

async fn handle_get_hosted_buddy_bundle(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath((vlan_hex, bundle_id)): AxumPath<(String, String)>,
) -> Result<Json<EncryptedBuddyBundle>> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::BuddyBackup)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: Buddy Backup feature is disabled".to_string(),
        ));
    }
    let vlan_id: VlanId = vlan_hex
        .parse()
        .map_err(|e: h2c_core::H2cError| HomeError::BadRequest(e.to_string()))?;
    let bundle = node
        .buddy_vaults
        .fetch_bundle(&vlan_id, &bundle_id)
        .await
        .ok_or_else(|| HomeError::NotFound(format!("buddy bundle `{bundle_id}`")))?;
    Ok(Json(bundle))
}

async fn handle_db_migrate(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(db_scope): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<SchemaMigrationRequest>,
) -> Result<Json<SchemaMigrationOutcome>> {
    if let Some(comm) = node
        .commercial
        .try_authenticate_bearer_or_header(&headers)
        .await?
    {
        comm.enforce_db(&db_scope, h2c_core::DbOperation::MigrateSchema)?;
        let tok = mint_ephemeral_db_token(&node, &comm, &db_scope)?;
        return Ok(Json(node.db.migrate_schema(&db_scope, &tok, req).await?));
    }
    let token = extract_db_capability_token(&node, &headers).await?;
    Ok(Json(node.db.migrate_schema(&db_scope, &token, req).await?))
}

async fn handle_db_query(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath(db_scope): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<SqlStatementRequest>,
) -> Result<Json<SqlStatementResponse>> {
    if let Some(comm) = node
        .commercial
        .try_authenticate_bearer_or_header(&headers)
        .await?
    {
        let upper = req.sql.trim_start().to_ascii_uppercase();
        let op = if req.unseal_vault_fields {
            h2c_core::DbOperation::ReadEncryptedVaultField
        } else if upper.starts_with("SELECT") {
            h2c_core::DbOperation::Select
        } else if upper.starts_with("DELETE") {
            h2c_core::DbOperation::Delete
        } else {
            h2c_core::DbOperation::InsertUpdate
        };
        comm.enforce_db(&db_scope, op)?;
        let tok = mint_ephemeral_db_token(&node, &comm, &db_scope)?;
        return Ok(Json(node.db.execute_statement(&db_scope, &tok, req).await?));
    }
    let token = extract_db_capability_token(&node, &headers).await?;
    Ok(Json(
        node.db.execute_statement(&db_scope, &token, req).await?,
    ))
}

fn mint_ephemeral_db_token(
    node: &HomeServerNode,
    comm: &CommercialCaller,
    db_scope: &str,
) -> Result<DbSchemaCapabilityToken> {
    let mut ops = Vec::new();
    for s in &comm.db_scopes {
        if s.db_scope == db_scope {
            if s.allow_select {
                ops.push(h2c_core::DbOperation::Select);
            }
            if s.allow_write {
                ops.push(h2c_core::DbOperation::InsertUpdate);
                ops.push(h2c_core::DbOperation::Delete);
            }
            if s.allow_migrate {
                ops.push(h2c_core::DbOperation::MigrateSchema);
            }
            if s.allow_vault_read {
                ops.push(h2c_core::DbOperation::ReadEncryptedVaultField);
            }
        }
    }
    let now = unix_now();
    Ok(DbSchemaCapabilityToken::issue(
        &node.home_root,
        db_scope,
        format!("api-key:{}", comm.key_id),
        ops,
        1,
        now.saturating_sub(5),
        now + 60,
    )?)
}

#[derive(Debug, Default, Deserialize)]
pub struct OAuthAuthorizeQuery {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub app_label: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
}

pub async fn handle_oauth_authorize(
    State(node): State<Arc<HomeServerNode>>,
    Query(q): Query<OAuthAuthorizeQuery>,
) -> impl IntoResponse {
    let label = if q.app_label.trim().is_empty() {
        q.client_id.clone()
    } else {
        q.app_label
    };
    let html = render_oauth_consent_html(
        node.home_domain.as_str(),
        &q.client_id,
        &label,
        &q.redirect_uri,
        &q.scope,
        &q.state,
        &q.code_challenge,
        &q.code_challenge_method,
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
}

#[derive(Debug, Deserialize)]
pub struct OAuthApproveRequest {
    pub client_id: String,
    #[serde(default)]
    pub app_label: String,
    pub redirect_uri: String,
    pub scope: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub approved_by: Option<String>,
}

pub async fn handle_oauth_approve(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let req: OAuthApproveRequest = if ct.contains("application/x-www-form-urlencoded") {
        let mut map = BTreeMap::new();
        for pair in body.split(|&b| b == b'&') {
            if pair.is_empty() {
                continue;
            }
            let s = String::from_utf8_lossy(pair);
            let (k, v) = s.split_once('=').unwrap_or((&s, ""));
            map.insert(percent_decode_simple(k), percent_decode_simple(v));
        }
        OAuthApproveRequest {
            client_id: map.remove("client_id").unwrap_or_default(),
            app_label: map.remove("app_label").unwrap_or_default(),
            redirect_uri: map.remove("redirect_uri").unwrap_or_default(),
            scope: map.remove("scope").unwrap_or_default(),
            state: map.remove("state").unwrap_or_default(),
            code_challenge: map.remove("code_challenge").unwrap_or_default(),
            code_challenge_method: map.remove("code_challenge_method").unwrap_or_default(),
            approved_by: map.remove("approved_by"),
        }
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| HomeError::BadRequest(format!("invalid OAuth approve JSON: {e}")))?
    };

    let approved_by = if let Some(b) = req.approved_by.clone() {
        b
    } else if let Ok(member) = node
        .accounts
        .authenticate_http_headers("POST", "/oauth/approve", "", &headers, &[])
        .await
    {
        member.member_id
    } else {
        "home-admin".to_string()
    };

    let label = if req.app_label.trim().is_empty() {
        req.client_id.clone()
    } else {
        req.app_label
    };
    let cc = if req.code_challenge.trim().is_empty() {
        None
    } else {
        Some(req.code_challenge.trim().to_string())
    };
    let ccm = if req.code_challenge_method.trim().is_empty() {
        None
    } else {
        Some(req.code_challenge_method.trim().to_string())
    };

    let code = node
        .commercial
        .create_authorization_code(
            req.client_id,
            label,
            req.redirect_uri.clone(),
            approved_by,
            &req.scope,
            cc,
            ccm,
        )
        .await?;

    let sep = if req.redirect_uri.contains('?') { '&' } else { '?' };
    let location = if req.state.is_empty() {
        format!("{}{sep}code={code}", req.redirect_uri)
    } else {
        format!("{}{sep}code={code}&state={}", req.redirect_uri, req.state)
    };

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));

    if wants_json {
        Ok(Json(serde_json::json!({
            "code": code,
            "state": req.state,
            "redirect_to": location,
        }))
        .into_response())
    } else {
        Ok((
            StatusCode::FOUND,
            [(header::LOCATION, location)],
            Vec::<u8>::new(),
        )
            .into_response())
    }
}

#[derive(Debug, Deserialize)]
pub struct OAuthTokenRequest {
    pub grant_type: String,
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub code_verifier: Option<String>,
}

pub async fn handle_oauth_token(
    State(node): State<Arc<HomeServerNode>>,
    Json(req): Json<OAuthTokenRequest>,
) -> Result<Json<serde_json::Value>> {
    if req.grant_type != "authorization_code" {
        return Err(HomeError::BadRequest(format!(
            "unsupported grant_type `{}` (expected `authorization_code`)",
            req.grant_type
        )));
    }
    let minted = node
        .commercial
        .exchange_authorization_code(
            &req.code,
            &req.client_id,
            &req.redirect_uri,
            req.code_verifier.as_deref(),
            crate::commercial::DEFAULT_API_KEY_TTL_SECS,
        )
        .await?;
    node.save_control_plane().await?;
    Ok(Json(serde_json::json!({
        "access_token": minted.api_key,
        "token_type": "Bearer",
        "expires_in": minted.expires_in,
        "expires_at_unix": minted.expires_at_unix,
        "scope": minted.scope_string,
        "key_id": minted.key_id,
        "s3_access_key_id": minted.s3_access_key_id,
        "s3_secret_access_key": minted.s3_secret_access_key,
    })))
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            )
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Deserialize)]
struct RevokeDbTokenReq {
    token: String,
}

async fn handle_db_revoke_token(
    State(node): State<Arc<HomeServerNode>>,
    Json(req): Json<RevokeDbTokenReq>,
) -> Result<StatusCode> {
    let tok = node.db.resolve_token_header(&req.token).await?;
    node.db.revoke_capability_token(&tok).await?;
    node.save_control_plane().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_inbound_mx_deliver(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<InboundMxDeliverRequest>,
) -> Result<Json<InboundMxDeliverResponse>> {
    let provided = headers
        .get(MX_RELAY_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| HomeError::Unauthorized("missing X-H2C-Mx-Relay-Token".to_string()))?;
    let relay_cfg = node.mail_relay.read().await.clone();
    let res = deliver_inbound_mx_email(
        &node.storage,
        &node.accounts,
        &node.firewall,
        &relay_cfg,
        provided,
        req,
    )
    .await?;
    let _ = node.save_control_plane().await;
    Ok(Json(res))
}

#[derive(Debug, Default, Deserialize)]
struct MailListQuery {
    #[serde(default)]
    family_shared: bool,
    #[serde(default = "default_mail_folder")]
    folder: String,
}

fn default_mail_folder() -> String {
    "inbox".to_string()
}

async fn handle_store_mail(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<StoreEmailRequest>,
) -> Result<Json<HostedEmailSummary>> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::MailVault)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: MailVault feature is disabled".to_string(),
        ));
    }
    let caller = node
        .accounts
        .authenticate_http_headers("POST", "/v1/mail/messages", "", &headers, &[])
        .await?;
    Ok(Json(store_email_file(&node.storage, &caller, req).await?))
}

async fn handle_list_mail(
    State(node): State<Arc<HomeServerNode>>,
    Query(q): Query<MailListQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<HostedEmailSummary>>> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::MailVault)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: MailVault feature is disabled".to_string(),
        ));
    }
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/mail/messages", "", &headers, &[])
        .await?;
    Ok(Json(
        list_email_files(
            &node.storage,
            &caller.member_id,
            caller.role,
            q.family_shared,
            &q.folder,
        )
        .await?,
    ))
}

async fn handle_get_raw_mail(
    State(node): State<Arc<HomeServerNode>>,
    AxumPath((folder, message_id)): AxumPath<(String, String)>,
    Query(q): Query<MailListQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    if !node
        .firewall
        .is_feature_open(HomeFeatureService::MailVault)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: MailVault feature is disabled".to_string(),
        ));
    }
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/mail/messages/raw", "", &headers, &[])
        .await?;
    let raw = read_raw_eml(
        &node.storage,
        &caller.member_id,
        caller.role,
        q.family_shared,
        &folder,
        &message_id,
    )
    .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "message/rfc822")],
        raw,
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    q: String,
}

async fn handle_local_search(
    State(node): State<Arc<HomeServerNode>>,
    Query(sq): Query<SearchQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<LocalSearchHit>>> {
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/search", "", &headers, &[])
        .await?;
    Ok(Json(
        node.storage
            .search_local(&caller.member_id, caller.role, &sq.q)
            .await,
    ))
}

async fn handle_apple_mobileconfig(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Response> {
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/provision/apple.mobileconfig", "", &headers, &[])
        .await?;
    let member = node
        .accounts
        .get_member(&caller.member_id)
        .await
        .ok_or_else(|| HomeError::Unauthorized("unknown member".to_string()))?;
    let global_ca = node.global_ca_cert.read().await.clone();
    let params = DeviceProvisioningParams {
        home_domain: node.home_domain.clone(),
        vlan_id: *node.home_root.vlan_id(),
        vpn_server_host: node.vpn_server_host.clone(),
        home_dns_server_ip: IpAddr::V4(node.cloud_vlan_ipv4),
        openh2c_root_ca_der: global_ca.as_ref().map(|(_, der, _)| der.clone()),
        home_local_ca_der: node.local_ca.root_cert_der.clone(),
        home_local_ca_pem: node.local_ca.root_cert_pem.clone(),
        openh2c_root_ca_pem: global_ca.map(|(_, _, pem)| pem),
        ports: node.ports,
    };
    let xml = generate_apple_mobileconfig(&params, &member);
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-apple-aspen-config")],
        xml,
    )
        .into_response())
}

async fn handle_cross_platform_bundle(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<CrossPlatformOnboardingBundle>> {
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/v1/provision/bundle.json", "", &headers, &[])
        .await?;
    let member = node
        .accounts
        .get_member(&caller.member_id)
        .await
        .ok_or_else(|| HomeError::Unauthorized("unknown member".to_string()))?;
    let global_ca = node.global_ca_cert.read().await.clone();
    let params = DeviceProvisioningParams {
        home_domain: node.home_domain.clone(),
        vlan_id: *node.home_root.vlan_id(),
        vpn_server_host: node.vpn_server_host.clone(),
        home_dns_server_ip: IpAddr::V4(node.cloud_vlan_ipv4),
        openh2c_root_ca_der: global_ca.as_ref().map(|(_, der, _)| der.clone()),
        home_local_ca_der: node.local_ca.root_cert_der.clone(),
        home_local_ca_pem: node.local_ca.root_cert_pem.clone(),
        openh2c_root_ca_pem: global_ca.map(|(_, _, pem)| pem),
        ports: node.ports,
    };
    Ok(Json(generate_cross_platform_bundle(&params, &member)))
}

async fn handle_h2cs_handshake(
    State(node): State<Arc<HomeServerNode>>,
    body: Bytes,
) -> Result<Response> {
    let client_hello: H2csClientHello = from_cbor_bytes(&body)?;
    let (srv_hello, session) =
        accept_h2cs_client_hello(&client_hello, &node.home_root, unix_now())?;
    node.h2cs_sessions
        .write()
        .await
        .insert(*session.session_id(), session);
    let out = to_canonical_cbor(&srv_hello)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/cbor")],
        out,
    )
        .into_response())
}

async fn handle_h2cs_invoke(
    State(node): State<Arc<HomeServerNode>>,
    body: Bytes,
) -> Result<Response> {
    let enc_req: H2csEncryptedRecord = from_cbor_bytes(&body)?;
    let app_req: H2csAppRequest = {
        let mut guard = node.h2cs_sessions.write().await;
        let session = guard.get_mut(&enc_req.session_id).ok_or_else(|| {
            HomeError::Unauthorized("unknown or expired H2CS session_id".to_string())
        })?;
        session.open_message(&enc_req)?
    };

    if app_req.path.starts_with("/v1/h2cs/") {
        return Err(HomeError::BadRequest(
            "recursive h2cs endpoint invocation forbidden".to_string(),
        ));
    }

    let method: Method = app_req
        .method
        .parse()
        .map_err(|_| HomeError::BadRequest("invalid H2CS method".to_string()))?;
    let mut builder = Request::builder().method(method).uri(&app_req.path);
    for (k, v) in &app_req.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    let inner_req = builder
        .body(Body::from(app_req.body))
        .map_err(|e| HomeError::BadRequest(e.to_string()))?;

    let router = build_home_router(Arc::clone(&node));
    let Ok(inner_resp) = router.oneshot(inner_req).await;
    let status = inner_resp.status().as_u16();
    let mut resp_headers = BTreeMap::new();
    for (k, v) in inner_resp.headers() {
        if let Ok(s) = v.to_str() {
            resp_headers.insert(k.to_string(), s.to_string());
        }
    }
    let resp_bytes = inner_resp
        .into_body()
        .collect()
        .await
        .map_err(|e| HomeError::Io(e.to_string()))?
        .to_bytes()
        .to_vec();

    let app_resp = H2csAppResponse {
        status,
        headers: resp_headers,
        body: resp_bytes,
    };
    let sealed_resp = {
        let mut guard = node.h2cs_sessions.write().await;
        let session = guard.get_mut(&enc_req.session_id).ok_or_else(|| {
            HomeError::Unauthorized("H2CS session closed during dispatch".to_string())
        })?;
        session.seal_message(&app_resp)?
    };
    let out = to_canonical_cbor(&sealed_resp)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/cbor")],
        out,
    )
        .into_response())
}

async fn extract_db_capability_token(
    node: &HomeServerNode,
    headers: &HeaderMap,
) -> Result<DbSchemaCapabilityToken> {
    let raw = headers
        .get(DB_CAPABILITY_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            HomeError::Unauthorized(format!("missing `{DB_CAPABILITY_HEADER}` capability header"))
        })?;
    node.db.resolve_token_header(raw).await
}

fn pem_to_der_bytes(pem: &str) -> Result<Vec<u8>> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    use base64::prelude::*;
    BASE64_STANDARD
        .decode(b64)
        .map_err(|e| HomeError::BadRequest(format!("invalid PEM base64: {e}")))
}
