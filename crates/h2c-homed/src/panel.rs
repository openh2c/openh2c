//! Open-Source Router & Home-Lab Admin Web Portal (`http://10.0.0.1:9801` / `panel.rs`).
//!
//! Designed as an embeddable, zero-external-dependency reference management panel that both
//! **H2C-enabled router manufacturers** (OpenWrt / OEM NVRAM firmware) and **home-lab users**
//! can run out of the box on port `9801`:
//! - **Built-In Router Mode ([`crate::vpn_uplink::PlatformVpnMode::RouterFirmwareManaged`]):**
//!   Displays live read-only VPN connection status from router mainboard NVRAM / Linux network
//!   interfaces and links to the router's mainboard WAN/VPN UI while preventing conflicting edits.
//! - **Home-Lab Mode ([`crate::vpn_uplink::PlatformVpnMode::HomeLabSelfManaged`]):**
//!   Lets the host administrator configure the VPN provider, `h2c-advd` endpoint, transport
//!   (`WireGuard`, `IPsec IKEv2`, `OpenVPN`), and server address, auto-rendering native configs.
//! - **Unified Household Control Plane:** First-boot setup wizard, Default-Deny Feature Firewall
//!   toggles (minting real post-quantum `ObjectStorageOptInGrant`, `DatabaseOptInGrant`, and
//!   `RdpOptInGrant` tokens), Family Member enrollment & 1-tap `.mobileconfig` downloads, USB
//!   add-on drive management, Ransomware-Proof `BLAKE3` snapshots, and local security audit logs.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use h2c_advd::unix_now;
use h2c_core::{
    DatabaseOptInGrant, DbOperation, DbSchemaCapabilityToken, DomainCommitment, FamilyRole,
    HomeArpaEndpoints, ObjectStorageOptInGrant, RdpControlMode, RdpOptInGrant, RootIdentity,
    ShamirRecoveryShare, ShareCapabilityGrant, SharePermission, StorageNamespace, VlanId,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tracing::warn;

use crate::{
    accounts::{AuditLogEntry, EnrolledFamilyMember, FamilyMemberSummary},
    error::{HomeError, Result},
    firewall::{FirewallStatusSnapshot, KernelFirewallApplyOutcome},
    mail::MailRelayConfig,
    provisioning::{DeviceProvisioningParams, generate_apple_mobileconfig},
    rdp::ActiveRdpSessionInfo,
    server::HomeServerNode,
    storage::{DEFAULT_COLLECTIONS, RootSignedSnapshotCommand, SnapshotManifest},
    usb::{
        AttachUsbVolumeRequest, AttachedUsbVolume, DetectedUsbMountCandidate, UsbBackupSyncReport,
        detect_linux_usb_mount_candidates, sync_snapshot_and_dbs_to_usb,
    },
    vpn_uplink::{VpnUplinkConfig, VpnUplinkStatusView},
};

const EMBEDDED_PANEL_HTML: &str = include_str!("panel_ui.html");
const EMBEDDED_FAVICON_SVG: &str = include_str!("../assets/openh2c-icon.svg");
const EMBEDDED_FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");

/// Public first-boot status returned by `GET /api/panel/bootstrap-status` before login.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PanelBootstrapStatus {
    pub needs_bootstrap: bool,
    pub home_domain: String,
    pub domain_commitment: String,
    pub vlan_id: VlanId,
    pub vpn_editable: bool,
    pub vpn_mode_label: String,
}

/// Complete dashboard state returned by `GET /api/panel/overview` to authenticated `ParentAdmin`s.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PanelOverviewResponse {
    pub home_domain: String,
    pub domain_commitment: String,
    pub vlan_id: VlanId,
    pub lan_ipv4: String,
    pub cloud_vlan_ipv4: String,
    pub cloud_vlan_ipv6: String,
    pub endpoints: HomeArpaEndpoints,
    pub vpn_uplink: VpnUplinkStatusView,
    pub firewall: FirewallStatusSnapshot,
    pub nftables_ruleset: String,
    pub family_members: Vec<FamilyMemberSummary>,
    pub usb_volumes: Vec<AttachedUsbVolume>,
    pub usb_candidates: Vec<DetectedUsbMountCandidate>,
    pub snapshots: Vec<SnapshotManifest>,
    pub active_rdp_sessions: Vec<ActiveRdpSessionInfo>,
    pub mail_relay: MailRelayConfig,
    pub recent_audit: Vec<AuditLogEntry>,
}

/// Build the `:9801` Router / Home-Lab Admin Web Portal `axum::Router`.
pub fn build_admin_panel_router(node: Arc<HomeServerNode>) -> Router {
    Router::new()
        .route("/", get(handle_panel_index))
        .route("/favicon.svg", get(handle_panel_favicon_svg))
        .route("/favicon.ico", get(handle_panel_favicon_ico))
        .route("/api/panel/bootstrap-status", get(handle_bootstrap_status))
        .route("/api/panel/bootstrap", post(handle_first_boot_setup))
        .route("/api/panel/overview", get(handle_panel_overview))
        .route("/api/panel/vpn", get(handle_get_vpn).put(handle_update_vpn))
        .route(
            "/api/panel/firewall/storage-toggle",
            post(handle_storage_firewall_toggle),
        )
        .route(
            "/api/panel/firewall/service-toggle",
            post(handle_simple_service_toggle),
        )
        .route("/api/panel/rdp/opt-in", post(handle_panel_rdp_opt_in))
        .route(
            "/api/panel/rdp/opt-in/{device_id}",
            delete(handle_panel_rdp_kill),
        )
        .route(
            "/api/panel/family/members",
            post(handle_panel_enroll_member),
        )
        .route(
            "/api/panel/family/members/{member_id}/mobileconfig",
            get(handle_panel_member_mobileconfig),
        )
        .route("/api/panel/usb/attach", post(handle_panel_usb_attach))
        .route(
            "/api/panel/usb/{volume_id}/detach",
            post(handle_panel_usb_detach),
        )
        .route(
            "/api/panel/usb/{volume_id}/backup/{snapshot_id}",
            post(handle_panel_usb_backup),
        )
        .route("/api/panel/snapshots", post(handle_panel_create_snapshot))
        .route(
            "/api/panel/snapshots/{snapshot_id}/restore",
            post(handle_panel_restore_snapshot),
        )
        .route("/api/panel/tokens/db", post(handle_panel_mint_db_token))
        .route(
            "/api/panel/tokens/share",
            post(handle_panel_mint_share_link),
        )
        .route(
            "/api/panel/firewall/apply-kernel",
            post(handle_panel_apply_kernel_firewall),
        )
        .route(
            "/api/panel/recovery/shamir-split",
            post(handle_panel_shamir_split),
        )
        .route(
            "/api/panel/recovery/shamir-verify",
            post(handle_panel_shamir_verify),
        )
        .route(
            "/api/panel/mail-relay",
            get(handle_panel_get_mail_relay).put(handle_panel_update_mail_relay),
        )
        .route(
            "/api/panel/commercial/keys",
            get(handle_panel_list_commercial_keys).post(handle_panel_mint_commercial_key),
        )
        .route(
            "/api/panel/commercial/keys/{key_id}",
            delete(handle_panel_revoke_commercial_key),
        )
        .route("/api/panel/lan/devices", get(handle_panel_lan_devices))
        .route(
            "/oauth/authorize",
            get(crate::server::handle_oauth_authorize),
        )
        .route(
            "/oauth/approve",
            post(crate::server::handle_oauth_approve),
        )
        .route("/oauth/token", post(crate::server::handle_oauth_token))
        .with_state(node)
}

/// Bind and serve the `:9801` Router / Home-Lab Admin Web Portal (e.g. `http://10.0.0.1:9801`).
pub async fn spawn_admin_panel_server(
    node: Arc<HomeServerNode>,
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_admin_panel_router(node);
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            warn!(%err, "h2c-homed :9801 admin web panel exited");
        }
    });
    Ok((local_addr, handle))
}

async fn require_parent_admin(
    node: &HomeServerNode,
    headers: &HeaderMap,
) -> Result<EnrolledFamilyMember> {
    let caller = node
        .accounts
        .authenticate_http_headers("GET", "/api/panel", "", headers, &[])
        .await?;
    if caller.role != FamilyRole::ParentAdmin {
        return Err(HomeError::Forbidden(
            "only a ParentAdmin account may access the :9801 router/host control panel".to_string(),
        ));
    }
    node.accounts
        .get_member(&caller.member_id)
        .await
        .ok_or_else(|| HomeError::Unauthorized("admin record not found".to_string()))
}

async fn handle_panel_index() -> Html<&'static str> {
    Html(EMBEDDED_PANEL_HTML)
}

async fn handle_panel_favicon_svg() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        EMBEDDED_FAVICON_SVG,
    )
        .into_response()
}

async fn handle_panel_favicon_ico() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        EMBEDDED_FAVICON_ICO,
    )
        .into_response()
}

async fn handle_bootstrap_status(
    State(node): State<Arc<HomeServerNode>>,
) -> Json<PanelBootstrapStatus> {
    let v4 = node.cloud_vlan_ipv4.to_string();
    let v6 = node.home_root.ipv6_prefix().gateway_addr().to_string();
    let vpn = node.vpn_uplink.status_view(&v4, &v6).await;
    let commitment = DomainCommitment::from_domain(&node.home_domain);
    Json(PanelBootstrapStatus {
        needs_bootstrap: node.accounts.is_empty().await,
        home_domain: node.home_domain.to_string(),
        domain_commitment: commitment.to_string(),
        vlan_id: *node.home_root.vlan_id(),
        vpn_editable: vpn.editable_in_panel,
        vpn_mode_label: vpn.mode_label,
    })
}

#[derive(Debug, Deserialize)]
struct FirstBootSetupReq {
    member_id: String,
    display_name: String,
    app_password: String,
}

async fn handle_first_boot_setup(
    State(node): State<Arc<HomeServerNode>>,
    Json(req): Json<FirstBootSetupReq>,
) -> Result<Json<FamilyMemberSummary>> {
    if !node.accounts.is_empty().await {
        return Err(HomeError::Conflict(
            "first-boot setup already completed; sign in as ParentAdmin".to_string(),
        ));
    }
    let m = node
        .enroll_family_member(
            req.member_id,
            req.display_name,
            FamilyRole::ParentAdmin,
            Some(req.app_password),
        )
        .await?;
    Ok(Json(FamilyMemberSummary {
        member_id: m.member_id,
        display_name: m.display_name,
        role: m.role,
        nfs_uid: m.nfs_uid,
        s3_access_key: m.s3_access_key,
    }))
}

async fn handle_panel_overview(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<PanelOverviewResponse>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let v4 = node.cloud_vlan_ipv4.to_string();
    let v6 = node.home_root.ipv6_prefix().gateway_addr().to_string();
    let commitment = DomainCommitment::from_domain(&node.home_domain);

    Ok(Json(PanelOverviewResponse {
        home_domain: node.home_domain.to_string(),
        domain_commitment: commitment.to_string(),
        vlan_id: *node.home_root.vlan_id(),
        lan_ipv4: node.lan_ipv4.to_string(),
        cloud_vlan_ipv4: v4.clone(),
        cloud_vlan_ipv6: v6.clone(),
        endpoints: HomeArpaEndpoints::for_vlan_id(node.home_root.vlan_id()),
        vpn_uplink: node.vpn_uplink.status_view(&v4, &v6).await,
        firewall: node.firewall.status_snapshot().await,
        nftables_ruleset: node.firewall.render_linux_nftables_ruleset(53).await,
        family_members: node.accounts.list_members().await,
        usb_volumes: node.storage.list_usb_volumes().await,
        usb_candidates: detect_linux_usb_mount_candidates(),
        snapshots: node.storage.list_snapshots().await,
        active_rdp_sessions: node.rdp.list_active_sessions().await,
        mail_relay: node.mail_relay.read().await.clone(),
        recent_audit: node.accounts.export_verified_audit_log().await?,
    }))
}

async fn handle_get_vpn(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<VpnUplinkStatusView>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let v4 = node.cloud_vlan_ipv4.to_string();
    let v6 = node.home_root.ipv6_prefix().gateway_addr().to_string();
    Ok(Json(node.vpn_uplink.status_view(&v4, &v6).await))
}

async fn handle_update_vpn(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(cfg): Json<VpnUplinkConfig>,
) -> Result<Json<VpnUplinkStatusView>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let v4 = node.cloud_vlan_ipv4.to_string();
    let v6 = node.home_root.ipv6_prefix().gateway_addr().to_string();
    let view = node.vpn_uplink.update_homelab_config(cfg, &v4, &v6).await?;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_vpn_uplink",
            &view.config.server_host,
            &format!("updated_homelab_vpn(transport={:?})", view.config.transport),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(view))
}

#[derive(Debug, Deserialize)]
struct StorageToggleReq {
    family_global: bool,
    #[serde(default)]
    revoke: bool,
    #[serde(default)]
    enable_s3: bool,
    #[serde(default)]
    enable_webdav: bool,
    #[serde(default)]
    enable_nfs: bool,
}

async fn handle_storage_firewall_toggle(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<StorageToggleReq>,
) -> Result<Json<FirewallStatusSnapshot>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let ns = if req.family_global {
        StorageNamespace::FamilyGlobal
    } else {
        StorageNamespace::MemberPrivate(admin.member_id.clone())
    };

    if req.revoke {
        node.firewall.revoke_object_storage_opt_in(&ns).await;
    } else {
        let now = unix_now();
        let cols = DEFAULT_COLLECTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let grant = ObjectStorageOptInGrant::sign_opt_in(
            admin.cert.clone(),
            &admin.op_keypair,
            ns,
            cols,
            req.enable_s3,
            req.enable_webdav,
            req.enable_nfs,
            now.saturating_sub(5),
            now + 86_400 * 365,
        )?;
        node.firewall.install_object_storage_opt_in(grant).await?;
    }
    node.save_control_plane().await?;
    Ok(Json(node.firewall.status_snapshot().await))
}

#[derive(Debug, Deserialize)]
struct SimpleServiceToggleReq {
    service: String,
    enabled: bool,
}

async fn handle_simple_service_toggle(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<SimpleServiceToggleReq>,
) -> Result<Json<FirewallStatusSnapshot>> {
    let admin = require_parent_admin(&node, &headers).await?;
    match req.service.as_str() {
        "mail" => node.firewall.set_mail_vault_enabled(req.enabled).await,
        "buddy" => node.firewall.set_buddy_backup_enabled(req.enabled).await,
        other => {
            return Err(HomeError::BadRequest(format!(
                "unknown toggleable service `{other}`"
            )));
        }
    }
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_firewall",
            &req.service,
            &format!("set_enabled({})", req.enabled),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(node.firewall.status_snapshot().await))
}

#[derive(Debug, Deserialize)]
struct PanelRdpOptInReq {
    device_id: String,
    target_rdp_addr: SocketAddr,
    allowed_controllers: Vec<String>,
    mode: RdpControlMode,
    ttl_minutes: u64,
}

async fn handle_panel_rdp_opt_in(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelRdpOptInReq>,
) -> Result<Json<ActiveRdpSessionInfo>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let now = unix_now();
    let grant = RdpOptInGrant::sign_opt_in(
        admin.cert.clone(),
        &admin.op_keypair,
        req.device_id,
        req.target_rdp_addr,
        req.allowed_controllers,
        req.mode,
        now.saturating_sub(5),
        now + req.ttl_minutes.max(1) * 60,
    )?;
    let info = node.rdp.enable_device_opt_in(grant).await?;
    node.save_control_plane().await?;
    Ok(Json(info))
}

async fn handle_panel_rdp_kill(
    State(node): State<Arc<HomeServerNode>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let admin = require_parent_admin(&node, &headers).await?;
    node.rdp
        .revoke_device_opt_in(&admin.member_id, &device_id)
        .await?;
    node.save_control_plane().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct PanelEnrollMemberReq {
    member_id: String,
    display_name: String,
    role: FamilyRole,
    app_password: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PanelEnrollMemberResp {
    pub member_id: String,
    pub display_name: String,
    pub role: FamilyRole,
    pub nfs_uid: u32,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub generated_app_password: String,
}

async fn handle_panel_enroll_member(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelEnrollMemberReq>,
) -> Result<Json<PanelEnrollMemberResp>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let m = node
        .enroll_family_member(req.member_id, req.display_name, req.role, req.app_password)
        .await?;
    Ok(Json(PanelEnrollMemberResp {
        member_id: m.member_id,
        display_name: m.display_name,
        role: m.role,
        nfs_uid: m.nfs_uid,
        s3_access_key: m.s3_access_key,
        s3_secret_key: m.s3_secret_key,
        generated_app_password: m.app_password,
    }))
}

async fn handle_panel_member_mobileconfig(
    State(node): State<Arc<HomeServerNode>>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let member = node
        .accounts
        .get_member(&member_id)
        .await
        .ok_or_else(|| HomeError::NotFound(format!("family member `{member_id}`")))?;
    let global_ca = node.global_ca_cert.read().await.clone();
    let vpn_host = node.vpn_uplink.current_vpn_server_host().await;
    let params = DeviceProvisioningParams {
        home_domain: node.home_domain.clone(),
        vlan_id: *node.home_root.vlan_id(),
        vpn_server_host: vpn_host,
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

async fn handle_panel_usb_attach(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<AttachUsbVolumeRequest>,
) -> Result<Json<AttachedUsbVolume>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let vol = node.storage.attach_usb_volume(req).await?;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_usb",
            &vol.volume_id,
            &format!("attached_usb(role={:?})", vol.role),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(vol))
}

async fn handle_panel_usb_detach(
    State(node): State<Arc<HomeServerNode>>,
    Path(volume_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AttachedUsbVolume>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let detached = node.storage.detach_usb_volume(&volume_id).await?;
    node.save_control_plane().await?;
    Ok(Json(detached))
}

async fn handle_panel_usb_backup(
    State(node): State<Arc<HomeServerNode>>,
    Path((volume_id, snapshot_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<UsbBackupSyncReport>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    Ok(Json(
        sync_snapshot_and_dbs_to_usb(&node.storage, &volume_id, &snapshot_id).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct PanelSnapReq {
    label: String,
}

async fn handle_panel_create_snapshot(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelSnapReq>,
) -> Result<Json<SnapshotManifest>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let snap = node
        .storage
        .create_snapshot(&admin.member_id, req.label)
        .await?;
    node.save_control_plane().await?;
    Ok(Json(snap))
}

async fn handle_panel_restore_snapshot(
    State(node): State<Arc<HomeServerNode>>,
    Path(snapshot_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let cmd =
        RootSignedSnapshotCommand::sign(&node.home_root, "restore", &snapshot_id, unix_now())?;
    let restored = node
        .storage
        .restore_snapshot_root_verified(node.home_root.public_key(), &cmd)
        .await?;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_snapshots",
            &snapshot_id,
            &format!("restored_snapshot(files={restored})"),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(serde_json::json!({ "restored_files": restored })))
}

#[derive(Debug, Deserialize)]
struct PanelMintDbTokenReq {
    db_scope: String,
    grantee_id: String,
    profile: String,
}

async fn handle_panel_mint_db_token(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelMintDbTokenReq>,
) -> Result<Json<serde_json::Value>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let now = unix_now();
    let (allow_mig, allow_vault, ops, ttl_secs) = match req.profile.as_str() {
        "corp_migrate" => (
            true,
            false,
            vec![
                DbOperation::MigrateSchema,
                DbOperation::Select,
                DbOperation::InsertUpdate,
                DbOperation::Delete,
            ],
            86_400 * 90,
        ),
        "checkout_60s" => (
            false,
            true,
            vec![DbOperation::Select, DbOperation::ReadEncryptedVaultField],
            60,
        ),
        _ => (
            true,
            true,
            vec![
                DbOperation::MigrateSchema,
                DbOperation::Select,
                DbOperation::InsertUpdate,
                DbOperation::Delete,
                DbOperation::ReadEncryptedVaultField,
            ],
            86_400 * 365,
        ),
    };

    let opt_in = DatabaseOptInGrant::sign_opt_in(
        admin.cert.clone(),
        &admin.op_keypair,
        req.db_scope.clone(),
        allow_mig,
        allow_vault,
        now.saturating_sub(5),
        now + 86_400 * 365,
    )?;
    node.firewall.install_database_opt_in(opt_in).await?;

    let token = DbSchemaCapabilityToken::issue(
        &node.home_root,
        req.db_scope.clone(),
        req.grantee_id,
        ops,
        1,
        now.saturating_sub(5),
        now + ttl_secs,
    )?;
    let compact_handle = node.db.register_capability_token(token).await?;
    node.save_control_plane().await?;
    Ok(Json(serde_json::json!({
        "db_scope": req.db_scope,
        "token": compact_handle,
    })))
}

#[derive(Debug, Deserialize)]
struct PanelMintShareReq {
    bucket: String,
    prefix: String,
}

async fn handle_panel_mint_share_link(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelMintShareReq>,
) -> Result<Json<serde_json::Value>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let now = unix_now();
    let grant = ShareCapabilityGrant::issue(
        &node.home_root,
        req.bucket.clone(),
        req.prefix.clone(),
        SharePermission::ReadOnly,
        None,
        1,
        now.saturating_sub(5),
        now + 86_400 * 7,
    )?;
    let share_id = node.register_share_grant(grant).await?;
    let eps = HomeArpaEndpoints::for_vlan_id(node.home_root.vlan_id());
    Ok(Json(serde_json::json!({
        "share_id": share_id,
        "share_url": format!("https://{}:{}/s3/{}/{}?share={share_id}", eps.s3_global_ca, node.ports.object_storage_tls_port, req.bucket, req.prefix),
    })))
}

#[derive(Debug, Deserialize)]
struct ApplyKernelFirewallReq {
    #[serde(default)]
    dry_run: bool,
}

async fn handle_panel_apply_kernel_firewall(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<ApplyKernelFirewallReq>,
) -> Result<Json<KernelFirewallApplyOutcome>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let outcome = node
        .firewall
        .apply_linux_nftables(53, Some(9801), req.dry_run)
        .await;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_kernel_nft",
            "h2c_home_firewall",
            &format!(
                "apply_nft(dry_run={},applied={})",
                req.dry_run, outcome.applied_to_kernel
            ),
            true,
        )
        .await;
    let _ = node.save_control_plane().await;
    Ok(Json(outcome))
}

#[derive(Debug, Deserialize)]
struct PanelShamirSplitReq {
    threshold: u8,
    total_shares: u8,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PanelShamirSplitResp {
    pub threshold: u8,
    pub total_shares: u8,
    pub set_id_hex: String,
    pub compact_shares: Vec<String>,
}

async fn handle_panel_shamir_split(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelShamirSplitReq>,
) -> Result<Json<PanelShamirSplitResp>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let label = format!("{} RootIdentity", node.home_domain);
    let shares = node
        .home_root
        .split_shamir(req.threshold, req.total_shares, label)?;
    let set_id_hex = shares
        .first()
        .map(|s| s.set_id_hex.clone())
        .unwrap_or_default();
    let mut compact_shares = Vec::with_capacity(shares.len());
    for s in &shares {
        compact_shares.push(s.encode_compact()?);
    }
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_key_recovery",
            &set_id_hex,
            &format!(
                "shamir_split({}-of-{})",
                req.threshold, req.total_shares
            ),
            true,
        )
        .await;
    let _ = node.save_control_plane().await;
    Ok(Json(PanelShamirSplitResp {
        threshold: req.threshold,
        total_shares: req.total_shares,
        set_id_hex,
        compact_shares,
    }))
}

#[derive(Debug, Deserialize)]
struct PanelShamirVerifyReq {
    shares: Vec<String>,
}

async fn handle_panel_shamir_verify(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<PanelShamirVerifyReq>,
) -> Result<Json<serde_json::Value>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    let mut parsed = Vec::with_capacity(req.shares.len());
    for raw in &req.shares {
        if !raw.trim().is_empty() {
            parsed.push(ShamirRecoveryShare::decode_compact(raw)?);
        }
    }
    let recovered = RootIdentity::recover_from_shamir(&parsed)?;
    let matches_this_home = recovered.vlan_id() == node.home_root.vlan_id();
    Ok(Json(serde_json::json!({
        "recovered_vlan_id": recovered.vlan_id().to_string(),
        "matches_active_home_root": matches_this_home,
    })))
}

async fn handle_panel_get_mail_relay(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<MailRelayConfig>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    Ok(Json(node.mail_relay.read().await.clone()))
}

async fn handle_panel_update_mail_relay(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(mut cfg): Json<MailRelayConfig>,
) -> Result<Json<MailRelayConfig>> {
    let admin = require_parent_admin(&node, &headers).await?;
    if cfg.mx_relay_token_hex.trim().len() < 16 {
        return Err(HomeError::BadRequest(
            "mx_relay_token_hex must be at least 16 hex characters".to_string(),
        ));
    }
    cfg.mx_relay_token_hex = cfg.mx_relay_token_hex.trim().to_string();
    *node.mail_relay.write().await = cfg.clone();
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "panel_mail_relay",
            cfg.custom_mail_domain.as_deref().unwrap_or("mail.home.arpa"),
            "updated_mail_relay_config",
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(cfg))
}

async fn handle_panel_list_commercial_keys(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::commercial::CommercialApiKeySummary>>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    Ok(Json(node.commercial.list_summaries().await))
}

async fn handle_panel_mint_commercial_key(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
    Json(req): Json<crate::commercial::MintCommercialKeyRequest>,
) -> Result<Json<crate::commercial::MintedCommercialKey>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let ttl_secs = req
        .ttl_days
        .unwrap_or(90)
        .saturating_mul(86_400);
    let minted = node
        .commercial
        .mint_key(
            &req.label,
            req.client_id,
            &admin.member_id,
            &req.scope,
            ttl_secs,
        )
        .await?;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "commercial_api_key",
            &minted.key_id,
            &format!("minted_api_key(label={}, scope={})", req.label, minted.scope_string),
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(minted))
}

async fn handle_panel_revoke_commercial_key(
    State(node): State<Arc<HomeServerNode>>,
    Path(key_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<crate::commercial::CommercialApiKeySummary>> {
    let admin = require_parent_admin(&node, &headers).await?;
    let revoked = node.commercial.revoke_key(&key_id).await?;
    let _ = node
        .accounts
        .record_audit(
            &admin.member_id,
            "commercial_api_key",
            &key_id,
            "revoked_api_key",
            true,
        )
        .await;
    node.save_control_plane().await?;
    Ok(Json(revoked))
}

async fn handle_panel_lan_devices(
    State(node): State<Arc<HomeServerNode>>,
    headers: HeaderMap,
) -> Result<Json<crate::lan_scan::LanDevicesSnapshot>> {
    let _admin = require_parent_admin(&node, &headers).await?;
    Ok(Json(crate::lan_scan::discover_local_lan_devices(
        node.cloud_vlan_ipv4,
    )))
}
