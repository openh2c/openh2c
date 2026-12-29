//! Default-Deny Opt-In Remote Desktop Protocol (`RDP` — `rdp.home.arpa:3389`) Session Broker,
//! Wire-Level `[MS-RDPBCGR]` `TPKT` + `X.224` Connection Proxy, Live 1-Click Kill Switch,
//! and `.rdp` Connection File Generator.
//!
//! ## Security & Opt-In Model
//! 1. **Firewall Socket Gate:** When zero devices are opted into RDP (`HomeFeatureService::RdpRemoteControl`
//!    is closed), incoming TCP connections on port `3389` are dropped immediately at `accept()` before
//!    any protocol bytes are read!
//! 2. **Wire-Level `[MS-RDPBCGR]` Handshake Verification:** When at least one device is opted in,
//!    `h2c-homed` reads the initial RFC 1006 `TPKT` (`0x03 0x00`) + ISO 8073 `X.224` Connection Request
//!    (`0xE0`), extracts `Cookie: mstshash=<device_id>#<member_id>:<app_password>`, verifies the
//!    device owner's cryptographic [`RdpOptInGrant`] (`Ed448 + ML-DSA-87`) and controller authorization:
//!    - **Unauthorized / Not Opted In / Expired:** Sends a genuine `[MS-RDPBCGR] §2.2.1.2.1` X.224
//!      Connection Confirm carrying `TYPE_RDP_NEG_FAILURE` (`0x03`) and closes the socket, recording
//!      the blocked attempt in the homeowner's `BLAKE3` audit ledger!
//!    - **Authorized:** Connects to the opted-in target device (`target_rdp_addr`), forwards the
//!      initial `X.224` Connection Request verbatim, and streams full-duplex RDP traffic with an
//!      instant 1-click kill-switch channel (`watch::Receiver<bool>`)!

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use h2c_advd::unix_now;
use h2c_core::{HomeFeatureService, HybridRootPublicKey, RdpControlMode, RdpOptInGrant};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{RwLock, watch},
};

use crate::{
    accounts::HouseholdDirectory,
    error::{HomeError, Result},
    firewall::HomeFeatureFirewall,
};

struct ActiveRdpOptInEntry {
    grant: RdpOptInGrant,
    kill_tx: watch::Sender<bool>,
}

/// Public summary of an active Opt-In RDP device window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRdpSessionInfo {
    pub device_id: String,
    pub owner_member_id: String,
    pub target_rdp_addr: SocketAddr,
    pub allowed_controllers: Vec<String>,
    pub mode: RdpControlMode,
    pub expires_at_unix: u64,
}

/// Thread-safe Opt-In RDP Session Broker & TCP `3389` MS-RDPBCGR Gateway.
pub struct OptInRdpBroker {
    home_root_pk: HybridRootPublicKey,
    accounts: Arc<HouseholdDirectory>,
    firewall: Arc<HomeFeatureFirewall>,
    sessions: RwLock<BTreeMap<String, ActiveRdpOptInEntry>>,
}

impl OptInRdpBroker {
    /// Construct a new default-deny [`OptInRdpBroker`].
    #[must_use]
    pub fn new(
        home_root_pk: HybridRootPublicKey,
        accounts: Arc<HouseholdDirectory>,
        firewall: Arc<HomeFeatureFirewall>,
    ) -> Self {
        Self {
            home_root_pk,
            accounts,
            firewall,
            sessions: RwLock::new(BTreeMap::new()),
        }
    }

    /// Activate an Opt-In RDP window for `grant.payload.device_id` after verifying the device
    /// owner's `Ed448 + ML-DSA-87` signature and `FamilyMemberCert`.
    pub async fn enable_device_opt_in(&self, grant: RdpOptInGrant) -> Result<ActiveRdpSessionInfo> {
        let now = unix_now();
        grant.owner_cert.verify(&self.home_root_pk, 1, now)?;
        // Self-verify signature integrity using owner as self-controller or first allowed controller
        let probe_ctrl = grant
            .payload
            .allowed_controllers
            .first()
            .cloned()
            .unwrap_or_default();
        grant.verify_controller(&self.home_root_pk, 1, now, &probe_ctrl)?;

        let info = ActiveRdpSessionInfo {
            device_id: grant.payload.device_id.clone(),
            owner_member_id: grant.payload.owner_member_id.clone(),
            target_rdp_addr: grant.payload.target_rdp_addr,
            allowed_controllers: grant.payload.allowed_controllers.clone(),
            mode: grant.payload.mode,
            expires_at_unix: grant.payload.expires_at_unix,
        };

        // Cancel any previous session on the same device_id before replacing
        let (kill_tx, _) = watch::channel(false);
        {
            let mut guard = self.sessions.write().await;
            if let Some(prev) = guard.remove(&info.device_id) {
                let _ = prev.kill_tx.send(true);
            }
            guard.insert(
                info.device_id.clone(),
                ActiveRdpOptInEntry {
                    grant: grant.clone(),
                    kill_tx,
                },
            );
        }

        self.firewall.register_rdp_opt_in(grant).await?;
        self.accounts
            .record_audit(
                &info.owner_member_id,
                "rdp_opt_in",
                &info.device_id,
                &format!(
                    "enabled_rdp(controllers={:?}, mode={:?}, expires={})",
                    info.allowed_controllers, info.mode, info.expires_at_unix
                ),
                true,
            )
            .await;
        Ok(info)
    }

    /// 1-Click Kill Switch: Revoke opt-in RDP for `device_id` (only allowed by the owning family member!)
    /// and **immediately sever all live TCP `3389` remote-control streams**!
    pub async fn revoke_device_opt_in(
        &self,
        caller_member_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let mut guard = self.sessions.write().await;
        let Some(existing) = guard.get(device_id) else {
            return Err(HomeError::NotFound(format!(
                "no active RDP opt-in for device `{device_id}`"
            )));
        };
        if existing.grant.payload.owner_member_id != caller_member_id {
            self.accounts
                .record_audit(
                    caller_member_id,
                    "rdp_opt_in",
                    device_id,
                    "unauthorized_revoke_attempt",
                    false,
                )
                .await;
            return Err(HomeError::Forbidden(
                "family isolation: only the device owner can revoke or modify its RDP opt-in"
                    .to_string(),
            ));
        }

        if let Some(removed) = guard.remove(device_id) {
            let _ = removed.kill_tx.send(true);
        }
        drop(guard);

        self.firewall.unregister_rdp_opt_in(device_id).await;
        self.accounts
            .record_audit(
                caller_member_id,
                "rdp_opt_in",
                device_id,
                "revoked_rdp_and_terminated_live_streams",
                true,
            )
            .await;
        Ok(())
    }

    /// List all currently active (non-expired) Opt-In RDP sessions.
    pub async fn list_active_sessions(&self) -> Vec<ActiveRdpSessionInfo> {
        let now = unix_now();
        let guard = self.sessions.read().await;
        guard
            .values()
            .filter(|e| now < e.grant.payload.expires_at_unix)
            .map(|e| ActiveRdpSessionInfo {
                device_id: e.grant.payload.device_id.clone(),
                owner_member_id: e.grant.payload.owner_member_id.clone(),
                target_rdp_addr: e.grant.payload.target_rdp_addr,
                allowed_controllers: e.grant.payload.allowed_controllers.clone(),
                mode: e.grant.payload.mode,
                expires_at_unix: e.grant.payload.expires_at_unix,
            })
            .collect()
    }

    /// Generate a 1-tap Microsoft Windows App / `mstsc.exe` / FreeRDP `.rdp` profile for an
    /// authorized family controller connecting to `rdp_host:rdp_port`.
    pub async fn generate_rdp_connection_file(
        &self,
        controller_member_id: &str,
        controller_app_password: &str,
        device_id: &str,
        rdp_host: &str,
        rdp_port: u16,
    ) -> Result<String> {
        let now = unix_now();
        let guard = self.sessions.read().await;
        let entry = guard.get(device_id).ok_or_else(|| {
            HomeError::Forbidden(format!("device `{device_id}` has not opted into RDP"))
        })?;
        entry
            .grant
            .verify_controller(&self.home_root_pk, 1, now, controller_member_id)
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;

        let view_only_flag = if entry.grant.payload.mode == RdpControlMode::ViewOnly {
            1
        } else {
            0
        };
        Ok(format!(
            "full address:s:{rdp_host}:{rdp_port}\r\n\
             prompt for credentials:i:1\r\n\
             administrative session:i:0\r\n\
             enablecredsspsupport:i:1\r\n\
             authentication level:i:2\r\n\
             dynamic resolution:i:1\r\n\
             redirectclipboard:i:{}\r\n\
             loadbalanceinfo:s:Cookie: mstshash={device_id}#{controller_member_id}:{controller_app_password}\r\n\
             h2c view only policy:i:{view_only_flag}\r\n",
            if view_only_flag == 1 { 0 } else { 1 }
        ))
    }

    /// Spawn the TCP `3389` MS-RDPBCGR Gateway Proxy protected by [`HomeFeatureFirewall`].
    pub async fn spawn_rdp_gateway(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let broker = Arc::clone(self);

        let handle = tokio::spawn(async move {
            while let Ok((mut client_stream, peer_addr)) = listener.accept().await {
                // Native firewall socket gate: if RDP feature is unused/closed, drop TCP socket immediately!
                if !broker
                    .firewall
                    .is_feature_open(HomeFeatureService::RdpRemoteControl)
                    .await
                {
                    let _ = client_stream.shutdown().await;
                    continue;
                }
                let br = Arc::clone(&broker);
                tokio::spawn(async move {
                    let _ = br.handle_rdp_tcp_connection(client_stream, peer_addr).await;
                });
            }
        });
        Ok((local_addr, handle))
    }

    async fn handle_rdp_tcp_connection(
        &self,
        mut client: TcpStream,
        peer_addr: SocketAddr,
    ) -> std::io::Result<()> {
        // 1. Read RFC 1006 TPKT 4-byte header (`0x03 0x00 <len_be16>`)
        let mut tpkt_hdr = [0u8; 4];
        if tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut tpkt_hdr))
            .await
            .is_err()
        {
            return Ok(());
        }
        if tpkt_hdr[0] != 0x03 || tpkt_hdr[1] != 0x00 {
            return Ok(());
        }
        let total_len = usize::from(u16::from_be_bytes([tpkt_hdr[2], tpkt_hdr[3]]));
        if !(11..=4096).contains(&total_len) {
            return Ok(());
        }
        let mut initial_pdu = vec![0u8; total_len];
        initial_pdu[..4].copy_from_slice(&tpkt_hdr);
        if tokio::time::timeout(
            Duration::from_secs(5),
            client.read_exact(&mut initial_pdu[4..]),
        )
        .await
        .is_err()
        {
            return Ok(());
        }

        // Verify X.224 Connection Request TPDU code (`0xE0` in high nibble of byte 5)
        if (initial_pdu[5] & 0xf0) != 0xe0 {
            return Ok(());
        }

        // 2. Parse `Cookie: mstshash=<device_id>#<controller_id>:<app_password>\r\n`
        //    (RFC 1006 4B TPKT + 7B X.224 fixed CR header = variable payload starts at offset 11)
        let Some((device_id, controller_id, controller_pw)) =
            extract_mstshash_routing_token(&initial_pdu[11..])
        else {
            self.accounts
                .record_audit(
                    &peer_addr.to_string(),
                    "rdp_gateway",
                    "unknown_device",
                    "rejected_missing_mstshash_cookie",
                    false,
                )
                .await;
            let _ = client.write_all(&build_x224_rdp_neg_failure()).await;
            return Ok(());
        };

        // 3. Authenticate connecting family member credentials!
        if self
            .accounts
            .verify_password(&controller_id, &controller_pw)
            .await
            .is_err()
        {
            self.accounts
                .record_audit(
                    &controller_id,
                    "rdp_gateway",
                    &device_id,
                    "rejected_bad_controller_credentials",
                    false,
                )
                .await;
            let _ = client.write_all(&build_x224_rdp_neg_failure()).await;
            return Ok(());
        }

        // 4. Verify active `RdpOptInGrant` & controller permission!
        let now = unix_now();
        let authorized_target = {
            let guard = self.sessions.read().await;
            if let Some(entry) = guard.get(&device_id)
                && entry
                    .grant
                    .verify_controller(&self.home_root_pk, 1, now, &controller_id)
                    .is_ok()
            {
                Some((entry.grant.payload.target_rdp_addr, entry.kill_tx.subscribe()))
            } else {
                None
            }
        };

        let Some((target_addr, mut kill_rx)) = authorized_target else {
            self.accounts
                .record_audit(
                    &controller_id,
                    "rdp_gateway",
                    &device_id,
                    "rejected_not_opted_in_or_unauthorized_member",
                    false,
                )
                .await;
            let _ = client.write_all(&build_x224_rdp_neg_failure()).await;
            return Ok(());
        };

        // 5. Connect to opted-in target device & splice full-duplex RDP stream until finished or killed!
        let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
            let _ = client.write_all(&build_x224_rdp_neg_failure()).await;
            return Ok(());
        };
        upstream.write_all(&initial_pdu).await?;

        self.accounts
            .record_audit(
                &controller_id,
                "rdp_gateway",
                &device_id,
                &format!("established_rdp_session(target={target_addr})"),
                true,
            )
            .await;

        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
            _ = kill_rx.changed() => {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
            }
        }
        Ok(())
    }
}

/// Extract `(device_id, controller_member_id, controller_password)` from an X.224 `Cookie: mstshash=...` payload.
fn extract_mstshash_routing_token(payload: &[u8]) -> Option<(String, String, String)> {
    let text = String::from_utf8_lossy(payload);
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("cookie: mstshash=") {
            let rest = &line[idx + "cookie: mstshash=".len()..];
            let (device_id, auth_part) = rest.split_once('#')?;
            let (member_id, pw) = auth_part.split_once(':')?;
            return Some((
                device_id.trim().to_string(),
                member_id.trim().to_string(),
                pw.trim().to_string(),
            ));
        }
    }
    None
}

/// Construct a genuine `[MS-RDPBCGR] §2.2.1.2` TPKT (4B) + X.224 Connection Confirm (`0xD0`, 7B) +
/// `RDP_NEG_FAILURE` (`type=0x03, flags=0x00, len=8, failureCode=0x00000002 SSL_NOT_ALLOWED_BY_SERVER`).
#[must_use]
pub fn build_x224_rdp_neg_failure() -> [u8; 19] {
    [
        0x03, 0x00, 0x00, 0x13, // TPKT v3, total length = 19 bytes
        0x0e, // X.224 LI = 14 bytes following
        0xd0, // X.224 CC (Connection Confirm)
        0x00, 0x00, // DST-REF
        0x12, 0x34, // SRC-REF
        0x00, // CLASS 0
        0x03, // TYPE_RDP_NEG_FAILURE
        0x00, // flags
        0x08, 0x00, // length = 8 (little-endian per MS-RDPBCGR)
        0x02, 0x00, 0x00, 0x00, // SSL_NOT_ALLOWED_BY_SERVER (little-endian u32)
    ]
}
