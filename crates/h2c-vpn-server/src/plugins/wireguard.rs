//! Open-source WireGuard Server Plugin (`WireGuardServerPlugin`).
//!
//! Hooks into a WireGuard VPN server POP without requiring any modifications to WireGuard clients:
//! - Authenticates a connecting peer's 32-byte Curve25519 public key against `#my-home`'s
//!   `VlanMembershipCert` via `h2c-advd`.
//! - Emits Linux VRF, `wg set <iface> peer ... allowed-ips`, and kernel route commands binding
//!   the WireGuard peer into `#my-home`'s isolated Cloud VLAN.

use std::sync::Arc;

use h2c_core::VpnPeerIdentity;
use tokio::sync::mpsc;

use crate::{
    engine::{CloudVlanPopEngine, ForwardOutcome, PeerSessionConfig},
    error::Result,
};

/// Concrete Linux Netlink / `wg` UAPI + VRF dataplane configuration emitted for a WireGuard POP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardServerDirective {
    pub wg_interface: String,
    pub peer_pubkey_hex: String,
    pub vrf_interface: String,
    pub vrf_table_id: u32,
    /// Exact `AllowedIPs` list programmed on the WireGuard server interface for this peer
    /// (`/32` VLAN IPv4 + `/128` VLAN IPv6 + any `HomeGateway` `lan_cidrs`).
    pub server_peer_allowed_ips: Vec<String>,
    /// Equivalent `ip` / `wg` command script for Netlink/shell execution on Linux POPs.
    pub linux_commands: Vec<String>,
    pub session: PeerSessionConfig,
}

/// WireGuard VPN Server Plugin backed by [`CloudVlanPopEngine`].
pub struct WireGuardServerPlugin {
    wg_interface: String,
    engine: Arc<CloudVlanPopEngine>,
}

impl WireGuardServerPlugin {
    /// Attach this plugin to `wg_interface` (e.g. `"wg-pop0"`) on the local POP engine.
    #[must_use]
    pub fn new(wg_interface: impl Into<String>, engine: Arc<CloudVlanPopEngine>) -> Self {
        Self {
            wg_interface: wg_interface.into(),
            engine,
        }
    }

    /// Invoked when an unmodified WireGuard client completes a handshake or registers on the POP.
    pub async fn on_peer_handshake(
        &self,
        client_wg_public_key: [u8; 32],
    ) -> Result<(WireGuardServerDirective, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let peer_id = VpnPeerIdentity::WireGuard {
            public_key: client_wg_public_key,
        };
        let (session, rx) = self.engine.on_peer_connect(peer_id).await?;
        let peer_pubkey_hex = hex::encode(client_wg_public_key);

        let mut allowed = vec![
            format!("{}/32", session.assigned_ipv4),
            format!("{}/128", session.assigned_ipv6),
        ];
        for iroute in &session.peer_iroutes {
            allowed.push(iroute.to_string());
        }
        let allowed_csv = allowed.join(",");

        let mut cmds = vec![
            format!(
                "ip link show {vrf} >/dev/null 2>&1 || (ip link add {vrf} type vrf table {tbl} && ip link set {vrf} up)",
                vrf = session.vrf_interface,
                tbl = session.vrf_table_id,
            ),
            format!(
                "wg set {iface} peer {pk} allowed-ips {allowed_csv}",
                iface = self.wg_interface,
                pk = peer_pubkey_hex,
            ),
        ];
        for pfx in &allowed {
            cmds.push(format!(
                "ip route replace {pfx} dev {iface} table {tbl}",
                iface = self.wg_interface,
                tbl = session.vrf_table_id,
            ));
        }

        Ok((
            WireGuardServerDirective {
                wg_interface: self.wg_interface.clone(),
                peer_pubkey_hex,
                vrf_interface: session.vrf_interface.clone(),
                vrf_table_id: session.vrf_table_id,
                server_peer_allowed_ips: allowed,
                linux_commands: cmds,
                session,
            },
            rx,
        ))
    }

    /// Invoked when a WireGuard peer disconnects or times out on the POP.
    pub async fn on_peer_removed(&self, client_wg_public_key: [u8; 32]) -> Result<()> {
        self.engine
            .on_peer_disconnect(&VpnPeerIdentity::WireGuard {
                public_key: client_wg_public_key,
            })
            .await
    }

    /// Route an inbound IPv4/IPv6 packet received from a stock WireGuard client into its Cloud VLAN.
    pub async fn forward_packet(
        &self,
        client_wg_public_key: [u8; 32],
        raw_ip_packet: &[u8],
    ) -> Result<ForwardOutcome> {
        self.engine
            .route_client_packet(
                &VpnPeerIdentity::WireGuard {
                    public_key: client_wg_public_key,
                },
                raw_ip_packet,
            )
            .await
    }
}
