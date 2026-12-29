//! Open-source OpenVPN Server Plugin (`OpenVpnServerPlugin`).
//!
//! Implements the exact server-side callback lifecycle of OpenVPN's `openvpn-plugin.h`
//! (`OPENVPN_PLUGIN_TLS_VERIFY`, `OPENVPN_PLUGIN_CLIENT_CONNECT_V2`,
//! `OPENVPN_PLUGIN_CLIENT_DISCONNECT`) and emits dynamic `ccd` configuration directives
//! (`ifconfig-push`, `ifconfig-ipv6-push`, `push "route ..."`, `iroute`) so completely unmodified
//! OpenVPN clients join `#my-home`'s Cloud VLAN automatically.

use std::{net::IpAddr, sync::Arc};

use h2c_core::{IpCidr, VpnPeerIdentity};
use tokio::sync::mpsc;

use crate::{
    engine::{CloudVlanPopEngine, ForwardOutcome, PeerSessionConfig},
    error::Result,
};

/// Dynamic client-connect configuration returned to the OpenVPN server process
/// (`OPENVPN_PLUGIN_CLIENT_CONNECT_V2` dynamic config file / buffer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenVpnConnectConfig {
    /// Dynamic OpenVPN server directives (`ifconfig-push`, `push "route ..."`, `iroute`, etc.).
    pub config_lines: Vec<String>,
    pub session: PeerSessionConfig,
}

impl OpenVpnConnectConfig {
    /// Render the dynamic OpenVPN client-connect configuration file contents.
    #[must_use]
    pub fn to_ccd_string(&self) -> String {
        let mut out = self.config_lines.join("\n");
        out.push('\n');
        out
    }
}

/// OpenVPN Server Plugin backed by [`CloudVlanPopEngine`].
pub struct OpenVpnServerPlugin {
    engine: Arc<CloudVlanPopEngine>,
}

impl OpenVpnServerPlugin {
    /// Construct a new OpenVPN server plugin attached to `engine`.
    #[must_use]
    pub fn new(engine: Arc<CloudVlanPopEngine>) -> Self {
        Self { engine }
    }

    /// Implements `OPENVPN_PLUGIN_CLIENT_CONNECT_V2`: authenticates the connecting OpenVPN client's
    /// X.509 `common_name` and `tls_digest_sha256`, attaches it to `#my-home`'s Cloud VLAN,
    /// and generates its dynamic `ccd` directives.
    pub async fn on_client_connect(
        &self,
        common_name: impl Into<String>,
        cert_sha256: [u8; 32],
    ) -> Result<(OpenVpnConnectConfig, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let peer_id = VpnPeerIdentity::OpenVpn {
            common_name: common_name.into(),
            cert_sha256,
        };
        let (session, rx) = self.engine.on_peer_connect(peer_id).await?;

        let mut lines = Vec::new();
        lines.push(format!(
            "ifconfig-push {} {}",
            session.assigned_ipv4, session.ipv4_netmask
        ));
        lines.push(format!(
            "ifconfig-ipv6-push {}/64 {}",
            session.assigned_ipv6,
             derive_vlan_v6_gateway(&session)
        ));

        for cidr in &session.pushed_routes {
            match cidr {
                IpCidr::V4(v4) => {
                    lines.push(format!(
                        "push \"route {} {}\"",
                        v4.addr,
                        v4.netmask()
                    ));
                }
                IpCidr::V6(v6) => {
                    lines.push(format!("push \"route-ipv6 {v6}\""));
                }
            }
        }

        for dns in &session.dns_servers {
            match dns {
                IpAddr::V4(v4) => lines.push(format!("push \"dhcp-option DNS {v4}\"")),
                IpAddr::V6(v6) => lines.push(format!("push \"dhcp-option DNS6 {v6}\"")),
            }
        }

        // If this OpenVPN client is the HomeGateway router, emit server-side `iroute` directives
        // so OpenVPN internally routes home LAN subnets (e.g. 192.168.1.0/24) into this client!
        for iroute in &session.peer_iroutes {
            match iroute {
                IpCidr::V4(v4) => {
                    lines.push(format!("iroute {} {}", v4.addr, v4.netmask()));
                }
                IpCidr::V6(v6) => {
                    lines.push(format!("iroute-ipv6 {v6}"));
                }
            }
        }

        Ok((
            OpenVpnConnectConfig {
                config_lines: lines,
                session,
            },
            rx,
        ))
    }

    /// Implements `OPENVPN_PLUGIN_CLIENT_DISCONNECT`.
    pub async fn on_client_disconnect(
        &self,
        common_name: impl Into<String>,
        cert_sha256: [u8; 32],
    ) -> Result<()> {
        self.engine
            .on_peer_disconnect(&VpnPeerIdentity::OpenVpn {
                common_name: common_name.into(),
                cert_sha256,
            })
            .await
    }

    /// Route a TUN-mode IPv4/IPv6 packet received from a stock OpenVPN client into its Cloud VLAN.
    pub async fn forward_packet(
        &self,
        common_name: &str,
        cert_sha256: [u8; 32],
        raw_ip_packet: &[u8],
    ) -> Result<ForwardOutcome> {
        self.engine
            .route_client_packet(
                &VpnPeerIdentity::OpenVpn {
                    common_name: common_name.to_string(),
                    cert_sha256,
                },
                raw_ip_packet,
            )
            .await
    }
}

fn derive_vlan_v6_gateway(session: &PeerSessionConfig) -> std::net::Ipv6Addr {
    let mut octets = session.assigned_ipv6.octets();
    octets[6..16].fill(0);
    octets[15] = 1;
    std::net::Ipv6Addr::from(octets)
}
