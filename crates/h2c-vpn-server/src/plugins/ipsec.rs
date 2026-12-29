//! Open-source IPsec / IKEv2 Server Plugin for strongSwan (`IpsecStrongSwanPlugin`).
//!
//! Integrates with strongSwan `charon` / VICI (`ike-updown`, `child-updown`, virtual IP attribute
//! assignment, and XFRM interface `if_id` VRF binding) so built-in iOS, Android, macOS, Windows,
//! and router IKEv2 clients join `#my-home`'s Cloud VLAN with zero extra client software.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use h2c_core::VpnPeerIdentity;
use tokio::sync::mpsc;

use crate::{
    engine::{CloudVlanPopEngine, ForwardOutcome, PeerSessionConfig},
    error::Result,
};

/// IKEv2 `CFG_REPLY` + `TSi`/`TSr` + Linux XFRM policy response returned to strongSwan `charon`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpsecChildSaConfig {
    /// Assigned IKEv2 `INTERNAL_IP4_ADDRESS` virtual IP.
    pub internal_ipv4: Ipv4Addr,
    /// Assigned IKEv2 `INTERNAL_IP6_ADDRESS` virtual IP.
    pub internal_ipv6: Ipv6Addr,
    /// Assigned `INTERNAL_IP4_DNS` / `INTERNAL_IP6_DNS` attributes.
    pub internal_dns: Vec<IpAddr>,
    /// Responder Traffic Selectors (`TSr`) negotiated with the stock IKEv2 client, covering
    /// the entire `#my-home` Cloud VLAN and routed home LAN CIDRs.
    pub responder_traffic_selectors: Vec<String>,
    /// Initiator Traffic Selectors (`TSi`) accepted from this peer (includes home LAN CIDRs for `HomeGateway`).
    pub initiator_traffic_selectors: Vec<String>,
    /// Dedicated Linux XFRM interface ID (`xfrm_if_id`) enslaved to `#my-home`'s VRF.
    pub xfrm_if_id: u32,
    pub session: PeerSessionConfig,
}

/// strongSwan / IKEv2 Server Plugin backed by [`CloudVlanPopEngine`].
pub struct IpsecStrongSwanPlugin {
    engine: Arc<CloudVlanPopEngine>,
}

impl IpsecStrongSwanPlugin {
    /// Construct a new strongSwan server plugin attached to `engine`.
    #[must_use]
    pub fn new(engine: Arc<CloudVlanPopEngine>) -> Self {
        Self { engine }
    }

    /// Invoked during `IKE_AUTH` / VICI `ike-up` when a stock IKEv2 client authenticates with
    /// `ike_identity` (`IDi`) and optional X.509 client certificate SHA-256 digest.
    pub async fn on_ike_auth(
        &self,
        ike_identity: impl Into<String>,
        cert_sha256: Option<[u8; 32]>,
    ) -> Result<(IpsecChildSaConfig, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let peer_id = VpnPeerIdentity::IpsecIkev2 {
            identity: ike_identity.into(),
            cert_sha256,
        };
        let (session, rx) = self.engine.on_peer_connect(peer_id).await?;

        let responder_traffic_selectors = session
            .pushed_routes
            .iter()
            .map(ToString::to_string)
            .collect();

        let mut initiator_traffic_selectors = vec![
            format!("{}/32", session.assigned_ipv4),
            format!("{}/128", session.assigned_ipv6),
        ];
        for iroute in &session.peer_iroutes {
            initiator_traffic_selectors.push(iroute.to_string());
        }

        let xfrm_if_id = session.vrf_table_id;
        let cfg = IpsecChildSaConfig {
            internal_ipv4: session.assigned_ipv4,
            internal_ipv6: session.assigned_ipv6,
            internal_dns: session.dns_servers.clone(),
            responder_traffic_selectors,
            initiator_traffic_selectors,
            xfrm_if_id,
            session,
        };
        Ok((cfg, rx))
    }

    /// Invoked on VICI `ike-down` when an IPsec peer disconnects.
    pub async fn on_ike_down(
        &self,
        ike_identity: impl Into<String>,
        cert_sha256: Option<[u8; 32]>,
    ) -> Result<()> {
        self.engine
            .on_peer_disconnect(&VpnPeerIdentity::IpsecIkev2 {
                identity: ike_identity.into(),
                cert_sha256,
            })
            .await
    }

    /// Route an ESP-decrypted IPv4/IPv6 packet from a stock IPsec client into its Cloud VLAN.
    pub async fn forward_packet(
        &self,
        ike_identity: &str,
        cert_sha256: Option<[u8; 32]>,
        raw_ip_packet: &[u8],
    ) -> Result<ForwardOutcome> {
        self.engine
            .route_client_packet(
                &VpnPeerIdentity::IpsecIkev2 {
                    identity: ike_identity.to_string(),
                    cert_sha256,
                },
                raw_ip_packet,
            )
            .await
    }
}
