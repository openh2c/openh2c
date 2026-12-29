//! Core Multi-VPN Cloud VLAN Switch & Live UDP POP-to-POP Hybrid-PQ Trunk Engine.
//!
//! `CloudVlanPopEngine` runs on each VPN Server POP (`h2c-popd`) and backs all three server plugins
//! (`WireGuardServerPlugin`, `IpsecStrongSwanPlugin`, and `OpenVpnServerPlugin` / `libh2c_openvpn_plugin.so`):
//! 1. Authenticates unmodified connecting VPN peers via `h2c-advd` (`VlanMembershipCert`).
//! 2. Places peers into their `#domain` Cloud VLAN VRF and publishes per-POP `SignedRouteAnnouncement`s
//!    including the POP's public **VPN server IP addresses** (`AdvertisedVpnServer`).
//! 3. Enforces source-IP anti-spoofing and root-signed L3/L4 `CapabilityRule` firewall policies.
//! 4. Switches packets locally across protocols on the same POP (e.g., OpenVPN <-> WireGuard) or
//!    forwards them across a live UDP `X448 + ML-KEM-1024` + `XChaCha20-Poly1305` trunk to remote POPs.

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use h2c_advd::{AdvdClient, FederatedPopRoute, unix_now};
use h2c_core::{
    AdvertisedVpnServer, CloudVlanDescriptor, EncryptedTransportFrame, HybridKemPublicKey, IpCidr,
    OperationalDelegation, PopOperationalIdentity, PublishRouteParams, SignedRouteAnnouncement,
    TransportSession, TrunkFinish, TrunkInit, TrunkInitiatorState, TrunkResponderState,
    TrunkResponse, VlanId, VlanMemberRole, VlanMembershipCert, VpnPeerIdentity, VpnTransport,
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::random_array,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, RwLock, mpsc, oneshot},
};
use tracing::{debug, info, warn};

use crate::{
    bgp::BgpProxySpeaker,
    error::{PluginError, Result},
    packet::inspect_ip_packet,
};

/// Network configuration pushed by a VPN server plugin to a newly connected stock VPN client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSessionConfig {
    pub vlan_id: VlanId,
    pub domain: String,
    pub member_label: String,
    pub vrf_interface: String,
    pub vrf_table_id: u32,
    pub assigned_ipv4: Ipv4Addr,
    pub ipv4_netmask: Ipv4Addr,
    pub assigned_ipv6: Ipv6Addr,
    /// Full set of Cloud VLAN + routed home LAN CIDRs pushed to the client's VPN routing table.
    pub pushed_routes: Vec<IpCidr>,
    /// Internal prefixes routed *into* this client's tunnel (e.g. `192.168.1.0/24` for `HomeGateway`).
    pub peer_iroutes: Vec<IpCidr>,
    pub dns_servers: Vec<IpAddr>,
}

/// Outcome of routing an IPv4/IPv6 packet inside a Cloud VLAN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardOutcome {
    /// Switched locally on the same VPN POP to `target_member`.
    DeliveredLocal { target_member: String },
    /// Encrypted and transmitted over a hybrid-PQ UDP trunk to `remote_pop_id`.
    ForwardedToRemotePop { remote_pop_id: String },
}

#[derive(Serialize, Deserialize)]
enum TrunkDatagram {
    HandshakeInit {
        request_id: [u8; 16],
        init: TrunkInit,
    },
    HandshakeResp {
        request_id: [u8; 16],
        resp: TrunkResponse,
    },
    HandshakeFinish {
        request_id: [u8; 16],
        finish: TrunkFinish,
    },
    HandshakeAck {
        request_id: [u8; 16],
    },
    VlanData(EncryptedTransportFrame),
}

struct AttachedLocalPeer {
    membership: VlanMembershipCert,
    transport: VpnTransport,
    tx_to_client_tunnel: mpsc::UnboundedSender<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct RemotePopRoute {
    prefix: IpCidr,
    pop_id: String,
    trunk_addr: SocketAddr,
    pop_kem_pk: HybridKemPublicKey,
}

struct VlanSwitchTable {
    descriptor: CloudVlanDescriptor,
    sra_sequence: u64,
    local_peers: HashMap<[u8; 32], AttachedLocalPeer>,
    remote_routes: Vec<RemotePopRoute>,
}

/// Configuration parameters for starting a [`CloudVlanPopEngine`].
#[derive(Clone, Debug)]
pub struct PopEngineConfig {
    /// Provider identifier advertised in SRAs (e.g. `"as64512.provider-a"`).
    pub provider_id: String,
    /// UDP bind address for inter-POP post-quantum Cloud VLAN trunks (e.g. `0.0.0.0:51880`).
    pub trunk_bind_addr: SocketAddr,
    /// Public VPN server IP endpoints hosted by this POP and advertised in SRAs + `h2c-advd`.
    pub advertised_vpn_servers: Vec<AdvertisedVpnServer>,
}

/// Shared per-POP Cloud VLAN switch, BGP proxy route emitter, and post-quantum inter-POP trunk manager.
pub struct CloudVlanPopEngine {
    provider_id: String,
    pop_identity: Arc<PopOperationalIdentity>,
    advd_client: AdvdClient,
    advertised_vpn_servers: Vec<AdvertisedVpnServer>,
    bgp_speaker: RwLock<Option<BgpProxySpeaker>>,
    trunk_socket: Arc<UdpSocket>,
    trunk_listen_addr: SocketAddr,
    delegations: RwLock<HashMap<VlanId, OperationalDelegation>>,
    vlans: RwLock<HashMap<VlanId, VlanSwitchTable>>,
    trunks_by_peer: RwLock<HashMap<(VlanId, String), (SocketAddr, Arc<Mutex<TransportSession>>)>>,
    trunks_by_session_id: RwLock<HashMap<[u8; 16], Arc<Mutex<TransportSession>>>>,
    pending_resp: Mutex<HashMap<[u8; 16], oneshot::Sender<TrunkResponse>>>,
    pending_ack: Mutex<HashMap<[u8; 16], oneshot::Sender<()>>>,
    pending_responder_states: Mutex<HashMap<[u8; 16], (VlanId, String, TrunkResponderState)>>,
}

impl CloudVlanPopEngine {
    /// Bind the POP's UDP hybrid-PQ trunk listener, register any configured `advertised_vpn_servers`
    /// with the provider's `h2c-advd` server IP list, and start the trunk receive loop.
    pub async fn start(
        pop_identity: PopOperationalIdentity,
        advd_client: AdvdClient,
        config: PopEngineConfig,
    ) -> Result<(Arc<Self>, tokio::task::JoinHandle<()>)> {
        for srv in &config.advertised_vpn_servers {
            srv.validate()?;
            let _ = advd_client.add_provider_server(srv).await;
        }

        let sock = UdpSocket::bind(config.trunk_bind_addr)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("UDP bind {}: {e}", config.trunk_bind_addr)))?;
        let local_addr = sock
            .local_addr()
            .map_err(|e| PluginError::TrunkIo(format!("UDP local_addr: {e}")))?;

        let engine = Arc::new(Self {
            provider_id: config.provider_id,
            pop_identity: Arc::new(pop_identity),
            advd_client,
            advertised_vpn_servers: config.advertised_vpn_servers,
            bgp_speaker: RwLock::new(None),
            trunk_socket: Arc::new(sock),
            trunk_listen_addr: local_addr,
            delegations: RwLock::new(HashMap::new()),
            vlans: RwLock::new(HashMap::new()),
            trunks_by_peer: RwLock::new(HashMap::new()),
            trunks_by_session_id: RwLock::new(HashMap::new()),
            pending_resp: Mutex::new(HashMap::new()),
            pending_ack: Mutex::new(HashMap::new()),
            pending_responder_states: Mutex::new(HashMap::new()),
        });

        let loop_engine = Arc::clone(&engine);
        let handle = tokio::spawn(async move {
            loop_engine.run_trunk_receive_loop().await;
        });

        Ok((engine, handle))
    }

    /// Provider identifier owning this POP.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Return this POP's unique identifier (e.g. `"as64512.pop-chi1"`).
    #[must_use]
    pub fn pop_id(&self) -> &str {
        self.pop_identity.pop_id()
    }

    /// Borrow this POP's operational cryptographic identity.
    #[must_use]
    pub fn pop_identity(&self) -> &PopOperationalIdentity {
        &self.pop_identity
    }

    /// Local UDP socket address accepting incoming POP-to-POP Cloud VLAN trunks.
    #[must_use]
    pub fn trunk_listen_addr(&self) -> SocketAddr {
        self.trunk_listen_addr
    }

    /// Number of Cloud VLANs currently active on this POP.
    pub async fn active_vlan_count(&self) -> usize {
        self.vlans.read().await.len()
    }

    /// Attach a live RFC 4271 / RFC 4760 [`BgpProxySpeaker`] so this POP automatically emits
    /// and withdraws its Cloud VLAN Server / Proxy prefixes over BGP.
    pub async fn attach_bgp_speaker(&self, speaker: BgpProxySpeaker) {
        *self.bgp_speaker.write().await = Some(speaker);
    }

    /// Install an account's [`OperationalDelegation`] authorizing this POP to advertise routes
    /// and terminate inter-POP trunks for `delegation.payload.vlan_id`.
    pub async fn install_pop_delegation(&self, delegation: OperationalDelegation) -> Result<()> {
        delegation.verify(None, 0, unix_now())?;
        if delegation.payload.pop_id != self.pop_id() {
            return Err(PluginError::Core(h2c_core::H2cError::KeyBindingMismatch(
                "delegation pop_id does not match local POP identity",
            )));
        }
        self.delegations
            .write()
            .await
            .insert(delegation.payload.vlan_id, delegation);
        Ok(())
    }

    /// Authenticate a connecting stock WireGuard, IPsec, or OpenVPN peer, attach it to its
    /// Cloud VLAN switch, publish an updated SRA (with this POP's VPN server IPs) to `h2c-advd`,
    /// and return the client's [`PeerSessionConfig`] plus an outbound tunnel packet receiver.
    pub async fn on_peer_connect(
        &self,
        peer_identity: VpnPeerIdentity,
    ) -> Result<(PeerSessionConfig, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let auth_ctx = self
            .advd_client
            .authenticate_vpn_peer(&peer_identity)
            .await
            .map_err(|_| PluginError::UnauthorizedPeer(format!("{peer_identity:?}")))?;

        let now = unix_now();
        auth_ctx.vlan.verify(0, now)?;
        auth_ctx
            .membership
            .verify(&auth_ctx.vlan.payload.root_public_key, 0, now)?;

        let vlan_id = auth_ctx.vlan.payload.vlan_id;
        let peer_key = peer_identity.lookup_key();
        let transport = peer_identity.transport();
        let (tx, rx) = mpsc::unbounded_channel();

        let (vrf_interface, vrf_table_id) = derive_vrf_identifiers(&vlan_id);
        let peer_iroutes = match &auth_ctx.membership.payload.role {
            VlanMemberRole::HomeGateway { lan_cidrs } => lan_cidrs.clone(),
            VlanMemberRole::Device => Vec::new(),
        };

        let session_cfg = PeerSessionConfig {
            vlan_id,
            domain: auth_ctx.vlan.payload.domain.to_string(),
            member_label: auth_ctx.membership.payload.member_label.clone(),
            vrf_interface,
            vrf_table_id,
            assigned_ipv4: auth_ctx.membership.payload.assigned_ipv4,
            ipv4_netmask: auth_ctx.vlan.payload.ipv4_cidr.netmask(),
            assigned_ipv6: auth_ctx.membership.payload.assigned_ipv6,
            pushed_routes: auth_ctx.vlan.all_vlan_cidrs(),
            peer_iroutes,
            dns_servers: auth_ctx.vlan.payload.dns_servers.clone(),
        };

        {
            let mut vlans = self.vlans.write().await;
            let table = vlans.entry(vlan_id).or_insert_with(|| VlanSwitchTable {
                descriptor: auth_ctx.vlan.clone(),
                sra_sequence: 0,
                local_peers: HashMap::new(),
                remote_routes: Vec::new(),
            });
            table.descriptor = auth_ctx.vlan;
            table.local_peers.insert(
                peer_key,
                AttachedLocalPeer {
                    membership: auth_ctx.membership,
                    transport,
                    tx_to_client_tunnel: tx,
                },
            );
            self.apply_rib_routes_locked(table, &auth_ctx.active_pop_routes);
        }

        self.publish_local_vlan_sra(&vlan_id).await?;
        self.refresh_vlan_rib(&vlan_id).await?;
        if let Some(bgp) = self.bgp_speaker.read().await.as_ref() {
            bgp.announce_cloud_vlan_proxy(&[]);
        }

        info!(
            pop = self.pop_id(),
            domain = %session_cfg.domain,
            member = %session_cfg.member_label,
            ipv4 = %session_cfg.assigned_ipv4,
            ipv6 = %session_cfg.assigned_ipv6,
            ?transport,
            "attached unmodified stock VPN client to H2C Cloud VLAN"
        );

        Ok((session_cfg, rx))
    }

    /// Detach a disconnecting VPN client from its Cloud VLAN and publish an updated SRA.
    pub async fn on_peer_disconnect(&self, peer_identity: &VpnPeerIdentity) -> Result<()> {
        let peer_key = peer_identity.lookup_key();
        let maybe_vlan_id = {
            let mut vlans = self.vlans.write().await;
            let mut found = None;
            for (vlan_id, table) in vlans.iter_mut() {
                if table.local_peers.remove(&peer_key).is_some() {
                    found = Some(*vlan_id);
                    break;
                }
            }
            found
        };

        if let Some(vlan_id) = maybe_vlan_id {
            self.publish_local_vlan_sra(&vlan_id).await?;
            let any_peers_left = self
                .vlans
                .read()
                .await
                .values()
                .any(|t| !t.local_peers.is_empty());
            if !any_peers_left
                && let Some(bgp) = self.bgp_speaker.read().await.as_ref()
            {
                bgp.withdraw_cloud_vlan_proxy(&[]);
            }
        }
        Ok(())
    }

    /// Force a BGP-like RIB refresh for `vlan_id` from `h2c-advd`.
    pub async fn refresh_vlan_rib(&self, vlan_id: &VlanId) -> Result<()> {
        let rib = self.advd_client.resolve_rib_by_vlan_id(vlan_id).await?;
        let mut vlans = self.vlans.write().await;
        if let Some(table) = vlans.get_mut(vlan_id) {
            self.apply_rib_routes_locked(table, &rib.pop_routes);
        }
        Ok(())
    }

    /// Route an IPv4 or IPv6 packet emitted by an attached stock VPN peer inside its Cloud VLAN.
    pub async fn route_client_packet(
        &self,
        sender_peer: &VpnPeerIdentity,
        raw_ip_packet: &[u8],
    ) -> Result<ForwardOutcome> {
        let hdr = inspect_ip_packet(raw_ip_packet)?;
        let sender_key = sender_peer.lookup_key();

        let (vlan_id, maybe_remote) = {
            let vlans = self.vlans.read().await;
            let (vlan_id, table, sender) = vlans
                .iter()
                .find_map(|(vid, tbl)| tbl.local_peers.get(&sender_key).map(|p| (*vid, tbl, p)))
                .ok_or_else(|| PluginError::UnauthorizedPeer(format!("{sender_peer:?}")))?;

            if !peer_owns_ip(&sender.membership, hdr.source_ip) {
                return Err(PluginError::SourceAddressSpoofed {
                    member: sender.membership.payload.member_label.clone(),
                    source_ip: hdr.source_ip.to_string(),
                });
            }

            sender.membership.authorize_flow(&hdr.to_traffic_flow())?;

            if let Some(local_target) = find_local_destination_peer(table, hdr.destination_ip) {
                let label = local_target.membership.payload.member_label.clone();
                let _ = local_target
                    .tx_to_client_tunnel
                    .send(raw_ip_packet.to_vec());
                return Ok(ForwardOutcome::DeliveredLocal {
                    target_member: label,
                });
            }

            let remote = longest_prefix_remote_route(&table.remote_routes, hdr.destination_ip);
            (vlan_id, remote)
        };

        let target_route = match maybe_remote {
            Some(r) => r,
            None => {
                self.refresh_vlan_rib(&vlan_id).await?;
                let vlans = self.vlans.read().await;
                let table = vlans.get(&vlan_id).ok_or_else(|| {
                    PluginError::NoRouteToDestination(hdr.destination_ip.to_string())
                })?;
                longest_prefix_remote_route(&table.remote_routes, hdr.destination_ip)
                    .ok_or_else(|| PluginError::NoRouteToDestination(hdr.destination_ip.to_string()))?
            }
        };

        let (remote_sock, session_mutex) = self
            .ensure_trunk(
                vlan_id,
                &target_route.pop_id,
                target_route.trunk_addr,
                &target_route.pop_kem_pk,
            )
            .await?;

        let encrypted_frame = {
            let mut session = session_mutex.lock().await;
            session.encrypt_packet(raw_ip_packet)?
        };
        let wire_bytes = to_canonical_cbor(&TrunkDatagram::VlanData(encrypted_frame))?;
        self.trunk_socket
            .send_to(&wire_bytes, remote_sock)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("UDP send_to {remote_sock}: {e}")))?;

        Ok(ForwardOutcome::ForwardedToRemotePop {
            remote_pop_id: target_route.pop_id,
        })
    }

    async fn publish_local_vlan_sra(&self, vlan_id: &VlanId) -> Result<()> {
        let delegation = self
            .delegations
            .read()
            .await
            .get(vlan_id)
            .cloned()
            .ok_or_else(|| PluginError::MissingPopDelegation(vlan_id.to_string()))?;

        let (domain, prefixes, transports, seq) = {
            let mut vlans = self.vlans.write().await;
            let table = vlans
                .get_mut(vlan_id)
                .ok_or_else(|| PluginError::MissingPopDelegation(vlan_id.to_string()))?;
            table.sra_sequence += 1;

            let mut prefixes = Vec::new();
            let mut transports = BTreeSet::new();
            for peer in table.local_peers.values() {
                transports.insert(peer.transport);
                for pfx in peer.membership.advertised_member_prefixes() {
                    if !prefixes.contains(&pfx) {
                        prefixes.push(pfx);
                    }
                }
            }
            (
                table.descriptor.payload.domain.clone(),
                prefixes,
                transports.into_iter().collect::<Vec<_>>(),
                table.sra_sequence,
            )
        };

        let now = unix_now();
        let sra = SignedRouteAnnouncement::publish(
            &self.pop_identity,
            PublishRouteParams {
                provider_id: self.provider_id.clone(),
                domain,
                delegation,
                vpn_servers: self.advertised_vpn_servers.clone(),
                advertised_prefixes: prefixes,
                trunk_addr: self.trunk_listen_addr.to_string(),
                active_transports: transports,
                sequence: seq,
                issued_at_unix: now,
                expires_at_unix: now + 1800,
            },
        )?;

        self.advd_client.publish_pop_sra(&sra).await?;
        Ok(())
    }

    fn apply_rib_routes_locked(
        &self,
        table: &mut VlanSwitchTable,
        pop_routes: &[FederatedPopRoute],
    ) {
        let mut remote_routes = Vec::new();
        for fed in pop_routes {
            if fed.sra.payload.pop_id == self.pop_id() || fed.sra.is_withdrawal() {
                continue;
            }
            let Ok(trunk_addr) = fed.sra.payload.trunk.trunk_addr.parse::<SocketAddr>() else {
                continue;
            };
            let kem_pk = &fed.sra.payload.delegation.payload.pop_kem_pk;
            for pfx in &fed.sra.payload.advertised_prefixes {
                remote_routes.push(RemotePopRoute {
                    prefix: *pfx,
                    pop_id: fed.sra.payload.pop_id.clone(),
                    trunk_addr,
                    pop_kem_pk: kem_pk.clone(),
                });
            }
        }
        table.remote_routes = remote_routes;
    }

    async fn ensure_trunk(
        &self,
        vlan_id: VlanId,
        remote_pop_id: &str,
        remote_addr: SocketAddr,
        remote_kem_pk: &HybridKemPublicKey,
    ) -> Result<(SocketAddr, Arc<Mutex<TransportSession>>)> {
        if let Some(existing) = self
            .trunks_by_peer
            .read()
            .await
            .get(&(vlan_id, remote_pop_id.to_string()))
            .cloned()
        {
            return Ok(existing);
        }

        let delegation = self
            .delegations
            .read()
            .await
            .get(&vlan_id)
            .cloned()
            .ok_or_else(|| PluginError::MissingPopDelegation(vlan_id.to_string()))?;

        let request_id = random_array::<16>()?;
        let (init_state, init_msg) = TrunkInitiatorState::initiate(
            vlan_id,
            &self.pop_identity,
            remote_pop_id,
            remote_kem_pk,
        )?;

        let (resp_tx, resp_rx) = oneshot::channel();
        let (ack_tx, ack_rx) = oneshot::channel();
        self.pending_resp.lock().await.insert(request_id, resp_tx);
        self.pending_ack.lock().await.insert(request_id, ack_tx);

        let init_wire = to_canonical_cbor(&TrunkDatagram::HandshakeInit {
            request_id,
            init: init_msg,
        })?;
        self.trunk_socket
            .send_to(&init_wire, remote_addr)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("send TrunkInit: {e}")))?;

        let resp_msg = tokio::time::timeout(Duration::from_secs(5), resp_rx)
            .await
            .map_err(|_| PluginError::TrunkIo("timed out waiting for TrunkResponse".to_string()))?
            .map_err(|_| PluginError::TrunkIo("TrunkResponse channel closed".to_string()))?;

        let (finish_msg, session) =
            init_state.complete(&resp_msg, &self.pop_identity, &delegation, 0, unix_now())?;
        let session_id = *session.session_id();
        let session_arc = Arc::new(Mutex::new(session));

        self.trunks_by_session_id
            .write()
            .await
            .insert(session_id, Arc::clone(&session_arc));
        self.trunks_by_peer.write().await.insert(
            (vlan_id, remote_pop_id.to_string()),
            (remote_addr, Arc::clone(&session_arc)),
        );

        let finish_wire = to_canonical_cbor(&TrunkDatagram::HandshakeFinish {
            request_id,
            finish: finish_msg,
        })?;
        self.trunk_socket
            .send_to(&finish_wire, remote_addr)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("send TrunkFinish: {e}")))?;

        tokio::time::timeout(Duration::from_secs(5), ack_rx)
            .await
            .map_err(|_| PluginError::TrunkIo("timed out waiting for TrunkHandshakeAck".to_string()))?
            .map_err(|_| PluginError::TrunkIo("TrunkHandshakeAck channel closed".to_string()))?;

        debug!(
            local_pop = self.pop_id(),
            remote_pop = remote_pop_id,
            %vlan_id,
            "established POP-to-POP hybrid-PQ Cloud VLAN trunk"
        );

        Ok((remote_addr, session_arc))
    }

    async fn run_trunk_receive_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((n, peer_addr)) = self.trunk_socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(datagram) = from_cbor_bytes::<TrunkDatagram>(&buf[..n]) else {
                warn!(pop = self.pop_id(), %peer_addr, "dropped malformed UDP trunk datagram");
                continue;
            };

            match datagram {
                TrunkDatagram::HandshakeInit { request_id, init } => {
                    let Some(delegation) =
                        self.delegations.read().await.get(&init.vlan_id).cloned()
                    else {
                        warn!(pop = self.pop_id(), vlan = %init.vlan_id, "missing delegation for inbound TrunkInit");
                        continue;
                    };
                    let vlan_id = init.vlan_id;
                    let initiator_pop_id = init.initiator_pop_id.clone();
                    match TrunkResponderState::respond(
                        &init,
                        &self.pop_identity,
                        &delegation,
                        0,
                        unix_now(),
                    ) {
                        Ok((resp_state, resp)) => {
                            self.pending_responder_states
                                .lock()
                                .await
                                .insert(request_id, (vlan_id, initiator_pop_id, resp_state));
                            if let Ok(wire) = to_canonical_cbor(&TrunkDatagram::HandshakeResp {
                                request_id,
                                resp,
                            }) {
                                let _ = self.trunk_socket.send_to(&wire, peer_addr).await;
                            }
                        }
                        Err(err) => {
                            warn!(pop = self.pop_id(), %err, "rejected inbound TrunkInit");
                        }
                    }
                }
                TrunkDatagram::HandshakeResp { request_id, resp } => {
                    if let Some(tx) = self.pending_resp.lock().await.remove(&request_id) {
                        let _ = tx.send(resp);
                    }
                }
                TrunkDatagram::HandshakeFinish { request_id, finish } => {
                    let Some((vlan_id, initiator_pop_id, resp_state)) =
                        self.pending_responder_states.lock().await.remove(&request_id)
                    else {
                        continue;
                    };
                    match resp_state.finalize(&finish, 0, unix_now()) {
                        Ok(session) => {
                            let session_id = *session.session_id();
                            let session_arc = Arc::new(Mutex::new(session));
                            self.trunks_by_session_id
                                .write()
                                .await
                                .insert(session_id, Arc::clone(&session_arc));
                            self.trunks_by_peer
                                .write()
                                .await
                                .insert((vlan_id, initiator_pop_id), (peer_addr, session_arc));

                            if let Ok(ack_wire) =
                                to_canonical_cbor(&TrunkDatagram::HandshakeAck { request_id })
                            {
                                let _ = self.trunk_socket.send_to(&ack_wire, peer_addr).await;
                            }
                        }
                        Err(err) => {
                            warn!(pop = self.pop_id(), %err, "rejected inbound TrunkFinish");
                        }
                    }
                }
                TrunkDatagram::HandshakeAck { request_id } => {
                    if let Some(tx) = self.pending_ack.lock().await.remove(&request_id) {
                        let _ = tx.send(());
                    }
                }
                TrunkDatagram::VlanData(frame) => {
                    let Some(session_mutex) = self
                        .trunks_by_session_id
                        .read()
                        .await
                        .get(&frame.session_id)
                        .cloned()
                    else {
                        continue;
                    };
                    let decrypted_pkt = {
                        let mut session = session_mutex.lock().await;
                        match session.decrypt_packet(&frame) {
                            Ok(pkt) => pkt,
                            Err(err) => {
                                warn!(pop = self.pop_id(), %err, "dropped invalid trunk data frame");
                                continue;
                            }
                        }
                    };

                    if let Ok(hdr) = inspect_ip_packet(&decrypted_pkt) {
                        let vlans = self.vlans.read().await;
                        if let Some(table) = vlans.get(&frame.vlan_id)
                            && let Some(target) =
                                find_local_destination_peer(table, hdr.destination_ip)
                        {
                            let _ = target.tx_to_client_tunnel.send(decrypted_pkt);
                        }
                    }
                }
            }
        }
    }
}

fn peer_owns_ip(membership: &VlanMembershipCert, ip: IpAddr) -> bool {
    if IpAddr::V4(membership.payload.assigned_ipv4) == ip
        || IpAddr::V6(membership.payload.assigned_ipv6) == ip
    {
        return true;
    }
    if let VlanMemberRole::HomeGateway { lan_cidrs } = &membership.payload.role {
        return lan_cidrs.iter().any(|c| c.contains(ip));
    }
    false
}

fn find_local_destination_peer(
    table: &VlanSwitchTable,
    dst_ip: IpAddr,
) -> Option<&AttachedLocalPeer> {
    for peer in table.local_peers.values() {
        if IpAddr::V4(peer.membership.payload.assigned_ipv4) == dst_ip
            || IpAddr::V6(peer.membership.payload.assigned_ipv6) == dst_ip
        {
            return Some(peer);
        }
    }
    table
        .local_peers
        .values()
        .filter_map(|peer| match &peer.membership.payload.role {
            VlanMemberRole::HomeGateway { lan_cidrs } => lan_cidrs
                .iter()
                .filter(|c| c.contains(dst_ip))
                .max_by_key(|c| c.prefix_len())
                .map(|c| (c.prefix_len(), peer)),
            VlanMemberRole::Device => None,
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, peer)| peer)
}

fn longest_prefix_remote_route(routes: &[RemotePopRoute], dst_ip: IpAddr) -> Option<RemotePopRoute> {
    routes
        .iter()
        .filter(|r| r.prefix.contains(dst_ip))
        .max_by_key(|r| r.prefix.prefix_len())
        .cloned()
}

fn derive_vrf_identifiers(vlan_id: &VlanId) -> (String, u32) {
    let bytes = vlan_id.as_bytes();
    let short_hex = hex::encode(&bytes[0..4]);
    let raw_table = u32::from_be_bytes([0, bytes[4], bytes[5], bytes[6]]);
    let table_id = 1000 + (raw_table % 60_000);
    (format!("vrf-h2c-{short_hex}"), table_id)
}
