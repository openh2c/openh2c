//! Wire envelopes, provider VPN server IP advertisement lists, multi-POP Cloud VLAN RIBs,
//! cross-provider commercial application domain search models, and BGP-like federation envelopes.

use std::net::IpAddr;

use h2c_core::{
    AdvertisedVpnServer, CloudVlanDescriptor, H2cDomain, IpCidr, SignedRouteAnnouncement, VlanId,
    VlanMembershipCert,
};
use serde::{Deserialize, Serialize};

/// Default maximum federation hop count across `h2c-advd` provider peers.
pub const DEFAULT_FEDERATION_HOP_LIMIT: u8 = 8;

/// Stored and served per-POP route entry annotated with BGP-like `as_path` provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedPopRoute {
    pub sra: SignedRouteAnnouncement,
    pub origin_provider_id: String,
    /// Ordered sequence of `h2c-advd` provider IDs that accepted and propagated this POP route.
    pub as_path: Vec<String>,
    pub received_at_unix: u64,
}

/// Complete distributed Cloud VLAN Routing Information Base (RIB) for `#my-home` across all POPs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudVlanRib {
    pub vlan_id: VlanId,
    pub descriptor: Option<CloudVlanDescriptor>,
    /// This provider's advertised VPN server IP roster.
    pub provider_servers: Vec<AdvertisedVpnServer>,
    /// All active (non-expired, non-withdrawn) POP route announcements for this Cloud VLAN.
    pub pop_routes: Vec<FederatedPopRoute>,
}

/// Publicly verifiable response returned by `GET /v1/search/domain/{domain}` so commercial
/// applications can discover all VPN server IP addresses advertising `#my-home` on a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSearchResponse {
    pub domain: H2cDomain,
    pub vlan_id: VlanId,
    pub provider_id: String,
    pub descriptor: Option<CloudVlanDescriptor>,
    /// Provider-level VPN server IP addresses advertised by this VPN provider.
    pub provider_servers: Vec<AdvertisedVpnServer>,
    /// Cryptographically signed POP route announcements (including POP-specific server IPs).
    pub pop_routes: Vec<FederatedPopRoute>,
}

/// Single verified VPN server IP hit discovered when searching `#domain` across multiple providers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VerifiedProviderServerHit {
    pub provider_id: String,
    pub pop_id: Option<String>,
    pub server: AdvertisedVpnServer,
    pub advertised_prefixes: Vec<IpCidr>,
    pub as_path: Vec<String>,
}

/// Aggregated, cryptographically verified result of searching `#domain` across multiple VPN providers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiProviderDomainSearchResult {
    pub domain: H2cDomain,
    pub vlan_id: VlanId,
    pub descriptor: Option<CloudVlanDescriptor>,
    /// Deduplicated list of all verified VPN server IPv4/IPv6 addresses across all matching providers.
    pub server_ips: Vec<IpAddr>,
    /// Detailed per-provider / per-POP VPN server endpoint records (`WireGuard`, `IpsecIkev2`, `OpenVpn`).
    pub hits: Vec<VerifiedProviderServerHit>,
    /// Providers that responded with verified advertisements for `domain`.
    pub responding_providers: Vec<String>,
}

/// Returned to a VPN server plugin when an unmodified WireGuard, IPsec, or OpenVPN client connects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedPeerContext {
    pub vlan: CloudVlanDescriptor,
    pub membership: VlanMembershipCert,
    pub active_pop_routes: Vec<FederatedPopRoute>,
}

/// Payload variant pushed across `POST /v1/federation/announce` between peering `h2c-advd` servers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FederatedEntry {
    VlanDescriptor(CloudVlanDescriptor),
    Membership(VlanMembershipCert),
    PopRoute(SignedRouteAnnouncement),
}

/// Inter-provider route/VLAN gossip message analogous to an MP-BGP `UPDATE` carrying an `AS_PATH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationAnnouncement {
    pub hop_limit: u8,
    pub as_path: Vec<String>,
    pub entry: FederatedEntry,
}

/// Health and telemetry summary returned by `GET /v1/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvdStatus {
    pub provider_id: String,
    pub version: String,
    pub advertised_server_ips: usize,
    pub registered_vlans: usize,
    pub registered_members: usize,
    pub active_pop_routes: usize,
    pub pinned_domains: usize,
    pub peers: Vec<String>,
    pub require_provider_token: bool,
}

/// Request/response body for `POST /v1/peers`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRegistration {
    pub peer_url: String,
}

/// Result of ingesting a Cloud VLAN artifact or POP route into [`crate::store::RouteStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestOutcome {
    AcceptedNew,
    DuplicateIgnored,
}

/// Response returned after publishing a VLAN, member cert, or POP route announcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishAck {
    pub outcome: IngestOutcome,
    pub provider_id: String,
    pub as_path: Vec<String>,
}
