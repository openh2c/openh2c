//! Per-POP Cloud VLAN Signed Route Announcements (SRA) & VPN Server IP Advertisements.
//!
//! Whenever a device belonging to `#my-home` connects to a WireGuard, IPsec, or OpenVPN server POP
//! (or when a VPN provider advertises static/anycast ingress server IPs for `#my-home`), the POP
//! signs and publishes a [`SignedRouteAnnouncement`] to `h2c-advd`.
//!
//! Each SRA includes:
//! - `vpn_servers`: Concrete public IPv4/IPv6 **VPN server IP addresses**, ports, and transports
//!   (`WireGuard`, `IpsecIkev2`, `OpenVpn`) where clients and commercial applications can reach `#my-home`.
//! - `advertised_prefixes`: The Cloud VLAN `/32`, `/128`, `/24`, `/48`, and home LAN subnets hosted there.
//! - `trunk`: The POP's `X448 + ML-KEM-1024` inter-POP Cloud VLAN trunk endpoint.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::HybridOpSignature,
    error::{H2cError, Result},
    identity::{OperationalDelegation, PopOperationalIdentity},
    naming::{H2cDomain, IpCidr, Ipv6UlaPrefix, VlanId},
};

/// Domain-separation context for [`SignedRouteAnnouncement`] POP operational signatures.
pub const SRA_SIGNING_CTX: &[u8] = b"H2C-v1-SRA";

/// Protocol version for [`RouteAnnouncementPayload`].
pub const ROUTING_PROTOCOL_VERSION: u8 = 1;

/// Native VPN server protocol supported on an advertised server IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VpnTransport {
    WireGuard,
    IpsecIkev2,
    OpenVpn,
}

/// Publicly reachable VPN Server IP endpoint advertised by a VPN provider for connecting to a `#domain`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AdvertisedVpnServer {
    /// Public IPv4 or IPv6 address of the VPN provider's WireGuard, IPsec, or OpenVPN server.
    pub server_ip: IpAddr,
    /// Listening port on `server_ip` (e.g. `51820` WireGuard, `4500` IPsec IKEv2, `1194`/`443` OpenVPN).
    pub port: u16,
    /// VPN protocol served on `(server_ip, port)`.
    pub transport: VpnTransport,
    /// Optional protocol-specific server public identifier (e.g. WireGuard server public key hex or IKEv2/TLS SAN).
    pub server_public_id: Option<String>,
    /// Optional geographic region tag (e.g. `"us-ord"`, `"eu-fra"`, `"ap-tyo"`).
    pub region: Option<String>,
}

impl AdvertisedVpnServer {
    /// Validate non-zero port and non-unspecified server IP address.
    pub fn validate(&self) -> Result<()> {
        if self.port == 0 {
            return Err(H2cError::InvalidAddress(
                "AdvertisedVpnServer port cannot be 0".to_string(),
            ));
        }
        if self.server_ip.is_unspecified() {
            return Err(H2cError::InvalidAddress(
                "AdvertisedVpnServer server_ip cannot be unspecified (0.0.0.0 / ::)".to_string(),
            ));
        }
        Ok(())
    }
}

/// Inter-POP Cloud VLAN trunk endpoint advertised by a VPN Server POP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopTrunkEndpoint {
    /// Autonomous provider / POP identifier (e.g. `"as64512.pop-chi1"`).
    pub pop_id: String,
    /// UDP/IP socket endpoint accepting POP-to-POP hybrid-PQ Cloud VLAN trunks (`ip:port`).
    pub trunk_addr: String,
    /// Active VPN server protocols currently terminating `#my-home` members at this POP.
    pub active_transports: Vec<VpnTransport>,
    /// 32-byte `BLAKE3` fingerprint of this POP's `HybridKemPublicKey`.
    pub pop_kem_pk_fingerprint: [u8; 32],
}

/// Unsigned payload of a [`SignedRouteAnnouncement`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAnnouncementPayload {
    pub version: u8,
    pub vlan_id: VlanId,
    /// VPN Provider identifier (e.g. `"provider-alpha"`, `"as64512"`).
    pub provider_id: String,
    pub pop_id: String,
    pub domain: H2cDomain,
    pub ipv6_prefix: Ipv6UlaPrefix,
    /// Concrete VPN server IP addresses where this provider serves `#domain`.
    pub vpn_servers: Vec<AdvertisedVpnServer>,
    /// Member `/32`, `/128`, and home LAN prefixes currently hosted on `pop_id`
    /// (empty slice represents an explicit BGP-like route withdrawal from `pop_id`).
    pub advertised_prefixes: Vec<IpCidr>,
    pub trunk: PopTrunkEndpoint,
    pub delegation: OperationalDelegation,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Cryptographically verifiable BGP/RPKI-style POP route & server-IP announcement for `#my-home`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRouteAnnouncement {
    pub payload: RouteAnnouncementPayload,
    pub signature: HybridOpSignature,
}

/// Parameters for publishing a [`SignedRouteAnnouncement`] from a VPN POP.
#[derive(Clone, Debug)]
pub struct PublishRouteParams {
    pub provider_id: String,
    pub domain: H2cDomain,
    pub delegation: OperationalDelegation,
    pub vpn_servers: Vec<AdvertisedVpnServer>,
    pub advertised_prefixes: Vec<IpCidr>,
    pub trunk_addr: String,
    pub active_transports: Vec<VpnTransport>,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

impl SignedRouteAnnouncement {
    /// Construct and sign a [`SignedRouteAnnouncement`] using the VPN POP's [`PopOperationalIdentity`].
    pub fn publish(pop: &PopOperationalIdentity, params: PublishRouteParams) -> Result<Self> {
        if params.provider_id.trim().is_empty() {
            return Err(H2cError::Serialization(
                "SignedRouteAnnouncement provider_id cannot be empty".to_string(),
            ));
        }
        if params.issued_at_unix >= params.expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: params.issued_at_unix,
                expires_at: params.expires_at_unix,
            });
        }
        if params.trunk_addr.trim().is_empty() {
            return Err(H2cError::MissingTrunkEndpoint);
        }
        if pop.pop_id() != params.delegation.payload.pop_id {
            return Err(H2cError::KeyBindingMismatch(
                "POP pop_id does not match OperationalDelegation",
            ));
        }
        if pop.signing_public_key() != &params.delegation.payload.pop_signing_pk {
            return Err(H2cError::KeyBindingMismatch(
                "POP signing key does not match OperationalDelegation",
            ));
        }
        if pop.kem_public_key() != &params.delegation.payload.pop_kem_pk {
            return Err(H2cError::KeyBindingMismatch(
                "POP KEM key does not match OperationalDelegation",
            ));
        }
        for srv in &params.vpn_servers {
            srv.validate()?;
        }
        for cidr in &params.advertised_prefixes {
            cidr.validate()?;
        }

        let vlan_id = params.delegation.payload.vlan_id;
        let ipv6_prefix = vlan_id.ipv6_ula_prefix();
        let trunk = PopTrunkEndpoint {
            pop_id: pop.pop_id().to_string(),
            trunk_addr: params.trunk_addr,
            active_transports: params.active_transports,
            pop_kem_pk_fingerprint: pop.kem_public_key().fingerprint(),
        };

        let payload = RouteAnnouncementPayload {
            version: ROUTING_PROTOCOL_VERSION,
            vlan_id,
            provider_id: params.provider_id,
            pop_id: pop.pop_id().to_string(),
            domain: params.domain,
            ipv6_prefix,
            vpn_servers: params.vpn_servers,
            advertised_prefixes: params.advertised_prefixes,
            trunk,
            delegation: params.delegation,
            sequence: params.sequence,
            issued_at_unix: params.issued_at_unix,
            expires_at_unix: params.expires_at_unix,
        };

        let encoded = to_canonical_cbor(&payload)?;
        let signature = pop.signing_keypair().sign(SRA_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Return `true` if this announcement withdraws all routes from `pop_id`.
    #[must_use]
    pub fn is_withdrawal(&self) -> bool {
        self.payload.advertised_prefixes.is_empty()
    }

    /// Verify the full delegation + operational signature chain (`RootIdentity -> POP Delegation -> SRA`),
    /// advertised VPN server IPs, self-certifying `/48` ULA prefix, monotonic `(vlan_id, pop_id)` sequence,
    /// and validity window.
    pub fn verify(
        &self,
        expected_vlan_id: Option<&VlanId>,
        min_epoch: u64,
        last_seen_sequence: Option<u64>,
        now_unix: u64,
    ) -> Result<()> {
        if self.payload.version != ROUTING_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(format!(
                "unsupported SignedRouteAnnouncement version {}",
                self.payload.version
            )));
        }
        if self.payload.provider_id.trim().is_empty() {
            return Err(H2cError::Serialization(
                "SignedRouteAnnouncement has empty provider_id".to_string(),
            ));
        }
        if self.payload.issued_at_unix >= self.payload.expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: self.payload.issued_at_unix,
                expires_at: self.payload.expires_at_unix,
            });
        }
        if now_unix < self.payload.issued_at_unix {
            return Err(H2cError::NotYetValid {
                now: now_unix,
                not_before: self.payload.issued_at_unix,
            });
        }
        if now_unix >= self.payload.expires_at_unix {
            return Err(H2cError::Expired {
                now: now_unix,
                expires_at: self.payload.expires_at_unix,
            });
        }
        if self.payload.trunk.trunk_addr.trim().is_empty() {
            return Err(H2cError::MissingTrunkEndpoint);
        }
        if self.payload.pop_id != self.payload.delegation.payload.pop_id
            || self.payload.trunk.pop_id != self.payload.pop_id
        {
            return Err(H2cError::KeyBindingMismatch(
                "SRA pop_id does not match OperationalDelegation pop_id",
            ));
        }
        if let Some(last_seq) = last_seen_sequence
            && self.payload.sequence <= last_seq
        {
            return Err(H2cError::StaleRouteSequence {
                received: self.payload.sequence,
                last_seen: last_seq,
            });
        }
        for srv in &self.payload.vpn_servers {
            srv.validate()?;
        }
        for cidr in &self.payload.advertised_prefixes {
            cidr.validate()?;
        }

        self.payload
            .delegation
            .verify(expected_vlan_id, min_epoch, now_unix)?;

        if self.payload.vlan_id != self.payload.delegation.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if self.payload.ipv6_prefix != self.payload.vlan_id.ipv6_ula_prefix() {
            return Err(H2cError::InvalidAddress(
                "SRA ipv6_prefix does not match self-certifying VlanId /48 prefix".to_string(),
            ));
        }
        if self.payload.trunk.pop_kem_pk_fingerprint
            != self.payload.delegation.payload.pop_kem_pk.fingerprint()
        {
            return Err(H2cError::KeyBindingMismatch(
                "trunk KEM fingerprint mismatch against OperationalDelegation",
            ));
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        self.payload.delegation.payload.pop_signing_pk.verify(
            SRA_SIGNING_CTX,
            &encoded,
            &self.signature,
        )
    }

    /// Encode this SRA into canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Decode an SRA from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }
}
