//! Cloud VLAN Descriptors, Native Stock VPN Peer Identities (`VpnPeerIdentity`),
//! Root-Signed Membership Certificates (`VlanMembershipCert`), and Dual-Stack L3/L4 ACLs.
//!
//! End-user devices run **unmodified** WireGuard, IPsec (IKEv2), or OpenVPN clients.
//! The VPN provider binds each device's native VPN credential (`WireGuard` 32-byte public key,
//! `IpsecIkev2` identity/cert hash, or `OpenVpn` CN/cert hash) directly to `#my-home`'s Cloud VLAN
//! inside a [`VlanMembershipCert`] signed by `#my-home`'s [`RootIdentity`] (`Ed448 + SLH-DSA-SHAKE-256f`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        HybridRootPublicKey, HybridRootSignature,
        hash::{domain_hash, random_array},
    },
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::{H2cDomain, IpCidr, Ipv4Cidr, Ipv6UlaPrefix, VlanId},
    routing::VpnTransport,
};

/// Domain-separation context for [`CloudVlanDescriptor`] root signatures.
pub const VLAN_DESCRIPTOR_SIGNING_CTX: &[u8] = b"H2C-v1-CLOUD-VLAN-DESC";

/// Domain-separation context for [`VlanMembershipCert`] root signatures.
pub const MEMBERSHIP_SIGNING_CTX: &[u8] = b"H2C-v1-VLAN-MEMBERSHIP";

/// Protocol version for Cloud VLAN descriptors and membership certificates.
pub const CREDENTIAL_PROTOCOL_VERSION: u8 = 1;

/// L4 protocol selector for Cloud VLAN firewall capability rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl TransportProto {
    fn matches(self, packet_proto: Self) -> bool {
        self == Self::Any || self == packet_proto
    }
}

/// Standard TCP/UDP port for Microsoft Remote Desktop Protocol (`MS-RDPBCGR`).
pub const RDP_DEFAULT_PORT: u16 = 3389;
/// Default ports guarded by [`CapabilityRule::DefaultDenyUnusedServices`] when a home feature is unused:
/// NFS (`2049`), RDP (`3389`), IMAP (`143`, `9143`), Postgres/Home-DB (`5432`, `9432`), Object Storage (`9000`, `9443`), Buddy (`9490`).
pub const GUARDED_HOME_SERVICE_PORTS: &[u16] = &[143, 2049, 3389, 5432, 9000, 9143, 9432, 9443, 9490];

/// Dual-stack L3/L4 capability ACL rule enforced by the VPN server plugin inside a Cloud VLAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityRule {
    /// Full unrestricted IP communication across the entire `#my-home` Cloud VLAN and routed home LANs.
    AllowAll,
    /// Permit all Cloud VLAN IP communication **except** direct lateral RDP (`TCP/UDP 3389`), forcing
    /// remote desktop sessions through `#my-home`'s Opt-In RDP Session Broker (`rdp.home.arpa:3389`)
    /// or an explicit `AllowEndpoint` grant.
    AllowAllExceptDirectRdp,
    /// Native Cloud VLAN firewall control blocking **all** guarded home feature ports
    /// ([`GUARDED_HOME_SERVICE_PORTS`]: Object Storage, Relational DB, NFS, RDP, Mail, Buddy Backup)
    /// by default unless the `(protocol, port)` is explicitly opted-in inside `enabled_service_ports`.
    DefaultDenyUnusedServices {
        enabled_service_ports: Vec<(TransportProto, u16)>,
    },
    /// Permit traffic to a specific IPv4/IPv6 CIDR, protocol, and optional inclusive port range.
    AllowEndpoint {
        destination: IpCidr,
        protocol: TransportProto,
        port_range: Option<(u16, u16)>,
    },
}

impl CapabilityRule {
    /// Validate structural invariants of this rule.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::AllowAll
            | Self::AllowAllExceptDirectRdp
            | Self::DefaultDenyUnusedServices { .. } => Ok(()),
            Self::AllowEndpoint {
                destination,
                port_range,
                ..
            } => {
                destination.validate()?;
                if let Some((lo, hi)) = port_range
                    && lo > hi
                {
                    return Err(H2cError::CapabilityDenied(format!(
                        "invalid port range {lo}..={hi}"
                    )));
                }
                Ok(())
            }
        }
    }

    /// Check whether this rule permits `flow`.
    #[must_use]
    pub fn permits(&self, flow: &TrafficFlow) -> bool {
        match self {
            Self::AllowAll => true,
            Self::AllowAllExceptDirectRdp => {
                !(matches!(flow.protocol, TransportProto::Tcp | TransportProto::Udp)
                    && flow.destination_port == Some(RDP_DEFAULT_PORT))
            }
            Self::DefaultDenyUnusedServices {
                enabled_service_ports,
            } => {
                let Some(dport) = flow.destination_port else {
                    return true;
                };
                if !GUARDED_HOME_SERVICE_PORTS.contains(&dport) {
                    return true;
                }
                enabled_service_ports
                    .iter()
                    .any(|(proto, port)| *port == dport && proto.matches(flow.protocol))
            }
            Self::AllowEndpoint {
                destination,
                protocol,
                port_range,
            } => {
                if !destination.contains(flow.destination_ip) {
                    return false;
                }
                if !protocol.matches(flow.protocol) {
                    return false;
                }
                match (port_range, flow.destination_port) {
                    (None, _) => true,
                    (Some((lo, hi)), Some(p)) => p >= *lo && p <= *hi,
                    (Some(_), None) => false,
                }
            }
        }
    }
}

/// Packet flow metadata inspected by the VPN server plugin's Cloud VLAN ACL filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficFlow {
    pub destination_ip: IpAddr,
    pub protocol: TransportProto,
    pub destination_port: Option<u16>,
}

/// Native VPN client credential presented during a standard WireGuard, IPsec IKEv2, or OpenVPN handshake.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VpnPeerIdentity {
    /// Stock WireGuard client identified by its 32-byte Curve25519 static public key.
    WireGuard { public_key: [u8; 32] },
    /// Stock IPsec IKEv2 client identified by its `IDi` string (e.g. RFC 822 email / FQDN / DN)
    /// and optional X.509 client certificate SHA-256 fingerprint.
    IpsecIkev2 {
        identity: String,
        cert_sha256: Option<[u8; 32]>,
    },
    /// Stock OpenVPN client identified by its verified X.509 Common Name and certificate SHA-256 digest.
    OpenVpn {
        common_name: String,
        cert_sha256: [u8; 32],
    },
}

impl VpnPeerIdentity {
    /// Return the VPN server protocol corresponding to this peer identity.
    #[must_use]
    pub fn transport(&self) -> VpnTransport {
        match self {
            Self::WireGuard { .. } => VpnTransport::WireGuard,
            Self::IpsecIkev2 { .. } => VpnTransport::IpsecIkev2,
            Self::OpenVpn { .. } => VpnTransport::OpenVpn,
        }
    }

    /// Compute a canonical 32-byte `BLAKE3` lookup key for $O(1)$ server-plugin peer authentication.
    #[must_use]
    pub fn lookup_key(&self) -> [u8; 32] {
        match self {
            Self::WireGuard { public_key } => domain_hash("H2C-v1-PEER-WG", &[public_key]),
            Self::IpsecIkev2 {
                identity,
                cert_sha256,
            } => {
                let cert_slice = cert_sha256.as_ref().map_or(&[][..], |c| c.as_slice());
                domain_hash(
                    "H2C-v1-PEER-IPSEC",
                    &[identity.trim().as_bytes(), cert_slice],
                )
            }
            Self::OpenVpn {
                common_name,
                cert_sha256,
            } => domain_hash(
                "H2C-v1-PEER-OPENVPN",
                &[common_name.trim().as_bytes(), cert_sha256],
            ),
        }
    }

    /// Validate non-empty identifiers.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::WireGuard { public_key } => {
                if public_key == &[0u8; 32] {
                    return Err(H2cError::Crypto(
                        "WireGuard peer public key cannot be all zeros".to_string(),
                    ));
                }
                Ok(())
            }
            Self::IpsecIkev2 { identity, .. } => {
                if identity.trim().is_empty() {
                    return Err(H2cError::Serialization(
                        "IPsec IKEv2 peer identity cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::OpenVpn { common_name, .. } => {
                if common_name.trim().is_empty() {
                    return Err(H2cError::Serialization(
                        "OpenVPN peer common_name cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Functional role of an authorized peer inside `#my-home`'s Cloud VLAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VlanMemberRole {
    /// The home network gateway / router tunnel, additionally routing one or more home LAN subnets
    /// (e.g. `192.168.1.0/24`) into the Cloud VLAN.
    HomeGateway { lan_cidrs: Vec<IpCidr> },
    /// Standard member device (phone on cellular, traveling laptop, remote workstation, appliance).
    Device,
}

/// Unsigned payload of an authoritative [`CloudVlanDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudVlanDescriptorPayload {
    pub version: u8,
    pub vlan_id: VlanId,
    pub domain: H2cDomain,
    pub root_public_key: HybridRootPublicKey,
    pub ipv4_cidr: Ipv4Cidr,
    pub ipv6_prefix: Ipv6UlaPrefix,
    pub routed_home_cidrs: Vec<IpCidr>,
    pub dns_servers: Vec<IpAddr>,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Authoritative DNS-like account record defining `#my-home`'s Cloud VLAN subnets and root key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudVlanDescriptor {
    pub payload: CloudVlanDescriptorPayload,
    pub signature: HybridRootSignature,
}

/// Parameters for provisioning a [`CloudVlanDescriptor`].
#[derive(Clone, Debug)]
pub struct CloudVlanParams {
    pub domain: H2cDomain,
    pub ipv4_cidr: Option<Ipv4Cidr>,
    pub routed_home_cidrs: Vec<IpCidr>,
    pub dns_servers: Vec<IpAddr>,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

impl CloudVlanDescriptor {
    /// Issue and sign a [`CloudVlanDescriptor`] for `domain` using the account's [`RootIdentity`].
    pub fn issue(root: &RootIdentity, params: CloudVlanParams) -> Result<Self> {
        if params.issued_at_unix >= params.expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: params.issued_at_unix,
                expires_at: params.expires_at_unix,
            });
        }
        for cidr in &params.routed_home_cidrs {
            cidr.validate()?;
        }
        let ipv4_cidr = params
            .ipv4_cidr
            .unwrap_or_else(|| *root.default_ipv4_cidr());
        if ipv4_cidr.prefix_len > 30 {
            return Err(H2cError::InvalidAddress(
                "Cloud VLAN IPv4 subnet must be /30 or larger (typically /24)".to_string(),
            ));
        }

        let payload = CloudVlanDescriptorPayload {
            version: CREDENTIAL_PROTOCOL_VERSION,
            vlan_id: *root.vlan_id(),
            domain: params.domain,
            root_public_key: root.public_key().clone(),
            ipv4_cidr,
            ipv6_prefix: *root.ipv6_prefix(),
            routed_home_cidrs: params.routed_home_cidrs,
            dns_servers: params.dns_servers,
            epoch: params.epoch,
            issued_at_unix: params.issued_at_unix,
            expires_at_unix: params.expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(VLAN_DESCRIPTOR_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Encode to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Decode from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }

    /// Return all CIDRs belonging to this Cloud VLAN (IPv4 VLAN subnet + IPv6 `/48` + routed home LANs).
    #[must_use]
    pub fn all_vlan_cidrs(&self) -> Vec<IpCidr> {
        let mut out = Vec::with_capacity(2 + self.payload.routed_home_cidrs.len());
        out.push(IpCidr::V4(self.payload.ipv4_cidr));
        out.push(self.payload.ipv6_prefix.to_cidr());
        for cidr in &self.payload.routed_home_cidrs {
            if !out.contains(cidr) {
                out.push(*cidr);
            }
        }
        out
    }

    /// Verify the root `Ed448 + SLH-DSA-SHAKE-256f` signature, self-certifying `vlan_id`, and prefixes.
    pub fn verify(&self, min_epoch: u64, now_unix: u64) -> Result<()> {
        if self.payload.version != CREDENTIAL_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(format!(
                "unsupported CloudVlanDescriptor version {}",
                self.payload.version
            )));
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
        if self.payload.epoch < min_epoch {
            return Err(H2cError::RevokedEpoch {
                token_epoch: self.payload.epoch,
                min_accepted_epoch: min_epoch,
            });
        }

        let derived_id = VlanId::from_root_public_key(&self.payload.root_public_key)?;
        if derived_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if self.payload.ipv6_prefix != derived_id.ipv6_ula_prefix() {
            return Err(H2cError::InvalidAddress(
                "CloudVlanDescriptor ipv6_prefix mismatch against VlanId".to_string(),
            ));
        }
        for cidr in &self.payload.routed_home_cidrs {
            cidr.validate()?;
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        self.payload
            .root_public_key
            .verify(VLAN_DESCRIPTOR_SIGNING_CTX, &encoded, &self.signature)
    }
}

/// Parameters for issuing a [`VlanMembershipCert`] to a stock WireGuard, IPsec, or OpenVPN peer.
#[derive(Clone, Debug)]
pub struct MembershipIssueParams {
    pub member_label: String,
    pub peer_identity: VpnPeerIdentity,
    pub role: VlanMemberRole,
    pub assigned_ipv4: Ipv4Addr,
    pub assigned_ipv6: Ipv6Addr,
    pub capabilities: Vec<CapabilityRule>,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Unsigned payload of a [`VlanMembershipCert`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanMembershipPayload {
    pub version: u8,
    pub cert_id: [u8; 16],
    pub vlan_id: VlanId,
    pub domain: H2cDomain,
    pub member_label: String,
    pub peer_identity: VpnPeerIdentity,
    pub role: VlanMemberRole,
    pub assigned_ipv4: Ipv4Addr,
    pub assigned_ipv6: Ipv6Addr,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub capabilities: Vec<CapabilityRule>,
}

/// Root-signed certificate authorizing an unmodified WireGuard, IPsec, or OpenVPN client
/// to join `#my-home`'s Cloud VLAN with static dual-stack IPs and capability ACLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanMembershipCert {
    pub payload: VlanMembershipPayload,
    pub signature: HybridRootSignature,
}

impl VlanMembershipCert {
    /// Mint and sign a [`VlanMembershipCert`] verified against the parent [`CloudVlanDescriptor`].
    pub fn issue(
        root: &RootIdentity,
        vlan: &CloudVlanDescriptor,
        params: MembershipIssueParams,
    ) -> Result<Self> {
        if root.vlan_id() != &vlan.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if params.issued_at_unix >= params.expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: params.issued_at_unix,
                expires_at: params.expires_at_unix,
            });
        }
        if params.capabilities.is_empty() {
            return Err(H2cError::CapabilityDenied(
                "VlanMembershipCert must contain at least one CapabilityRule".to_string(),
            ));
        }
        params.peer_identity.validate()?;
        for rule in &params.capabilities {
            rule.validate()?;
        }
        if let VlanMemberRole::HomeGateway { lan_cidrs } = &params.role {
            for cidr in lan_cidrs {
                cidr.validate()?;
            }
        }
        if !vlan.payload.ipv4_cidr.contains(&params.assigned_ipv4) {
            return Err(H2cError::InvalidAddress(format!(
                "assigned_ipv4 {} is outside Cloud VLAN subnet {}",
                params.assigned_ipv4, vlan.payload.ipv4_cidr
            )));
        }
        if !vlan.payload.ipv6_prefix.contains(&params.assigned_ipv6) {
            return Err(H2cError::InvalidAddress(format!(
                "assigned_ipv6 {} is outside Cloud VLAN prefix {}",
                params.assigned_ipv6, vlan.payload.ipv6_prefix
            )));
        }

        let payload = VlanMembershipPayload {
            version: CREDENTIAL_PROTOCOL_VERSION,
            cert_id: random_array::<16>()?,
            vlan_id: *root.vlan_id(),
            domain: vlan.payload.domain.clone(),
            member_label: params.member_label,
            peer_identity: params.peer_identity,
            role: params.role,
            assigned_ipv4: params.assigned_ipv4,
            assigned_ipv6: params.assigned_ipv6,
            epoch: params.epoch,
            issued_at_unix: params.issued_at_unix,
            expires_at_unix: params.expires_at_unix,
            capabilities: params.capabilities,
        };

        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(MEMBERSHIP_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Return all IP prefixes routed *to* this member when it is connected to a VPN POP
    /// (`/32` IPv4 + `/128` IPv6, plus any `lan_cidrs` if this peer is the `HomeGateway`).
    #[must_use]
    pub fn advertised_member_prefixes(&self) -> Vec<IpCidr> {
        let mut prefixes = vec![
            IpCidr::host_v4(self.payload.assigned_ipv4),
            IpCidr::host_v6(self.payload.assigned_ipv6),
        ];
        if let VlanMemberRole::HomeGateway { lan_cidrs } = &self.payload.role {
            for cidr in lan_cidrs {
                if !prefixes.contains(cidr) {
                    prefixes.push(*cidr);
                }
            }
        }
        prefixes
    }

    /// Encode to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Decode from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }

    /// Cryptographically verify the membership certificate against `#my-home`'s `root_pk`.
    pub fn verify(
        &self,
        root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<()> {
        if self.payload.version != CREDENTIAL_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(format!(
                "unsupported VlanMembershipCert version {}",
                self.payload.version
            )));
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
        if self.payload.epoch < min_epoch {
            return Err(H2cError::RevokedEpoch {
                token_epoch: self.payload.epoch,
                min_accepted_epoch: min_epoch,
            });
        }
        if self.payload.capabilities.is_empty() {
            return Err(H2cError::CapabilityDenied(
                "membership cert has empty capability set".to_string(),
            ));
        }
        self.payload.peer_identity.validate()?;
        for rule in &self.payload.capabilities {
            rule.validate()?;
        }

        let expected_vlan_id = VlanId::from_root_public_key(root_pk)?;
        if self.payload.vlan_id != expected_vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if !expected_vlan_id
            .ipv6_ula_prefix()
            .contains(&self.payload.assigned_ipv6)
        {
            return Err(H2cError::InvalidAddress(format!(
                "assigned_ipv6 {} is outside Cloud VLAN /48",
                self.payload.assigned_ipv6
            )));
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        root_pk.verify(MEMBERSHIP_SIGNING_CTX, &encoded, &self.signature)
    }

    /// Evaluate this member's outbound Cloud VLAN firewall capability rules against `flow`.
    pub fn authorize_flow(&self, flow: &TrafficFlow) -> Result<()> {
        if self
            .payload
            .capabilities
            .iter()
            .any(|rule| rule.permits(flow))
        {
            Ok(())
        } else {
            Err(H2cError::CapabilityDenied(format!(
                "member `{}` denied flow to {:?} {:?}:{:?}",
                self.payload.member_label,
                flow.protocol,
                flow.destination_ip,
                flow.destination_port
            )))
        }
    }
}
