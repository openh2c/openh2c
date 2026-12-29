//! H2C `#domain` naming, self-certifying `VlanId` derivation, dual-stack `IpCidr` addressing,
//! and deterministic IPv6 `/48` ULA + RFC 1918 IPv4 `/24` Cloud VLAN subnet allocation.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{
    cbor::to_canonical_cbor,
    crypto::{HybridRootPublicKey, hash::domain_hash},
    error::{H2cError, Result},
};

/// Maximum length of the label portion of an H2C domain (after `#`).
pub const MAX_DOMAIN_LABEL_LEN: usize = 63;

/// Subnet ID (`0x0000`) inside a Cloud VLAN's `/48` ULA prefix for the home gateway (`::1`) and LAN.
pub const SUBNET_HOME_GATEWAY: u16 = 0x0000;

/// Subnet ID (`0x0001`) inside a Cloud VLAN's `/48` ULA prefix for Cloud VLAN member devices.
pub const SUBNET_VLAN_DEVICES: u16 = 0x0001;

/// Validated H2C account domain name (always prefixed with `#`, e.g. `#my-home`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct H2cDomain(String);

impl H2cDomain {
    /// Validate and construct a canonical lowercase [`H2cDomain`] (e.g., `#my-home`).
    pub fn new(raw: impl AsRef<str>) -> Result<Self> {
        let s = raw.as_ref();
        let Some(label) = s.strip_prefix('#') else {
            return Err(H2cError::InvalidDomain(format!(
                "{s} (must start with '#')"
            )));
        };
        if label.is_empty() || label.len() > MAX_DOMAIN_LABEL_LEN {
            return Err(H2cError::InvalidDomain(format!(
                "{s} (label must be 1..={MAX_DOMAIN_LABEL_LEN} chars)"
            )));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(H2cError::InvalidDomain(format!(
                "{s} (label cannot start or end with '-')"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(H2cError::InvalidDomain(format!(
                "{s} (only lowercase ASCII [a-z0-9-] allowed)"
            )));
        }
        Ok(Self(s.to_string()))
    }

    /// Trim whitespace and normalize uppercase ASCII letters before validating.
    pub fn parse_normalized(raw: impl AsRef<str>) -> Result<Self> {
        let normalized = raw.as_ref().trim().to_ascii_lowercase();
        Self::new(normalized)
    }

    /// Return the full `#`-prefixed domain string (e.g. `#my-home`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the bare label without the leading `#` (e.g. `my-home`).
    #[must_use]
    pub fn label(&self) -> &str {
        &self.0[1..]
    }
}

impl AsRef<str> for H2cDomain {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for H2cDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for H2cDomain {
    type Err = H2cError;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for H2cDomain {
    type Error = H2cError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<H2cDomain> for String {
    fn from(d: H2cDomain) -> Self {
        d.0
    }
}

/// Self-certifying 256-bit cryptographic Cloud VLAN Identifier derived from `#my-home`'s [`HybridRootPublicKey`].
#[derive(Clone, Copy, Debug, Hash, Serialize, Deserialize)]
pub struct VlanId(pub [u8; 32]);

impl VlanId {
    /// Deterministically derive the [`VlanId`] for a validated [`HybridRootPublicKey`].
    pub fn from_root_public_key(root_pk: &HybridRootPublicKey) -> Result<Self> {
        root_pk.validate()?;
        let canonical_pk = to_canonical_cbor(root_pk)?;
        Ok(Self(domain_hash("H2C-v1-VLAN-ID", &[&canonical_pk])))
    }

    /// Borrow the raw 32-byte identifier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the deterministic IPv6 `/48` Unique Local Address (ULA) prefix for this Cloud VLAN.
    #[must_use]
    pub fn ipv6_ula_prefix(&self) -> Ipv6UlaPrefix {
        Ipv6UlaPrefix::from_vlan_id(self)
    }

    /// Derive a deterministic default private IPv4 `/24` Cloud VLAN subnet (`10.<64..254>.<0..255>.0/24`),
    /// avoiding common residential `10.0.0.0/16` LAN collisions.
    #[must_use]
    pub fn default_ipv4_vlan_cidr(&self) -> Ipv4Cidr {
        let digest = domain_hash("H2C-v1-IPV4-VLAN24", &[&self.0]);
        let second_octet = 64 + (digest[0] % 191);
        let third_octet = digest[1];
        Ipv4Cidr {
            addr: Ipv4Addr::new(10, second_octet, third_octet, 0),
            prefix_len: 24,
        }
    }
}

impl PartialEq for VlanId {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for VlanId {}

impl fmt::Display for VlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl FromStr for VlanId {
    type Err = H2cError;

    fn from_str(s: &str) -> Result<Self> {
        let decoded = hex::decode(s)
            .map_err(|e| H2cError::InvalidAddress(format!("invalid VlanId hex: {e}")))?;
        let arr: [u8; 32] = decoded.try_into().map_err(|_| {
            H2cError::InvalidAddress("VlanId must be 32 bytes (64 hex chars)".to_string())
        })?;
        Ok(Self(arr))
    }
}

/// IPv4 CIDR block (`addr/prefix_len`, `prefix_len <= 32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Construct a validated IPv4 CIDR (`prefix_len <= 32`), normalizing host bits to zero.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 32 {
            return Err(H2cError::InvalidAddress(format!(
                "IPv4 CIDR prefix_len {prefix_len} exceeds 32"
            )));
        }
        let mask = Self::mask_u32(prefix_len);
        let net = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            addr: net,
            prefix_len,
        })
    }

    /// Construct a `/32` single-host IPv4 CIDR.
    #[must_use]
    pub fn host(addr: Ipv4Addr) -> Self {
        Self {
            addr,
            prefix_len: 32,
        }
    }

    /// Return the dotted-quad subnet mask (e.g., `255.255.255.0` for `/24`).
    #[must_use]
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(Self::mask_u32(self.prefix_len))
    }

    /// Allocate the `host_index`-th host IP inside a subnet (e.g. `1` -> `.1` gateway, `10` -> `.10`).
    pub fn host_addr(&self, host_index: u32) -> Result<Ipv4Addr> {
        if self.prefix_len >= 31 {
            return Err(H2cError::InvalidAddress(
                "cannot index hosts inside /31 or /32 subnet".to_string(),
            ));
        }
        let max_host = (1u32 << (32 - u32::from(self.prefix_len))) - 2;
        if host_index == 0 || host_index > max_host {
            return Err(H2cError::InvalidAddress(format!(
                "host_index {host_index} out of usable range 1..={max_host} for {self}"
            )));
        }
        Ok(Ipv4Addr::from(u32::from(self.addr) | host_index))
    }

    /// Test whether `candidate` falls inside this IPv4 CIDR.
    #[must_use]
    pub fn contains(&self, candidate: &Ipv4Addr) -> bool {
        let mask = Self::mask_u32(self.prefix_len);
        (u32::from(self.addr) & mask) == (u32::from(*candidate) & mask)
    }

    fn mask_u32(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix_len))
        }
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = H2cError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| H2cError::InvalidAddress(format!("missing '/' in IPv4 CIDR `{s}`")))?;
        let addr: Ipv4Addr = addr_str
            .parse()
            .map_err(|e| H2cError::InvalidAddress(format!("invalid IPv4 `{s}`: {e}")))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| H2cError::InvalidAddress(format!("invalid prefix length in `{s}`")))?;
        Self::new(addr, prefix_len)
    }
}

/// IPv6 CIDR block (`addr/prefix_len`, `prefix_len <= 128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    /// Construct a validated IPv6 CIDR (`prefix_len <= 128`), normalizing host bits to zero.
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 128 {
            return Err(H2cError::InvalidAddress(format!(
                "IPv6 CIDR prefix_len {prefix_len} exceeds 128"
            )));
        }
        let mask = Self::mask_u128(prefix_len);
        let net = Ipv6Addr::from(u128::from_be_bytes(addr.octets()) & mask);
        Ok(Self {
            addr: net,
            prefix_len,
        })
    }

    /// Construct a `/128` single-host IPv6 CIDR.
    #[must_use]
    pub fn host(addr: Ipv6Addr) -> Self {
        Self {
            addr,
            prefix_len: 128,
        }
    }

    /// Test whether `candidate` falls inside this IPv6 CIDR.
    #[must_use]
    pub fn contains(&self, candidate: &Ipv6Addr) -> bool {
        let mask = Self::mask_u128(self.prefix_len);
        (u128::from_be_bytes(self.addr.octets()) & mask)
            == (u128::from_be_bytes(candidate.octets()) & mask)
    }

    fn mask_u128(prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix_len))
        }
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// Dual-stack IPv4 or IPv6 CIDR prefix routed inside an H2C Cloud VLAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    /// Construct a validated IPv4 CIDR.
    pub fn v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        Ok(Self::V4(Ipv4Cidr::new(addr, prefix_len)?))
    }

    /// Construct a validated IPv6 CIDR.
    pub fn v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self> {
        Ok(Self::V6(Ipv6Cidr::new(addr, prefix_len)?))
    }

    /// Single-host `/32` IPv4 CIDR.
    #[must_use]
    pub fn host_v4(addr: Ipv4Addr) -> Self {
        Self::V4(Ipv4Cidr::host(addr))
    }

    /// Single-host `/128` IPv6 CIDR.
    #[must_use]
    pub fn host_v6(addr: Ipv6Addr) -> Self {
        Self::V6(Ipv6Cidr::host(addr))
    }

    /// Return the prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6) for longest-prefix matching.
    #[must_use]
    pub fn prefix_len(&self) -> u8 {
        match self {
            Self::V4(c) => c.prefix_len,
            Self::V6(c) => c.prefix_len,
        }
    }

    /// Test whether `ip` matches this CIDR block.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(v4)) => c.contains(&v4),
            (Self::V6(c), IpAddr::V6(v6)) => c.contains(&v6),
            _ => false,
        }
    }

    /// Validate CIDR prefix bounds.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::V4(c) if c.prefix_len > 32 => Err(H2cError::InvalidAddress(
                "IPv4 prefix_len > 32".to_string(),
            )),
            Self::V6(c) if c.prefix_len > 128 => Err(H2cError::InvalidAddress(
                "IPv6 prefix_len > 128".to_string(),
            )),
            _ => Ok(()),
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(c) => c.fmt(f),
            Self::V6(c) => c.fmt(f),
        }
    }
}

impl FromStr for IpCidr {
    type Err = H2cError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| H2cError::InvalidAddress(format!("missing '/' in CIDR `{s}`")))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| H2cError::InvalidAddress(format!("invalid prefix length in `{s}`")))?;
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|e| H2cError::InvalidAddress(format!("invalid IP in `{s}`: {e}")))?;
        match ip {
            IpAddr::V4(v4) => Self::v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::v6(v6, prefix_len),
        }
    }
}

/// Deterministic IPv6 `/48` Unique Local Address (ULA, RFC 4193 `fd00::/8`) prefix
/// cryptographically bound to a Cloud VLAN's [`VlanId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv6UlaPrefix([u8; 6]);

impl Ipv6UlaPrefix {
    /// Deterministically derive the `/48` ULA prefix (`fdxx:xxxx:xxxx::/48`) from a [`VlanId`].
    #[must_use]
    pub fn from_vlan_id(vlan_id: &VlanId) -> Self {
        let digest = domain_hash("H2C-v1-IPV6-ULA48", &[vlan_id.as_bytes()]);
        let mut prefix = [0u8; 6];
        prefix[0] = 0xfd;
        prefix[1..6].copy_from_slice(&digest[0..5]);
        Self(prefix)
    }

    /// Construct from 6 raw prefix octets, requiring the RFC 4193 locally-assigned `0xfd` marker.
    pub fn from_bytes(bytes: [u8; 6]) -> Result<Self> {
        if bytes[0] != 0xfd {
            return Err(H2cError::InvalidAddress(format!(
                "H2C ULA /48 prefix must start with 0xfd (got {:#04x})",
                bytes[0]
            )));
        }
        Ok(Self(bytes))
    }

    /// Return the 6 octets (48 bits) of this ULA prefix.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Convert to an [`IpCidr`] (`/48`).
    #[must_use]
    pub fn to_cidr(&self) -> IpCidr {
        IpCidr::V6(Ipv6Cidr {
            addr: self.network_addr(),
            prefix_len: 48,
        })
    }

    /// Base `/48` network address (`fdxx:xxxx:xxxx::`).
    #[must_use]
    pub fn network_addr(&self) -> Ipv6Addr {
        self.build_addr(0, 0)
    }

    /// Canonical Cloud VLAN IPv6 address of the Home Gateway (`fdxx:xxxx:xxxx:0000::1`).
    #[must_use]
    pub fn gateway_addr(&self) -> Ipv6Addr {
        self.build_addr(SUBNET_HOME_GATEWAY, 1)
    }

    /// Deterministically allocate a member device address in the Cloud VLAN device `/64` (`0x0001`).
    pub fn device_addr(&self, host_id: u64) -> Result<Ipv6Addr> {
        if host_id == 0 {
            return Err(H2cError::InvalidAddress(
                "Cloud VLAN device host_id cannot be 0 (subnet-router anycast)".to_string(),
            ));
        }
        Ok(self.build_addr(SUBNET_VLAN_DEVICES, host_id))
    }

    /// Return `true` if `ip` falls anywhere inside this `/48` Cloud VLAN prefix.
    #[must_use]
    pub fn contains(&self, ip: &Ipv6Addr) -> bool {
        ip.octets()[0..6] == self.0
    }

    fn build_addr(&self, subnet_id: u16, interface_id: u64) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[0..6].copy_from_slice(&self.0);
        octets[6..8].copy_from_slice(&subnet_id.to_be_bytes());
        octets[8..16].copy_from_slice(&interface_id.to_be_bytes());
        Ipv6Addr::from(octets)
    }
}

impl fmt::Display for Ipv6UlaPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/48", self.network_addr())
    }
}
