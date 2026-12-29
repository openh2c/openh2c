//! Protocol-specific VPN server plugins sharing a single [`crate::engine::CloudVlanPopEngine`].

pub mod ipsec;
pub mod openvpn;
pub mod wireguard;

pub use ipsec::{IpsecChildSaConfig, IpsecStrongSwanPlugin};
pub use openvpn::{OpenVpnConnectConfig, OpenVpnServerPlugin};
pub use wireguard::{WireGuardServerDirective, WireGuardServerPlugin};
