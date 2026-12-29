//! Errors produced by the H2C multi-VPN server plugin engine.

use h2c_advd::AdvdError;
use h2c_core::H2cError;
use thiserror::Error;

/// Result alias for H2C server plugin operations.
pub type Result<T> = std::result::Result<T, PluginError>;

/// Errors returned during stock VPN peer authentication, Cloud VLAN switching, and POP trunking.
#[derive(Debug, Error)]
pub enum PluginError {
    #[error("H2C core error: {0}")]
    Core(#[from] H2cError),

    #[error("advertisement server error: {0}")]
    Advd(#[from] AdvdError),

    #[error("malformed IP packet: {0}")]
    MalformedPacket(&'static str),

    #[error("unauthorized VPN peer `{0}`")]
    UnauthorizedPeer(String),

    #[error("source IP spoofing rejected: peer `{member}` sent packet from {source_ip}")]
    SourceAddressSpoofed { member: String, source_ip: String },

    #[error("missing POP OperationalDelegation for Cloud VLAN {0}")]
    MissingPopDelegation(String),

    #[error("no Cloud VLAN route found for destination IP {0}")]
    NoRouteToDestination(String),

    #[error("POP-to-POP trunk transport failure: {0}")]
    TrunkIo(String),

    #[error("I/O error: {0}")]
    Io(String),
}
