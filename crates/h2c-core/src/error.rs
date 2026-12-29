//! Typed protocol and cryptographic errors for `h2c-core`.

use thiserror::Error;

/// Result alias for `h2c-core` operations.
pub type Result<T> = std::result::Result<T, H2cError>;

/// Errors produced by H2C cryptography, Cloud VLAN addressing, peer memberships, route announcements, and POP trunks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum H2cError {
    #[error("CSPRNG failure: {0}")]
    Rng(String),

    #[error("cryptographic failure: {0}")]
    Crypto(String),

    #[error("hybrid signature verification failed ({0})")]
    SignatureVerificationFailed(&'static str),

    #[error("non-contributory or low-order X448 Diffie-Hellman point rejected")]
    NonContributoryKeyExchange,

    #[error("AEAD authentication/decryption failed")]
    AeadDecryptionFailed,

    #[error("CBOR serialization error: {0}")]
    Serialization(String),

    #[error("invalid H2C domain `{0}`")]
    InvalidDomain(String),

    #[error("invalid Cloud VLAN IP address or CIDR prefix: {0}")]
    InvalidAddress(String),

    #[error("invalid validity window: issued_at ({issued_at}) >= expires_at ({expires_at})")]
    InvalidTimeWindow { issued_at: u64, expires_at: u64 },

    #[error("artifact expired at {expires_at} (current time {now})")]
    Expired { now: u64, expires_at: u64 },

    #[error("artifact not valid until {not_before} (current time {now})")]
    NotYetValid { now: u64, not_before: u64 },

    #[error("revoked epoch: artifact epoch {token_epoch} < minimum accepted epoch {min_accepted_epoch}")]
    RevokedEpoch {
        token_epoch: u64,
        min_accepted_epoch: u64,
    },

    #[error("VlanId mismatch against account root public key or target Cloud VLAN")]
    VlanIdMismatch,

    #[error("key binding mismatch: {0}")]
    KeyBindingMismatch(&'static str),

    #[error("stale POP route sequence {received} (last accepted {last_seen})")]
    StaleRouteSequence { received: u64, last_seen: u64 },

    #[error("POP route announcement must specify a valid inter-POP trunk endpoint")]
    MissingTrunkEndpoint,

    #[error("trunk packet replay or out-of-window sequence number {0} rejected")]
    ReplayDetected(u64),

    #[error("POP trunk handshake protocol violation: {0}")]
    HandshakeError(&'static str),

    #[error("Cloud VLAN capability ACL denied traffic: {0}")]
    CapabilityDenied(String),
}
