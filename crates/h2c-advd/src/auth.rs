//! Server-to-Server Provider & POP Control-Plane Authentication (`X-H2C-Provider-Token`).
//!
//! Because end-user VPN clients never connect directly to `h2c-advd`, only VPN Server POP plugins
//! (`h2c-popd`, `libh2c_openvpn_plugin.so`), the provider provisioning tool (`h2c-admin`), and
//! peering `h2c-advd` servers communicate with `h2c-advd`. [`ProviderAuthPolicy`] optionally
//! enforces keyed-`BLAKE3` HMAC tokens on control-plane requests.

use h2c_core::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::{keyed_prf, random_array},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AdvdError, Result};

/// HTTP header carrying a hex-encoded CBOR [`ProviderAuthToken`].
pub const PROVIDER_TOKEN_HEADER: &str = "x-h2c-provider-token";

const PROVIDER_TOKEN_VERSION: u8 = 1;
const PROVIDER_TOKEN_MAC_LABEL: &str = "H2C-v1-PROVIDER-CONTROL-TOKEN";

/// Policy controlling whether `h2c-advd` control-plane endpoints require an `X-H2C-Provider-Token`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum ProviderAuthPolicy {
    /// Open control plane (suitable for private management networks, isolated VRFs, or local testing).
    Open,
    /// Require a valid [`ProviderAuthToken`] MAC'd under `shared_secret`.
    RequireToken { shared_secret: [u8; 32] },
}

impl ProviderAuthPolicy {
    /// Return `true` if a provider token is required.
    #[must_use]
    pub fn requires_token(&self) -> bool {
        matches!(self, Self::RequireToken { .. })
    }

    /// Validate an optional `X-H2C-Provider-Token` header value against this policy at `now_unix`.
    pub fn verify_header(&self, header_val: Option<&str>, now_unix: u64) -> Result<()> {
        match self {
            Self::Open => Ok(()),
            Self::RequireToken { shared_secret } => {
                let raw = header_val.ok_or_else(|| {
                    AdvdError::Unauthorized(format!("missing `{PROVIDER_TOKEN_HEADER}` header"))
                })?;
                let token = ProviderAuthToken::from_header_value(raw)?;
                token.verify(shared_secret, now_unix)
            }
        }
    }
}

/// Authenticated payload inside a [`ProviderAuthToken`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthTokenPayload {
    pub version: u8,
    pub caller_id: String,
    pub nonce: [u8; 16],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Keyed-`BLAKE3` control-plane token authenticating POP servers and `h2c-admin` to `h2c-advd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthToken {
    pub payload: ProviderAuthTokenPayload,
    pub mac: [u8; 32],
}

impl ProviderAuthToken {
    /// Mint a short-lived [`ProviderAuthToken`].
    pub fn issue(
        shared_secret: &[u8; 32],
        caller_id: impl Into<String>,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(AdvdError::BadRequest(
                "ProviderAuthToken issued_at_unix must be < expires_at_unix".to_string(),
            ));
        }
        let payload = ProviderAuthTokenPayload {
            version: PROVIDER_TOKEN_VERSION,
            caller_id: caller_id.into(),
            nonce: random_array::<16>()?,
            issued_at_unix,
            expires_at_unix,
        };
        let payload_bytes = to_canonical_cbor(&payload)?;
        let mac = keyed_prf(shared_secret, PROVIDER_TOKEN_MAC_LABEL, &[&payload_bytes]);
        Ok(Self { payload, mac })
    }

    /// Verify token MAC and validity window in constant time.
    pub fn verify(&self, shared_secret: &[u8; 32], now_unix: u64) -> Result<()> {
        if self.payload.version != PROVIDER_TOKEN_VERSION {
            return Err(AdvdError::Unauthorized(
                "unsupported provider token version".to_string(),
            ));
        }
        if now_unix < self.payload.issued_at_unix.saturating_sub(30) {
            return Err(AdvdError::Unauthorized("provider token not yet valid".to_string()));
        }
        if now_unix >= self.payload.expires_at_unix {
            return Err(AdvdError::Unauthorized("provider token expired".to_string()));
        }
        let payload_bytes = to_canonical_cbor(&payload_clone(&self.payload))?;
        let expected_mac = keyed_prf(shared_secret, PROVIDER_TOKEN_MAC_LABEL, &[&payload_bytes]);
        if !bool::from(self.mac.ct_eq(&expected_mac)) {
            return Err(AdvdError::Unauthorized("provider token MAC mismatch".to_string()));
        }
        Ok(())
    }

    /// Encode this token into a lowercase hex HTTP header value.
    pub fn to_header_value(&self) -> Result<String> {
        let bytes = to_canonical_cbor(self)?;
        Ok(hex::encode(bytes))
    }

    /// Parse a [`ProviderAuthToken`] from its hex HTTP header value.
    pub fn from_header_value(raw: &str) -> Result<Self> {
        let bytes = hex::decode(raw.trim())
            .map_err(|e| AdvdError::Unauthorized(format!("invalid token hex: {e}")))?;
        from_cbor_bytes(&bytes)
            .map_err(|e| AdvdError::Unauthorized(format!("malformed token CBOR: {e}")))
    }
}

fn payload_clone(p: &ProviderAuthTokenPayload) -> ProviderAuthTokenPayload {
    p.clone()
}
