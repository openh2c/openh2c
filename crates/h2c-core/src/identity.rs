//! H2C Server-Side Cryptographic Identity Hierarchy & Key Serialization:
//! - [`RootIdentity`]: Domain / Account Root Authority (`Ed448 + SLH-DSA-SHAKE-256f`) provisioned
//!   by the VPN provider for `#my-home` (defining its `VlanId`).
//! - [`PopOperationalIdentity`]: Online VPN Server POP operational keys (`Ed448 + ML-DSA-87` &
//!   `X448 + ML-KEM-1024`) used by WireGuard, IPsec, and OpenVPN server plugins to sign route
//!   advertisements and establish post-quantum POP-to-POP Cloud VLAN trunks.
//! - [`OperationalDelegation`]: Root-signed certificate authorizing a specific VPN POP (`pop_id`)
//!   to advertise Cloud VLAN routes and terminate inter-POP trunks for `#my-home`.

use serde::{Deserialize, Serialize};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        HybridKemKeypair, HybridKemPublicKey, HybridOpKeypair, HybridOpPublicKey,
        HybridRootKeypair, HybridRootPublicKey, HybridRootSignature,
    },
    error::{H2cError, Result},
    naming::{Ipv4Cidr, Ipv6UlaPrefix, VlanId},
    recovery::{RecoveryMnemonic, ShamirRecoveryShare, combine_secret_shamir, split_secret_shamir},
};

/// Domain-separation context for [`OperationalDelegation`] root signatures.
pub const DELEGATION_SIGNING_CTX: &[u8] = b"H2C-v1-DELEGATION";

/// Protocol version for [`OperationalDelegationPayload`].
pub const IDENTITY_PROTOCOL_VERSION: u8 = 1;

/// Account / `#domain` Root Authority (`Ed448 + SLH-DSA-SHAKE-256f`) owning a Cloud VLAN at the VPN provider.
pub struct RootIdentity {
    keypair: HybridRootKeypair,
    vlan_id: VlanId,
    ipv6_prefix: Ipv6UlaPrefix,
    default_ipv4_cidr: Ipv4Cidr,
}

impl RootIdentity {
    /// Generate a new H2C Root Identity and derive its permanent `VlanId`,
    /// IPv6 `/48` ULA prefix, and default RFC 1918 IPv4 `/24` Cloud VLAN subnet.
    pub fn generate() -> Result<Self> {
        let keypair = HybridRootKeypair::generate()?;
        Self::from_keypair(keypair)
    }

    /// Deterministically derive a [`RootIdentity`] from a 256-bit master recovery seed.
    pub fn from_master_seed(seed: &[u8; 32]) -> Result<Self> {
        let keypair = HybridRootKeypair::from_master_seed(seed)?;
        Self::from_keypair(keypair)
    }

    /// Generate a new [`RootIdentity`] paired with a 24-word human-writable [`RecoveryMnemonic`].
    pub fn generate_with_mnemonic() -> Result<(Self, RecoveryMnemonic)> {
        let (mnemonic, mut seed) = RecoveryMnemonic::generate()?;
        let res = Self::from_master_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Ok((res?, mnemonic))
    }

    /// Deterministically recover a [`RootIdentity`] from a 24-word [`RecoveryMnemonic`] phrase.
    pub fn from_mnemonic_phrase(phrase: &str) -> Result<Self> {
        let mut seed = RecoveryMnemonic::parse_phrase(phrase)?;
        let res = Self::from_master_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        res
    }

    /// Split this [`RootIdentity`]'s private key into `total_shares` `K-of-N` Shamir recovery shares
    /// requiring `threshold` shares to reconstruct (`works on any existing RootIdentity!`).
    pub fn split_shamir(
        &self,
        threshold: u8,
        total_shares: u8,
        label: impl Into<String>,
    ) -> Result<Vec<ShamirRecoveryShare>> {
        let mut secret_cbor = self.to_secret_cbor()?;
        let res = split_secret_shamir(&secret_cbor, threshold, total_shares, label);
        zeroize::Zeroize::zeroize(&mut secret_cbor);
        res
    }

    /// Reconstruct a [`RootIdentity`] from at least `threshold` [`ShamirRecoveryShare`]s.
    pub fn recover_from_shamir(shares: &[ShamirRecoveryShare]) -> Result<Self> {
        let mut secret_cbor = combine_secret_shamir(shares)?;
        let res = Self::from_secret_cbor(&secret_cbor);
        zeroize::Zeroize::zeroize(&mut secret_cbor);
        res
    }

    /// Reconstruct a [`RootIdentity`] from a loaded [`HybridRootKeypair`].
    pub fn from_keypair(keypair: HybridRootKeypair) -> Result<Self> {
        let vlan_id = VlanId::from_root_public_key(keypair.public_key())?;
        let ipv6_prefix = vlan_id.ipv6_ula_prefix();
        let default_ipv4_cidr = vlan_id.default_ipv4_vlan_cidr();
        Ok(Self {
            keypair,
            vlan_id,
            ipv6_prefix,
            default_ipv4_cidr,
        })
    }

    /// Serialize this root private keypair to CBOR bytes for secure provider key storage.
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        self.keypair.to_secret_cbor()
    }

    /// Load a [`RootIdentity`] from secret CBOR bytes produced by [`Self::to_secret_cbor`].
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        let kp = HybridRootKeypair::from_secret_cbor(bytes)?;
        Self::from_keypair(kp)
    }

    /// Borrow the hybrid root public key (`Ed448 + SLH-DSA-SHAKE-256f`).
    #[must_use]
    pub fn public_key(&self) -> &HybridRootPublicKey {
        self.keypair.public_key()
    }

    /// Borrow the self-certifying 256-bit Cloud `VlanId`.
    #[must_use]
    pub fn vlan_id(&self) -> &VlanId {
        &self.vlan_id
    }

    /// Borrow the deterministic IPv6 `/48` ULA Cloud VLAN prefix.
    #[must_use]
    pub fn ipv6_prefix(&self) -> &Ipv6UlaPrefix {
        &self.ipv6_prefix
    }

    /// Borrow the deterministic default IPv4 `/24` Cloud VLAN subnet.
    #[must_use]
    pub fn default_ipv4_cidr(&self) -> &Ipv4Cidr {
        &self.default_ipv4_cidr
    }

    /// Sign an arbitrary domain-separated payload using the root keypair.
    pub fn sign_root(&self, domain_ctx: &[u8], payload: &[u8]) -> Result<HybridRootSignature> {
        self.keypair.sign(domain_ctx, payload)
    }

    /// Authorize a VPN Server POP (`pop`) to advertise Cloud VLAN member routes and terminate
    /// inter-POP PQ trunks for this `#domain` during `[issued_at_unix, expires_at_unix)`.
    pub fn delegate_pop(
        &self,
        pop: &PopOperationalIdentity,
        epoch: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<OperationalDelegation> {
        self.delegate_pop_public_keys(
            pop.pop_id().to_string(),
            pop.signing_public_key().clone(),
            pop.kem_public_key().clone(),
            epoch,
            issued_at_unix,
            expires_at_unix,
        )
    }

    /// Authorize explicit VPN Server POP operational public keys for `pop_id`.
    pub fn delegate_pop_public_keys(
        &self,
        pop_id: String,
        pop_signing_pk: HybridOpPublicKey,
        pop_kem_pk: HybridKemPublicKey,
        epoch: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<OperationalDelegation> {
        if pop_id.trim().is_empty() {
            return Err(H2cError::Serialization(
                "OperationalDelegation pop_id cannot be empty".to_string(),
            ));
        }
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        pop_signing_pk.validate()?;
        pop_kem_pk.validate()?;

        let payload = OperationalDelegationPayload {
            version: IDENTITY_PROTOCOL_VERSION,
            vlan_id: self.vlan_id,
            pop_id,
            root_public_key: self.public_key().clone(),
            pop_signing_pk,
            pop_kem_pk,
            epoch,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = self.sign_root(DELEGATION_SIGNING_CTX, &encoded)?;
        Ok(OperationalDelegation { payload, signature })
    }
}

/// Public bundle exported by a VPN POP so `h2c-admin` can issue an [`OperationalDelegation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopPublicBundle {
    pub pop_id: String,
    pub signing_pk: HybridOpPublicKey,
    pub kem_pk: HybridKemPublicKey,
}

#[derive(Serialize, Deserialize)]
struct SerializedPopSecret {
    pop_id: String,
    #[serde(with = "serde_bytes")]
    signing_secret_cbor: Vec<u8>,
    #[serde(with = "serde_bytes")]
    kem_secret_cbor: Vec<u8>,
}

/// Online operational identity of a VPN Server POP running `h2c-popd`, holding fast
/// lattice+classical signing (`Ed448 + ML-DSA-87`) and trunk KEM (`X448 + ML-KEM-1024`) keys.
pub struct PopOperationalIdentity {
    pop_id: String,
    signing: HybridOpKeypair,
    kem: HybridKemKeypair,
}

impl PopOperationalIdentity {
    /// Generate a fresh VPN Server POP operational identity for `pop_id` (e.g. `"as64512.pop-chi1"`).
    pub fn generate(pop_id: impl Into<String>) -> Result<Self> {
        let pop_id = pop_id.into();
        if pop_id.trim().is_empty() {
            return Err(H2cError::Serialization("pop_id cannot be empty".to_string()));
        }
        Ok(Self {
            pop_id,
            signing: HybridOpKeypair::generate()?,
            kem: HybridKemKeypair::generate()?,
        })
    }

    /// Export the public keys of this POP for delegation signing by `h2c-admin`.
    #[must_use]
    pub fn public_bundle(&self) -> PopPublicBundle {
        PopPublicBundle {
            pop_id: self.pop_id.clone(),
            signing_pk: self.signing.public_key().clone(),
            kem_pk: self.kem.public_key().clone(),
        }
    }

    /// Serialize this POP operational private identity to CBOR bytes for `/etc/h2c/pop.key`.
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(&SerializedPopSecret {
            pop_id: self.pop_id.clone(),
            signing_secret_cbor: self.signing.to_secret_cbor()?,
            kem_secret_cbor: self.kem.to_secret_cbor()?,
        })
    }

    /// Load a [`PopOperationalIdentity`] from secret CBOR bytes.
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        let raw: SerializedPopSecret = from_cbor_bytes(bytes)?;
        if raw.pop_id.trim().is_empty() {
            return Err(H2cError::Serialization("pop_id cannot be empty".to_string()));
        }
        Ok(Self {
            pop_id: raw.pop_id,
            signing: HybridOpKeypair::from_secret_cbor(&raw.signing_secret_cbor)?,
            kem: HybridKemKeypair::from_secret_cbor(&raw.kem_secret_cbor)?,
        })
    }

    /// Unique POP identifier (e.g. `"as64512.pop-chi1"`).
    #[must_use]
    pub fn pop_id(&self) -> &str {
        &self.pop_id
    }

    /// Borrow the POP operational signing keypair (`Ed448 + ML-DSA-87`).
    #[must_use]
    pub fn signing_keypair(&self) -> &HybridOpKeypair {
        &self.signing
    }

    /// Borrow the POP operational signing public key (`Ed448 + ML-DSA-87`).
    #[must_use]
    pub fn signing_public_key(&self) -> &HybridOpPublicKey {
        self.signing.public_key()
    }

    /// Borrow the POP operational KEM keypair (`X448 + ML-KEM-1024`).
    #[must_use]
    pub fn kem_keypair(&self) -> &HybridKemKeypair {
        &self.kem
    }

    /// Borrow the POP operational KEM public key (`X448 + ML-KEM-1024`).
    #[must_use]
    pub fn kem_public_key(&self) -> &HybridKemPublicKey {
        self.kem.public_key()
    }
}

/// Unsigned body of an [`OperationalDelegation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalDelegationPayload {
    pub version: u8,
    pub vlan_id: VlanId,
    pub pop_id: String,
    pub root_public_key: HybridRootPublicKey,
    pub pop_signing_pk: HybridOpPublicKey,
    pub pop_kem_pk: HybridKemPublicKey,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Signed certificate delegating Cloud VLAN route advertisement and POP-to-POP trunk authority
/// from `#my-home`'s [`RootIdentity`] to a VPN provider POP (`pop_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalDelegation {
    pub payload: OperationalDelegationPayload,
    pub signature: HybridRootSignature,
}

impl OperationalDelegation {
    /// Encode to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Decode from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }

    /// Verify the root signature, self-certifying `VlanId` binding, POP public keys,
    /// minimum epoch, and validity window at `now_unix`.
    pub fn verify(
        &self,
        expected_vlan_id: Option<&VlanId>,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<()> {
        if self.payload.version != IDENTITY_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(format!(
                "unsupported OperationalDelegation version {}",
                self.payload.version
            )));
        }
        if self.payload.pop_id.trim().is_empty() {
            return Err(H2cError::Serialization(
                "OperationalDelegation has empty pop_id".to_string(),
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
        if self.payload.epoch < min_epoch {
            return Err(H2cError::RevokedEpoch {
                token_epoch: self.payload.epoch,
                min_accepted_epoch: min_epoch,
            });
        }

        let derived_vlan_id = VlanId::from_root_public_key(&self.payload.root_public_key)?;
        if derived_vlan_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if let Some(expected) = expected_vlan_id
            && &derived_vlan_id != expected
        {
            return Err(H2cError::VlanIdMismatch);
        }

        self.payload.pop_signing_pk.validate()?;
        self.payload.pop_kem_pk.validate()?;

        let encoded = to_canonical_cbor(&self.payload)?;
        self.payload
            .root_public_key
            .verify(DELEGATION_SIGNING_CTX, &encoded, &self.signature)
    }
}
