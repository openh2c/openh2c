//! Hybrid Classical + Post-Quantum Digital Signatures:
//! - [`HybridRootKeypair`]: `Ed448` (RFC 8032, ~224-bit classical) + `SLH-DSA-SHAKE-256f` (FIPS 205 hash-based PQ)
//! - [`HybridOpKeypair`]: `Ed448` (RFC 8032, ~224-bit classical) + `ML-DSA-87` (FIPS 204 Category-5 lattice PQ)
//!
//! Both classical and post-quantum component signatures MUST verify (`AND` combinator).

use cx448::{
    Signature as Ed448Signature, SigningKey as Ed448SigningKey, VerifyingKey as Ed448VerifyingKey,
};
use fips204::{
    ml_dsa_87,
    traits::{
        KeyGen as MlDsaKeyGen, SerDes as MlDsaSerDes, Signer as MlDsaSigner,
        Verifier as MlDsaVerifier,
    },
};
use fips205::{
    slh_dsa_shake_256f,
    traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::{csprng_fill, domain_hash, signing_transcript},
    error::{H2cError, Result},
};

/// Byte length of an `Ed448` public/secret key (RFC 8032).
pub const ED448_KEY_LEN: usize = 57;
/// Byte length of an `Ed448` signature (RFC 8032).
pub const ED448_SIG_LEN: usize = 114;
/// Byte length of an `SLH-DSA-SHAKE-256f` public key (FIPS 205).
pub const SLH_DSA_PK_LEN: usize = slh_dsa_shake_256f::PK_LEN;
/// Byte length of an `SLH-DSA-SHAKE-256f` secret key (FIPS 205).
pub const SLH_DSA_SK_LEN: usize = slh_dsa_shake_256f::SK_LEN;
/// Byte length of an `SLH-DSA-SHAKE-256f` signature (FIPS 205).
pub const SLH_DSA_SIG_LEN: usize = slh_dsa_shake_256f::SIG_LEN;
/// Byte length of an `ML-DSA-87` public key (FIPS 204).
pub const ML_DSA_PK_LEN: usize = ml_dsa_87::PK_LEN;
/// Byte length of an `ML-DSA-87` secret key (FIPS 204).
pub const ML_DSA_SK_LEN: usize = ml_dsa_87::SK_LEN;
/// Byte length of an `ML-DSA-87` signature (FIPS 204).
pub const ML_DSA_SIG_LEN: usize = ml_dsa_87::SIG_LEN;

// ============================================================================
// Root Identity Signature Scheme: Ed448 + SLH-DSA-SHAKE-256f
// ============================================================================

/// Hybrid Root Public Key (`Ed448` + `SLH-DSA-SHAKE-256f`) owning an H2C `#domain` Cloud VLAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridRootPublicKey {
    #[serde(with = "serde_bytes")]
    pub ed448: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub slh_dsa: Vec<u8>,
}

/// Hybrid Root Signature (`Ed448` + `SLH-DSA-SHAKE-256f`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridRootSignature {
    #[serde(with = "serde_bytes")]
    pub ed448: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub slh_dsa: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SerializedRootSecret {
    #[serde(with = "serde_bytes")]
    ed448_sk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    slh_sk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    slh_pk: Vec<u8>,
}

/// Hybrid Root Keypair holding `Ed448` and `SLH-DSA-SHAKE-256f` private signing keys.
pub struct HybridRootKeypair {
    ed448_sk: Ed448SigningKey,
    slh_sk: slh_dsa_shake_256f::PrivateKey,
    public: HybridRootPublicKey,
}

impl HybridRootKeypair {
    /// Generate a fresh `Ed448 + SLH-DSA-SHAKE-256f` root identity keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut ed_seed = [0u8; ED448_KEY_LEN];
        csprng_fill(&mut ed_seed)?;
        let ed448_sk = Ed448SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let (slh_pk, slh_sk) = slh_dsa_shake_256f::try_keygen()
            .map_err(|e| H2cError::Crypto(format!("SLH-DSA-SHAKE-256f keygen failed: {e}")))?;

        let public = HybridRootPublicKey {
            ed448: ed448_sk.verifying_key().to_bytes().to_vec(),
            slh_dsa: slh_pk.into_bytes().to_vec(),
        };

        Ok(Self {
            ed448_sk,
            slh_sk,
            public,
        })
    }

    /// Deterministically derive an `Ed448 + SLH-DSA-SHAKE-256f` root keypair from a 256-bit
    /// master recovery seed (such as a 24-word [`crate::RecoveryMnemonic`]).
    pub fn from_master_seed(master_seed: &[u8; 32]) -> Result<Self> {
        let mut xof = blake3::Hasher::new_derive_key("H2C-v1-HYBRID-ROOT-MASTER-SEED-XOF");
        xof.update(master_seed);
        let mut stream = [0u8; ED448_KEY_LEN + 96];
        xof.finalize_xof().fill(&mut stream);

        let mut ed_seed = [0u8; ED448_KEY_LEN];
        ed_seed.copy_from_slice(&stream[..ED448_KEY_LEN]);
        let mut slh_sk_seed = [0u8; 32];
        slh_sk_seed.copy_from_slice(&stream[ED448_KEY_LEN..ED448_KEY_LEN + 32]);
        let mut slh_sk_prf = [0u8; 32];
        slh_sk_prf.copy_from_slice(&stream[ED448_KEY_LEN + 32..ED448_KEY_LEN + 64]);
        let mut slh_pk_seed = [0u8; 32];
        slh_pk_seed.copy_from_slice(&stream[ED448_KEY_LEN + 64..ED448_KEY_LEN + 96]);
        stream.zeroize();

        let ed448_sk = Ed448SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let (slh_pk, slh_sk) =
            slh_dsa_shake_256f::KG::keygen_from_seed(&slh_sk_seed, &slh_sk_prf, &slh_pk_seed);
        slh_sk_seed.zeroize();
        slh_sk_prf.zeroize();
        slh_pk_seed.zeroize();

        let public = HybridRootPublicKey {
            ed448: ed448_sk.verifying_key().to_bytes().to_vec(),
            slh_dsa: slh_pk.into_bytes().to_vec(),
        };

        Ok(Self {
            ed448_sk,
            slh_sk,
            public,
        })
    }

    /// Serialize secret key material to CBOR bytes for provider key storage (`h2c-admin`).
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        let mut ed_bytes = self.ed448_sk.to_bytes();
        let mut slh_bytes = self.slh_sk.clone().into_bytes();
        let doc = SerializedRootSecret {
            ed448_sk: ed_bytes.to_vec(),
            slh_sk: slh_bytes.to_vec(),
            slh_pk: self.public.slh_dsa.clone(),
        };
        ed_bytes.zeroize();
        slh_bytes.zeroize();
        to_canonical_cbor(&doc)
    }

    /// Reconstruct a [`HybridRootKeypair`] from secret CBOR bytes.
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        let doc: SerializedRootSecret = from_cbor_bytes(bytes)?;
        let ed_arr: &[u8; ED448_KEY_LEN] = doc
            .ed448_sk
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid Ed448 secret key length".to_string()))?;
        let ed448_sk = Ed448SigningKey::from_bytes(ed_arr);

        let mut slh_arr = [0u8; SLH_DSA_SK_LEN];
        if doc.slh_sk.len() != SLH_DSA_SK_LEN {
            return Err(H2cError::Crypto(
                "invalid SLH-DSA-SHAKE-256f secret key length".to_string(),
            ));
        }
        slh_arr.copy_from_slice(&doc.slh_sk);
        let slh_sk_res = slh_dsa_shake_256f::PrivateKey::try_from_bytes(slh_arr);
        slh_arr.zeroize();
        let slh_sk = slh_sk_res
            .map_err(|e| H2cError::Crypto(format!("invalid SLH-DSA secret key: {e}")))?;

        let public = HybridRootPublicKey {
            ed448: ed448_sk.verifying_key().to_bytes().to_vec(),
            slh_dsa: doc.slh_pk.clone(),
        };
        public.validate()?;

        Ok(Self {
            ed448_sk,
            slh_sk,
            public,
        })
    }

    /// Return the public half of this root keypair.
    #[must_use]
    pub fn public_key(&self) -> &HybridRootPublicKey {
        &self.public
    }

    /// Sign `message` under `domain_ctx` (`<= 255` bytes) with both `Ed448` and `SLH-DSA-SHAKE-256f`.
    pub fn sign(&self, domain_ctx: &[u8], message: &[u8]) -> Result<HybridRootSignature> {
        if domain_ctx.len() > 255 {
            return Err(H2cError::Crypto(
                "signature domain context exceeds 255 bytes".to_string(),
            ));
        }
        let transcript = signing_transcript(domain_ctx, message);
        let ed_sig = self.ed448_sk.sign_raw(&transcript).to_bytes().to_vec();
        let slh_sig = self
            .slh_sk
            .try_sign(&transcript, domain_ctx, true)
            .map_err(|e| H2cError::Crypto(format!("SLH-DSA-SHAKE-256f sign failed: {e}")))?
            .to_vec();

        Ok(HybridRootSignature {
            ed448: ed_sig,
            slh_dsa: slh_sig,
        })
    }
}

impl HybridRootPublicKey {
    /// Validate key byte lengths and structural decodability.
    pub fn validate(&self) -> Result<()> {
        let ed_bytes: &[u8; ED448_KEY_LEN] = self
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid Ed448 root public key length".to_string()))?;
        Ed448VerifyingKey::from_bytes(ed_bytes)
            .map_err(|_| H2cError::Crypto("malformed Ed448 root public key point".to_string()))?;

        let slh_bytes: [u8; SLH_DSA_PK_LEN] = self.slh_dsa.as_slice().try_into().map_err(|_| {
            H2cError::Crypto("invalid SLH-DSA-SHAKE-256f public key length".to_string())
        })?;
        slh_dsa_shake_256f::PublicKey::try_from_bytes(slh_bytes)
            .map_err(|e| H2cError::Crypto(format!("malformed SLH-DSA public key: {e}")))?;
        Ok(())
    }

    /// Verify a [`HybridRootSignature`] over `message` under `domain_ctx`.
    pub fn verify(
        &self,
        domain_ctx: &[u8],
        message: &[u8],
        signature: &HybridRootSignature,
    ) -> Result<()> {
        if domain_ctx.len() > 255 {
            return Err(H2cError::SignatureVerificationFailed("context > 255 bytes"));
        }
        let ed_pk_bytes: &[u8; ED448_KEY_LEN] = self
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 root PK length"))?;
        let ed_vk = Ed448VerifyingKey::from_bytes(ed_pk_bytes)
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 root PK decode"))?;

        let ed_sig_bytes: &[u8; ED448_SIG_LEN] = signature
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 root sig length"))?;
        let ed_sig = Ed448Signature::from_bytes(ed_sig_bytes);

        let slh_pk_bytes: [u8; SLH_DSA_PK_LEN] = self
            .slh_dsa
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("SLH-DSA root PK length"))?;
        let slh_vk = slh_dsa_shake_256f::PublicKey::try_from_bytes(slh_pk_bytes)
            .map_err(|_| H2cError::SignatureVerificationFailed("SLH-DSA root PK decode"))?;

        let slh_sig_bytes: &[u8; SLH_DSA_SIG_LEN] = signature
            .slh_dsa
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("SLH-DSA root sig length"))?;

        let transcript = signing_transcript(domain_ctx, message);

        ed_vk
            .verify_raw(&transcript, &ed_sig)
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 root verification"))?;

        if !slh_vk.verify(&transcript, slh_sig_bytes, domain_ctx) {
            return Err(H2cError::SignatureVerificationFailed(
                "SLH-DSA-SHAKE-256f root verification",
            ));
        }

        Ok(())
    }
}

// ============================================================================
// POP Operational Signature Scheme: Ed448 + ML-DSA-87
// ============================================================================

/// Hybrid POP Operational Public Key (`Ed448` + `ML-DSA-87`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridOpPublicKey {
    #[serde(with = "serde_bytes")]
    pub ed448: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa: Vec<u8>,
}

/// Hybrid POP Operational Signature (`Ed448` + `ML-DSA-87`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridOpSignature {
    #[serde(with = "serde_bytes")]
    pub ed448: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SerializedOpSecret {
    #[serde(with = "serde_bytes")]
    ed448_sk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_sk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_pk: Vec<u8>,
}

/// Hybrid POP Operational Keypair (`Ed448` + `ML-DSA-87`).
pub struct HybridOpKeypair {
    ed448_sk: Ed448SigningKey,
    ml_sk: ml_dsa_87::PrivateKey,
    public: HybridOpPublicKey,
}

impl HybridOpKeypair {
    /// Generate a fresh `Ed448 + ML-DSA-87` operational keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut ed_seed = [0u8; ED448_KEY_LEN];
        csprng_fill(&mut ed_seed)?;
        let ed448_sk = Ed448SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let (ml_pk, ml_sk) = ml_dsa_87::KG::try_keygen()
            .map_err(|e| H2cError::Crypto(format!("ML-DSA-87 keygen failed: {e}")))?;

        let public = HybridOpPublicKey {
            ed448: ed448_sk.verifying_key().to_bytes().to_vec(),
            ml_dsa: ml_pk.into_bytes().to_vec(),
        };

        Ok(Self {
            ed448_sk,
            ml_sk,
            public,
        })
    }

    /// Serialize operational private key material to CBOR bytes.
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        let mut ed_bytes = self.ed448_sk.to_bytes();
        let mut ml_bytes = self.ml_sk.clone().into_bytes();
        let doc = SerializedOpSecret {
            ed448_sk: ed_bytes.to_vec(),
            ml_sk: ml_bytes.to_vec(),
            ml_pk: self.public.ml_dsa.clone(),
        };
        ed_bytes.zeroize();
        ml_bytes.zeroize();
        to_canonical_cbor(&doc)
    }

    /// Reconstruct a [`HybridOpKeypair`] from secret CBOR bytes.
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        let doc: SerializedOpSecret = from_cbor_bytes(bytes)?;
        let ed_arr: &[u8; ED448_KEY_LEN] = doc
            .ed448_sk
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid Ed448 op secret key length".to_string()))?;
        let ed448_sk = Ed448SigningKey::from_bytes(ed_arr);

        let mut ml_arr = [0u8; ML_DSA_SK_LEN];
        if doc.ml_sk.len() != ML_DSA_SK_LEN {
            return Err(H2cError::Crypto(
                "invalid ML-DSA-87 secret key length".to_string(),
            ));
        }
        ml_arr.copy_from_slice(&doc.ml_sk);
        let ml_sk_res = ml_dsa_87::PrivateKey::try_from_bytes(ml_arr);
        ml_arr.zeroize();
        let ml_sk =
            ml_sk_res.map_err(|e| H2cError::Crypto(format!("invalid ML-DSA-87 secret key: {e}")))?;

        let public = HybridOpPublicKey {
            ed448: ed448_sk.verifying_key().to_bytes().to_vec(),
            ml_dsa: doc.ml_pk.clone(),
        };
        public.validate()?;

        Ok(Self {
            ed448_sk,
            ml_sk,
            public,
        })
    }

    /// Return the public half of this operational keypair.
    #[must_use]
    pub fn public_key(&self) -> &HybridOpPublicKey {
        &self.public
    }

    /// Sign `message` under `domain_ctx` (`<= 255` bytes) with both `Ed448` and `ML-DSA-87`.
    pub fn sign(&self, domain_ctx: &[u8], message: &[u8]) -> Result<HybridOpSignature> {
        if domain_ctx.len() > 255 {
            return Err(H2cError::Crypto(
                "signature domain context exceeds 255 bytes".to_string(),
            ));
        }
        let transcript = signing_transcript(domain_ctx, message);
        let ed_sig = self.ed448_sk.sign_raw(&transcript).to_bytes().to_vec();
        let ml_sig = self
            .ml_sk
            .try_sign(&transcript, domain_ctx)
            .map_err(|e| H2cError::Crypto(format!("ML-DSA-87 sign failed: {e}")))?
            .to_vec();

        Ok(HybridOpSignature {
            ed448: ed_sig,
            ml_dsa: ml_sig,
        })
    }
}

impl HybridOpPublicKey {
    /// Compute a 32-byte `BLAKE3` fingerprint of this operational public key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        domain_hash("H2C-v1-OP-PK-FP", &[&self.ed448, &self.ml_dsa])
    }

    /// Validate key byte lengths and structural decodability.
    pub fn validate(&self) -> Result<()> {
        let ed_bytes: &[u8; ED448_KEY_LEN] = self
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid Ed448 op public key length".to_string()))?;
        Ed448VerifyingKey::from_bytes(ed_bytes)
            .map_err(|_| H2cError::Crypto("malformed Ed448 op public key point".to_string()))?;

        let ml_bytes: [u8; ML_DSA_PK_LEN] = self
            .ml_dsa
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid ML-DSA-87 public key length".to_string()))?;
        ml_dsa_87::PublicKey::try_from_bytes(ml_bytes)
            .map_err(|e| H2cError::Crypto(format!("malformed ML-DSA-87 public key: {e}")))?;
        Ok(())
    }

    /// Verify a [`HybridOpSignature`] over `message` under `domain_ctx`.
    pub fn verify(
        &self,
        domain_ctx: &[u8],
        message: &[u8],
        signature: &HybridOpSignature,
    ) -> Result<()> {
        if domain_ctx.len() > 255 {
            return Err(H2cError::SignatureVerificationFailed("context > 255 bytes"));
        }
        let ed_pk_bytes: &[u8; ED448_KEY_LEN] = self
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 op PK length"))?;
        let ed_vk = Ed448VerifyingKey::from_bytes(ed_pk_bytes)
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 op PK decode"))?;

        let ed_sig_bytes: &[u8; ED448_SIG_LEN] = signature
            .ed448
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 op sig length"))?;
        let ed_sig = Ed448Signature::from_bytes(ed_sig_bytes);

        let ml_pk_bytes: [u8; ML_DSA_PK_LEN] = self
            .ml_dsa
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("ML-DSA-87 PK length"))?;
        let ml_vk = ml_dsa_87::PublicKey::try_from_bytes(ml_pk_bytes)
            .map_err(|_| H2cError::SignatureVerificationFailed("ML-DSA-87 PK decode"))?;

        let ml_sig_bytes: &[u8; ML_DSA_SIG_LEN] = signature
            .ml_dsa
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::SignatureVerificationFailed("ML-DSA-87 sig length"))?;

        let transcript = signing_transcript(domain_ctx, message);

        ed_vk
            .verify_raw(&transcript, &ed_sig)
            .map_err(|_| H2cError::SignatureVerificationFailed("Ed448 op verification"))?;

        if !ml_vk.verify(&transcript, ml_sig_bytes, domain_ctx) {
            return Err(H2cError::SignatureVerificationFailed(
                "ML-DSA-87 op verification",
            ));
        }

        Ok(())
    }
}
