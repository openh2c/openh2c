//! Hybrid Classical + Post-Quantum Key Encapsulation Mechanism (`X448` + `ML-KEM-1024`).
//!
//! Used by VPN Server POPs to establish forward-secret inter-POP Cloud VLAN trunks.

use cx448::x448::{PublicKey as X448PublicKey, StaticSecret as X448StaticSecret};
use fips203::{
    ml_kem_1024,
    traits::{Decaps, Encaps, KeyGen as MlKemKeyGen, SerDes as MlKemSerDes},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::{csprng_fill, domain_hash},
    error::{H2cError, Result},
};

/// Byte length of an `X448` public/secret key (RFC 7748).
pub const X448_KEY_LEN: usize = 56;
/// Byte length of an `ML-KEM-1024` encapsulation key (FIPS 203).
pub const ML_KEM_1024_EK_LEN: usize = ml_kem_1024::EK_LEN;
/// Byte length of an `ML-KEM-1024` decapsulation key (FIPS 203).
pub const ML_KEM_1024_DK_LEN: usize = ml_kem_1024::DK_LEN;
/// Byte length of an `ML-KEM-1024` ciphertext (FIPS 203).
pub const ML_KEM_1024_CT_LEN: usize = ml_kem_1024::CT_LEN;

/// Hybrid KEM Public Key (`X448` + `ML-KEM-1024`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    #[serde(with = "serde_bytes")]
    pub x448: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_kem: Vec<u8>,
}

/// Hybrid KEM Ciphertext (`X448` ephemeral public point + `ML-KEM-1024` ciphertext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    #[serde(with = "serde_bytes")]
    pub ephemeral_x448_pk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_kem_ct: Vec<u8>,
}

/// Combined 256-bit shared secret produced by [`HybridKemPublicKey::encapsulate`] and
/// [`HybridKemKeypair::decapsulate`]. Automatically wiped from memory on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct HybridSharedSecret([u8; 32]);

impl HybridSharedSecret {
    /// Borrow the 32-byte hybrid shared secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SerializedKemSecret {
    #[serde(with = "serde_bytes")]
    x448_sk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_dk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_ek: Vec<u8>,
}

/// Hybrid KEM Keypair (`X448` static secret + `ML-KEM-1024` decapsulation key).
pub struct HybridKemKeypair {
    x448_sk: X448StaticSecret,
    ml_kem_dk: ml_kem_1024::DecapsKey,
    public: HybridKemPublicKey,
}

impl HybridKemKeypair {
    /// Generate a fresh `X448 + ML-KEM-1024` keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut x448_seed = [0u8; X448_KEY_LEN];
        csprng_fill(&mut x448_seed)?;
        let x448_sk = X448StaticSecret::from(x448_seed);
        x448_seed.zeroize();
        let x448_pk = X448PublicKey::from(&x448_sk);

        let (ml_ek, ml_dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| H2cError::Crypto(format!("ML-KEM-1024 keygen failed: {e}")))?;

        let public = HybridKemPublicKey {
            x448: x448_pk.to_bytes().to_vec(),
            ml_kem: ml_ek.into_bytes().to_vec(),
        };

        Ok(Self {
            x448_sk,
            ml_kem_dk: ml_dk,
            public,
        })
    }

    /// Serialize secret KEM key material to CBOR bytes.
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        let mut x_bytes = self.x448_sk.to_bytes();
        let mut dk_bytes = self.ml_kem_dk.clone().into_bytes();
        let doc = SerializedKemSecret {
            x448_sk: x_bytes.to_vec(),
            ml_dk: dk_bytes.to_vec(),
            ml_ek: self.public.ml_kem.clone(),
        };
        x_bytes.zeroize();
        dk_bytes.zeroize();
        to_canonical_cbor(&doc)
    }

    /// Reconstruct a [`HybridKemKeypair`] from secret CBOR bytes.
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        let doc: SerializedKemSecret = from_cbor_bytes(bytes)?;
        let mut x_arr = [0u8; X448_KEY_LEN];
        if doc.x448_sk.len() != X448_KEY_LEN {
            return Err(H2cError::Crypto(
                "invalid X448 secret key length".to_string(),
            ));
        }
        x_arr.copy_from_slice(&doc.x448_sk);
        let x448_sk = X448StaticSecret::from(x_arr);
        x_arr.zeroize();
        let x448_pk = X448PublicKey::from(&x448_sk);

        let mut dk_arr = [0u8; ML_KEM_1024_DK_LEN];
        if doc.ml_dk.len() != ML_KEM_1024_DK_LEN {
            return Err(H2cError::Crypto(
                "invalid ML-KEM-1024 decaps key length".to_string(),
            ));
        }
        dk_arr.copy_from_slice(&doc.ml_dk);
        let dk_res = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr);
        dk_arr.zeroize();
        let ml_kem_dk =
            dk_res.map_err(|e| H2cError::Crypto(format!("invalid ML-KEM-1024 decaps key: {e}")))?;

        let public = HybridKemPublicKey {
            x448: x448_pk.to_bytes().to_vec(),
            ml_kem: doc.ml_ek.clone(),
        };
        public.validate()?;

        Ok(Self {
            x448_sk,
            ml_kem_dk,
            public,
        })
    }

    /// Return the public encapsulation half of this KEM keypair.
    #[must_use]
    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Decapsulate a [`HybridKemCiphertext`] into the 32-byte [`HybridSharedSecret`].
    pub fn decapsulate(&self, ciphertext: &HybridKemCiphertext) -> Result<HybridSharedSecret> {
        let peer_x448_pk = X448PublicKey::from_bytes(&ciphertext.ephemeral_x448_pk)
            .ok_or(H2cError::NonContributoryKeyExchange)?;
        let x448_ss = self.x448_sk.diffie_hellman(&peer_x448_pk);
        if !x448_ss.was_contributory() {
            return Err(H2cError::NonContributoryKeyExchange);
        }

        let ct_bytes: [u8; ML_KEM_1024_CT_LEN] = ciphertext
            .ml_kem_ct
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid ML-KEM-1024 ciphertext length".to_string()))?;
        let ml_ct = ml_kem_1024::CipherText::try_from_bytes(ct_bytes)
            .map_err(|e| H2cError::Crypto(format!("malformed ML-KEM-1024 ciphertext: {e}")))?;

        let mut ml_ss = self
            .ml_kem_dk
            .try_decaps(&ml_ct)
            .map_err(|e| H2cError::Crypto(format!("ML-KEM-1024 decaps failed: {e}")))?
            .into_bytes();

        let mut x448_ss_bytes = x448_ss.to_bytes();
        let combined = combine_hybrid_kem_secrets(
            &x448_ss_bytes,
            &ml_ss,
            &ciphertext.ephemeral_x448_pk,
            &self.public.x448,
            &ciphertext.ml_kem_ct,
            &self.public.ml_kem,
        );
        x448_ss_bytes.zeroize();
        ml_ss.zeroize();

        Ok(HybridSharedSecret(combined))
    }
}

impl HybridKemPublicKey {
    /// Compute a 32-byte `BLAKE3` fingerprint of this hybrid KEM public key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        domain_hash("H2C-v1-KEM-PK-FP", &[&self.x448, &self.ml_kem])
    }

    /// Validate `X448` non-low-order point encoding and `ML-KEM-1024` FIPS 203 encapsulation key check.
    pub fn validate(&self) -> Result<()> {
        X448PublicKey::from_bytes(&self.x448).ok_or(H2cError::NonContributoryKeyExchange)?;
        let ek_bytes: [u8; ML_KEM_1024_EK_LEN] = self
            .ml_kem
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid ML-KEM-1024 encaps key length".to_string()))?;
        ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|e| H2cError::Crypto(format!("invalid ML-KEM-1024 encaps key: {e}")))?;
        Ok(())
    }

    /// Encapsulate a fresh 32-byte [`HybridSharedSecret`] to this recipient POP public key.
    pub fn encapsulate(&self) -> Result<(HybridSharedSecret, HybridKemCiphertext)> {
        let recipient_x448 =
            X448PublicKey::from_bytes(&self.x448).ok_or(H2cError::NonContributoryKeyExchange)?;
        let ek_bytes: [u8; ML_KEM_1024_EK_LEN] = self
            .ml_kem
            .as_slice()
            .try_into()
            .map_err(|_| H2cError::Crypto("invalid ML-KEM-1024 encaps key length".to_string()))?;
        let ml_ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|e| H2cError::Crypto(format!("invalid ML-KEM-1024 encaps key: {e}")))?;

        let mut eph_seed = [0u8; X448_KEY_LEN];
        csprng_fill(&mut eph_seed)?;
        let eph_sk = X448StaticSecret::from(eph_seed);
        eph_seed.zeroize();
        let eph_pk = X448PublicKey::from(&eph_sk);
        let x448_ss = eph_sk.diffie_hellman(&recipient_x448);
        drop(eph_sk);
        if !x448_ss.was_contributory() {
            return Err(H2cError::NonContributoryKeyExchange);
        }

        let (ml_ss_obj, ml_ct_obj) = ml_ek
            .try_encaps()
            .map_err(|e| H2cError::Crypto(format!("ML-KEM-1024 encaps failed: {e}")))?;
        let mut ml_ss = ml_ss_obj.into_bytes();
        let ml_ct_bytes = ml_ct_obj.into_bytes().to_vec();
        let eph_pk_bytes = eph_pk.to_bytes().to_vec();

        let mut x448_ss_bytes = x448_ss.to_bytes();
        let combined = combine_hybrid_kem_secrets(
            &x448_ss_bytes,
            &ml_ss,
            &eph_pk_bytes,
            &self.x448,
            &ml_ct_bytes,
            &self.ml_kem,
        );
        x448_ss_bytes.zeroize();
        ml_ss.zeroize();

        Ok((
            HybridSharedSecret(combined),
            HybridKemCiphertext {
                ephemeral_x448_pk: eph_pk_bytes,
                ml_kem_ct: ml_ct_bytes,
            },
        ))
    }
}

fn combine_hybrid_kem_secrets(
    x448_ss: &[u8],
    ml_kem_ss: &[u8],
    ephemeral_x448_pk: &[u8],
    recipient_x448_pk: &[u8],
    ml_kem_ct: &[u8],
    recipient_ml_kem_ek: &[u8],
) -> [u8; 32] {
    let ek_hash = domain_hash("H2C-v1-MLKEM1024-EK-HASH", &[recipient_ml_kem_ek]);
    domain_hash(
        "H2C-v1-HYBRID-KEM-COMBINER",
        &[
            x448_ss,
            ml_kem_ss,
            ephemeral_x448_pk,
            recipient_x448_pk,
            ml_kem_ct,
            &ek_hash,
        ],
    )
}
