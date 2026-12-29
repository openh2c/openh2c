//! Protocol Version / Cipher-Suite Agility (`SuiteId`), RFC 8375 `home.arpa` URI Mappings,
//! and Corporate TLS 1.3 Raw Public Key (`RFC 7250` / DANE) Opt-In Records.
//!
//! - **Version Byte Cipher Agility ([`SuiteId`]):**
//!   - `0x01` ([`SuiteId::Suite1Curve448HybridPq`]): Default `Ed448/X448 + SLH-DSA-SHAKE-256f / ML-DSA-87 / ML-KEM-1024`.
//!   - `0x02` ([`SuiteId::Suite2EnclaveP384HybridPq`]): Reserved hardware-enclave hybrid suite (`P-384 + ML-DSA-87 / ML-KEM-1024`)
//!     for Apple Secure Enclave, Android Titan/StrongBox, and AWS CloudHSM corporate silicon opt-in.
//!   - `0x03` ([`SuiteId::Suite3Tls13RawPublicKeyDane`]): Corporate TLS 1.3 Raw Public Key (`RFC 7250` / DANE)
//!     zero-CA binding directly to `#my-home`'s 121-byte post-quantum DNS root key.
//! - **RFC 8375 `home.arpa` URI Mapping ([`HomeArpaEndpoints`]):**
//!   - Short per-home Cloud VLAN hostnames (`s3.home.arpa`, `files.home.arpa`, `photos.home.arpa`,
//!     `nfs.home.arpa`, `db.home.arpa`, `mail.home.arpa`, `buddy.home.arpa`) signed by the home's local CA.
//!   - Global MITM-proof `VlanId`-scoped hostnames (`<service>.<32-hex-vlan-prefix>.home.arpa`) signed by
//!     `OpenH2C Root CA` (`ca.openh2c.org`) with zero cleartext `#domain` exposure.

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    cbor::to_canonical_cbor,
    crypto::{HybridRootPublicKey, HybridRootSignature},
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::{H2cDomain, VlanId},
};

/// Domain-separation context for [`CorporateTlsDaneRecord`] post-quantum root signatures.
pub const CORPORATE_TLS_DANE_CTX: &[u8] = b"H2C-v1-CORPORATE-TLS13-RPK-DANE";

/// Single-byte cryptographic suite & version discriminator enabling silicon/corporate opt-in agility.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum SuiteId {
    /// `0x01`: `Ed448/X448` + `SLH-DSA-SHAKE-256f` / `ML-DSA-87` / `ML-KEM-1024` + `BLAKE3` + `XChaCha20-Poly1305`.
    Suite1Curve448HybridPq = 0x01,
    /// `0x02`: Hardware-enclave hybrid suite (`P-384 + ML-DSA-87 / ML-KEM-1024`) for Secure Enclave / StrongBox opt-in.
    Suite2EnclaveP384HybridPq = 0x02,
    /// `0x03`: Corporate TLS 1.3 Raw Public Key (`RFC 7250` / DANE) zero-CA post-quantum binding.
    Suite3Tls13RawPublicKeyDane = 0x03,
}

impl SuiteId {
    /// Raw 1-byte wire discriminator.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Decode a 1-byte suite discriminator.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Self::Suite1Curve448HybridPq),
            0x02 => Ok(Self::Suite2EnclaveP384HybridPq),
            0x03 => Ok(Self::Suite3Tls13RawPublicKeyDane),
            other => Err(H2cError::Serialization(format!(
                "unsupported H2C cryptographic suite version byte 0x{other:02x}"
            ))),
        }
    }
}

impl TryFrom<u8> for SuiteId {
    type Error = H2cError;

    fn try_from(value: u8) -> Result<Self> {
        Self::from_byte(value)
    }
}

impl From<SuiteId> for u8 {
    fn from(value: SuiteId) -> Self {
        value.as_byte()
    }
}

/// Standard RFC 8375 `home.arpa` service hostnames for a 24/7 H2C home server or router.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeArpaEndpoints {
    /// 32-hex-character (128-bit) zero-knowledge prefix of `VlanId` used for MITM-proof global CA SANs.
    pub vlan_subdomain_prefix: String,
    /// Short local-CA S3 Object Storage hostname (`"s3.home.arpa"`).
    pub s3_local: String,
    /// Short local-CA WebDAV File Browser hostname (`"files.home.arpa"`).
    pub files_local: String,
    /// Short local-CA Photo Vault hostname (`"photos.home.arpa"`).
    pub photos_local: String,
    /// Short plain-IP NFS hostname (`"nfs.home.arpa"` — raw TCP/2049, encrypted by VPN remotely).
    pub nfs_local: String,
    /// Short local-CA Isolated Relational DB hostname (`"db.home.arpa"`).
    pub db_local: String,
    /// Short local-CA Personal Email Vault hostname (`"mail.home.arpa"`).
    pub mail_local: String,
    /// Short local-CA Buddy Backup hostname (`"buddy.home.arpa"`).
    pub buddy_local: String,
    /// Short plain-IP / Cloud-VLAN Opt-In RDP Broker hostname (`"rdp.home.arpa"` — TCP/UDP 3389).
    pub rdp_local: String,
    /// Global `ca.openh2c.org`-signed S3 hostname (`"s3.<vlan_prefix>.home.arpa"`).
    pub s3_global_ca: String,
    /// Global `ca.openh2c.org`-signed WebDAV hostname (`"files.<vlan_prefix>.home.arpa"`).
    pub files_global_ca: String,
    /// Global `ca.openh2c.org`-signed Photo Vault hostname (`"photos.<vlan_prefix>.home.arpa"`).
    pub photos_global_ca: String,
    /// Global `ca.openh2c.org`-signed Isolated DB hostname (`"db.<vlan_prefix>.home.arpa"`).
    pub db_global_ca: String,
    /// Global `ca.openh2c.org`-signed Personal Mail hostname (`"mail.<vlan_prefix>.home.arpa"`).
    pub mail_global_ca: String,
    /// Global `ca.openh2c.org`-signed Buddy Backup hostname (`"buddy.<vlan_prefix>.home.arpa"`).
    pub buddy_global_ca: String,
    /// Global `ca.openh2c.org`-signed Opt-In RDP hostname (`"rdp.<vlan_prefix>.home.arpa"`).
    pub rdp_global_ca: String,
}

impl HomeArpaEndpoints {
    /// Deterministically derive all local (`*.home.arpa`) and MITM-proof global-CA
    /// (`*.<vlan_prefix>.home.arpa`) service endpoints for `vlan_id`.
    #[must_use]
    pub fn for_vlan_id(vlan_id: &VlanId) -> Self {
        let p = hex::encode(&vlan_id.as_bytes()[..16]);
        Self {
            s3_local: "s3.home.arpa".to_string(),
            files_local: "files.home.arpa".to_string(),
            photos_local: "photos.home.arpa".to_string(),
            nfs_local: "nfs.home.arpa".to_string(),
            db_local: "db.home.arpa".to_string(),
            mail_local: "mail.home.arpa".to_string(),
            buddy_local: "buddy.home.arpa".to_string(),
            rdp_local: "rdp.home.arpa".to_string(),
            s3_global_ca: format!("s3.{p}.home.arpa"),
            files_global_ca: format!("files.{p}.home.arpa"),
            photos_global_ca: format!("photos.{p}.home.arpa"),
            db_global_ca: format!("db.{p}.home.arpa"),
            mail_global_ca: format!("mail.{p}.home.arpa"),
            buddy_global_ca: format!("buddy.{p}.home.arpa"),
            rdp_global_ca: format!("rdp.{p}.home.arpa"),
            vlan_subdomain_prefix: p,
        }
    }

    /// All short local-CA DNS SANs (`*.home.arpa`) valid exclusively for devices trusting this home's Local CA.
    #[must_use]
    pub fn local_tls_dns_sans(&self) -> Vec<String> {
        vec![
            self.s3_local.clone(),
            self.files_local.clone(),
            self.photos_local.clone(),
            self.db_local.clone(),
            self.mail_local.clone(),
            self.buddy_local.clone(),
            self.rdp_local.clone(),
        ]
    }

    /// All MITM-proof `VlanId`-bound DNS SANs (`*.<vlan_prefix>.home.arpa`) eligible for signing by `ca.openh2c.org`.
    #[must_use]
    pub fn global_ca_dns_sans(&self) -> Vec<String> {
        vec![
            self.s3_global_ca.clone(),
            self.files_global_ca.clone(),
            self.photos_global_ca.clone(),
            self.db_global_ca.clone(),
            self.mail_global_ca.clone(),
            self.buddy_global_ca.clone(),
            self.rdp_global_ca.clone(),
        ]
    }

    /// Deterministic RFC 3986 ASCII punycode-style bridge label (`#my-home` <-> `h2c--my-home`)
    /// for legacy corporate URI parsers that treat `#` as a fragment delimiter.
    #[must_use]
    pub fn to_ascii_bridge_label(domain: &H2cDomain) -> String {
        format!("h2c--{}", domain.label())
    }

    /// Reverse an `h2c--<label>` ASCII bridge label back into an [`H2cDomain`].
    pub fn from_ascii_bridge_label(raw: &str) -> Result<H2cDomain> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(label) = trimmed.strip_prefix("h2c--") else {
            return Err(H2cError::InvalidDomain(format!(
                "expected `h2c--<label>` bridge hostname, got `{raw}`"
            )));
        };
        H2cDomain::new(format!("#{label}"))
    }
}

/// Unsigned payload of a [`CorporateTlsDaneRecord`] enabling Apple, Google, and AWS TLS 1.3 stacks
/// to verify a home server's TLS `SubjectPublicKeyInfo` (`RFC 7250` Raw Public Key / DANE) directly
/// against `#my-home`'s 121-byte post-quantum DNS `TXT` key with **zero CA intermediaries**.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorporateTlsDanePayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    /// SHA-256 digest of the server's DER-encoded TLS 1.3 `SubjectPublicKeyInfo` (RFC 6698 DANE Selector 1, MatchingType 1).
    pub tls_spki_sha256: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Post-quantum root-signed DANE / RFC 7250 TLS 1.3 Raw Public Key attestation for corporate opt-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorporateTlsDaneRecord {
    pub payload: CorporateTlsDanePayload,
    pub signature: HybridRootSignature,
}

impl CorporateTlsDaneRecord {
    /// Sign a corporate TLS 1.3 Raw Public Key / DANE binding for `tls_spki_der` using `#my-home`'s `RootIdentity`.
    pub fn issue(
        root: &RootIdentity,
        tls_spki_der: &[u8],
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        let spki_hash: [u8; 32] = Sha256::digest(tls_spki_der).into();
        let payload = CorporateTlsDanePayload {
            suite: SuiteId::Suite3Tls13RawPublicKeyDane,
            vlan_id: *root.vlan_id(),
            tls_spki_sha256: spki_hash,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(CORPORATE_TLS_DANE_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Verify that `presented_tls_spki_der` is authorized by `root_pk` (`Ed448 + SLH-DSA-SHAKE-256f`) at `now_unix`.
    pub fn verify(
        &self,
        root_pk: &HybridRootPublicKey,
        presented_tls_spki_der: &[u8],
        now_unix: u64,
    ) -> Result<()> {
        if self.payload.suite != SuiteId::Suite3Tls13RawPublicKeyDane {
            return Err(H2cError::Serialization(
                "unexpected suite in CorporateTlsDaneRecord".to_string(),
            ));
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
        let expected_vlan = VlanId::from_root_public_key(root_pk)?;
        if expected_vlan != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        let presented_hash: [u8; 32] = Sha256::digest(presented_tls_spki_der).into();
        if presented_hash != self.payload.tls_spki_sha256 {
            return Err(H2cError::KeyBindingMismatch(
                "TLS 1.3 SubjectPublicKeyInfo SHA-256 does not match post-quantum DANE binding",
            ));
        }
        let encoded = to_canonical_cbor(&self.payload)?;
        root_pk.verify(CORPORATE_TLS_DANE_CTX, &encoded, &self.signature)
    }

    /// Render a compact DNS `TXT` / `SVCB` token (`"v=h2cdane1; cbor=<base64>"`) for opt-in TLS resolvers.
    pub fn to_dns_txt_value(&self) -> Result<String> {
        let raw = to_canonical_cbor(self)?;
        Ok(format!("v=h2cdane1; cbor={}", BASE64_STANDARD.encode(raw)))
    }
}
