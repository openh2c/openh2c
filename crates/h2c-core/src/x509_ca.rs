//! RFC 5280 X.509v3 Certificate Authority (`OpenH2C Root CA` at `ca.openh2c.org` + Per-Home Local CA)
//! and Zero-Knowledge Post-Quantum Proof-of-Possession Certificate Issuance.
//!
//! ## Two-Tier Cross-Home MITM-Proof TLS Model
//! 1. **Global `OpenH2C Root CA` (`ca.openh2c.org`):**
//!    - Accepts a [`ZeroKnowledgeCertRequest`] signed by a home's `Ed448 + SLH-DSA-SHAKE-256f` [`RootIdentity`].
//!    - Never receives the home's cleartext `#domain` name or TLS private key.
//!    - Strictly restricts issued X.509 `SubjectAltName`s to **`*.<vlan_prefix_32hex>.home.arpa`**
//!      ([`HomeArpaEndpoints::global_ca_dns_sans`]), making cross-home MITM mathematically impossible.
//! 2. **Per-Home Local CA (auto-bundled in `#my-home`'s 1-tap `.mobileconfig`):**
//!    - Signs the friendly short aliases **`s3.home.arpa`**, **`files.home.arpa`**, **`photos.home.arpa`**,
//!      **`db.home.arpa`**, **`mail.home.arpa`**, and `#my-home`'s LAN/Cloud VLAN IPs exclusively
//!      for that household's enrolled devices.

use std::net::IpAddr;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    agility::{HomeArpaEndpoints, SuiteId},
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{HybridRootPublicKey, HybridRootSignature, hash::random_array},
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::VlanId,
};

const ZK_CERT_REQ_CTX: &[u8] = b"H2C-v1-ZK-CA-CERT-REQUEST";

// Standard ASN.1 OIDs (DER value bytes without tag/len)
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a]; // 2.5.4.10
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e]; // 2.5.29.14
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23]; // 2.5.29.35
const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
/// OpenH2C non-critical X.509v3 extension (`1.3.6.1.4.1.62448.1.1`) carrying the 32-byte post-quantum `VlanId`.
const OID_OPENH2C_VLAN_ID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xe7, 0x70, 0x01, 0x01];

/// Generated leaf TLS keypair (`ECDSA P-256`) whose private key remains strictly on the home server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsLeafKeyMaterial {
    /// PKCS#8 DER private key bytes (compatible with `rustls-pki-types::PrivatePkcs8KeyDer`).
    pub pkcs8_der: Vec<u8>,
    /// Uncompressed 65-byte SEC1 `0x04 || X || Y` P-256 public key point.
    pub public_point: Vec<u8>,
    /// RFC 5280 DER-encoded `SubjectPublicKeyInfo` (used for X.509 issuance & RFC 7250 / DANE pinning).
    pub spki_der: Vec<u8>,
}

impl TlsLeafKeyMaterial {
    /// Generate a fresh `ECDSA P-256` leaf TLS keypair.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| H2cError::Crypto("ECDSA P-256 PKCS#8 keygen failed".to_string()))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map_err(|_| H2cError::Crypto("ECDSA P-256 PKCS#8 parse failed".to_string()))?;
        let public_point = kp.public_key().as_ref().to_vec();
        let spki_der = encode_p256_spki(&public_point);
        Ok(Self {
            pkcs8_der: pkcs8.as_ref().to_vec(),
            public_point,
            spki_der,
        })
    }

    /// Format the PKCS#8 private key as PEM (`-----BEGIN PRIVATE KEY-----`).
    #[must_use]
    pub fn private_key_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der)
    }
}

/// Issued RFC 5280 X.509v3 certificate in DER and PEM forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedX509Cert {
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Serializable X.509v3 Root or Local Certificate Authority (`OpenH2C Root CA` or `Per-Home Local CA`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct X509CaAuthority {
    pub common_name: String,
    pub organization: String,
    pkcs8_der: Vec<u8>,
    issuer_name_der: Vec<u8>,
    key_id: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub root_cert_pem: String,
}

impl X509CaAuthority {
    /// Generate a new self-signed RFC 5280 X.509v3 Root CA certificate valid from `not_before_unix` to `not_after_unix`.
    pub fn generate(
        common_name: impl Into<String>,
        organization: impl Into<String>,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Result<Self> {
        if not_before_unix >= not_after_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: not_before_unix,
                expires_at: not_after_unix,
            });
        }
        let common_name = common_name.into();
        let organization = organization.into();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| H2cError::Crypto("CA ECDSA P-256 keygen failed".to_string()))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map_err(|_| H2cError::Crypto("CA PKCS#8 parse failed".to_string()))?;

        let pub_point = kp.public_key().as_ref();
        let key_id = compute_ski(pub_point);
        let issuer_name_der = encode_x500_name(&common_name, &organization);
        let spki_der = encode_p256_spki(pub_point);

        // Extensions: basicConstraints(CA=TRUE, pathLen=0), keyUsage(keyCertSign|cRLSign), SKI
        let bc_val = der_seq(&[der_bool(true), der_u8_int(0)]);
        let ku_val = der_bit_string(1, &[0x06]); // bit 5 (keyCertSign) | bit 6 (cRLSign)
        let ski_val = der_octet_string(&key_id);

        let exts = der_seq(&[
            encode_x509_ext(OID_BASIC_CONSTRAINTS, true, &bc_val),
            encode_x509_ext(OID_KEY_USAGE, true, &ku_val),
            encode_x509_ext(OID_SUBJECT_KEY_ID, false, &ski_val),
        ]);

        let serial = random_positive_serial()?;
        let tbs = encode_tbs_certificate(
            &serial,
            &issuer_name_der,
            not_before_unix,
            not_after_unix,
            &issuer_name_der,
            &spki_der,
            &exts,
        );
        let root_cert_der = sign_tbs_certificate(&kp, &tbs)?;
        let root_cert_pem = encode_pem("CERTIFICATE", &root_cert_der);

        Ok(Self {
            common_name,
            organization,
            pkcs8_der: pkcs8.as_ref().to_vec(),
            issuer_name_der,
            key_id,
            root_cert_der,
            root_cert_pem,
        })
    }

    /// Sign an RFC 5280 X.509v3 TLS server leaf certificate for `leaf_public_point` covering
    /// `dns_sans`, `ip_sans`, and optional post-quantum `vlan_id` binding.
    pub fn sign_tls_server_cert(
        &self,
        leaf_public_point: &[u8],
        dns_sans: Vec<String>,
        ip_sans: Vec<IpAddr>,
        vlan_id: Option<&VlanId>,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Result<IssuedX509Cert> {
        if not_before_unix >= not_after_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: not_before_unix,
                expires_at: not_after_unix,
            });
        }
        if dns_sans.is_empty() && ip_sans.is_empty() {
            return Err(H2cError::InvalidDomain(
                "TLS leaf certificate requires at least one DNS or IP SubjectAltName".to_string(),
            ));
        }
        if leaf_public_point.len() != 65 || leaf_public_point[0] != 0x04 {
            return Err(H2cError::Crypto(
                "leaf ECDSA P-256 public point must be 65-byte uncompressed SEC1".to_string(),
            ));
        }

        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.pkcs8_der)
            .map_err(|_| H2cError::Crypto("reload CA PKCS#8 failed".to_string()))?;

        let primary_cn = dns_sans
            .first()
            .cloned()
            .unwrap_or_else(|| ip_sans[0].to_string());
        let subject_der = encode_x500_name(&primary_cn, "OpenH2C Home Cloud VLAN");
        let leaf_spki = encode_p256_spki(leaf_public_point);
        let leaf_ski = compute_ski(leaf_public_point);

        let mut san_entries = Vec::with_capacity(dns_sans.len() + ip_sans.len());
        for dns in &dns_sans {
            // GeneralName dNSName [2] IMPLICIT IA5String
            san_entries.push(der_tlv(0x82, dns.as_bytes()));
        }
        for ip in &ip_sans {
            // GeneralName iPAddress [7] IMPLICIT OCTET STRING
            match ip {
                IpAddr::V4(v4) => san_entries.push(der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => san_entries.push(der_tlv(0x87, &v6.octets())),
            }
        }

        let mut ext_list = vec![
            // basicConstraints: CA = FALSE (critical)
            encode_x509_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            // keyUsage: digitalSignature (bit 0) (critical)
            encode_x509_ext(OID_KEY_USAGE, true, &der_bit_string(7, &[0x80])),
            // extKeyUsage: serverAuth
            encode_x509_ext(
                OID_EXT_KEY_USAGE,
                false,
                &der_seq(&[der_oid(OID_KP_SERVER_AUTH)]),
            ),
            // subjectAltName
            encode_x509_ext(OID_SUBJECT_ALT_NAME, false, &der_seq(&san_entries)),
            // subjectKeyIdentifier
            encode_x509_ext(OID_SUBJECT_KEY_ID, false, &der_octet_string(&leaf_ski)),
            // authorityKeyIdentifier: keyIdentifier [0] IMPLICIT
            encode_x509_ext(
                OID_AUTHORITY_KEY_ID,
                false,
                &der_seq(&[der_tlv(0x80, &self.key_id)]),
            ),
        ];

        if let Some(vid) = vlan_id {
            ext_list.push(encode_x509_ext(
                OID_OPENH2C_VLAN_ID,
                false,
                &der_octet_string(vid.as_bytes()),
            ));
        }

        let serial = random_positive_serial()?;
        let tbs = encode_tbs_certificate(
            &serial,
            &self.issuer_name_der,
            not_before_unix,
            not_after_unix,
            &subject_der,
            &leaf_spki,
            &der_seq(&ext_list),
        );
        let cert_der = sign_tbs_certificate(&kp, &tbs)?;
        let cert_pem = encode_pem("CERTIFICATE", &cert_der);

        Ok(IssuedX509Cert {
            cert_der,
            cert_pem,
            dns_sans,
            ip_sans,
            not_before_unix,
            not_after_unix,
        })
    }

    /// Verify a [`ZeroKnowledgeCertRequest`] (`Ed448 + SLH-DSA-SHAKE-256f` proof-of-possession)
    /// and issue a MITM-proof TLS certificate strictly scoped to `*.<vlan_prefix>.home.arpa`.
    pub fn issue_zero_knowledge_home_cert(
        &self,
        req: &ZeroKnowledgeCertRequest,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<IssuedX509Cert> {
        req.verify(now_unix)?;
        let endpoints = HomeArpaEndpoints::for_vlan_id(&req.payload.vlan_id);
        let not_before = now_unix.saturating_sub(300);
        let not_after = now_unix.saturating_add(ttl_secs);
        self.sign_tls_server_cert(
            &req.payload.leaf_p256_public_point,
            endpoints.global_ca_dns_sans(),
            Vec::new(),
            Some(&req.payload.vlan_id),
            not_before,
            not_after,
        )
    }

    /// Serialize secret CA state to canonical CBOR for atomic persistence.
    pub fn to_secret_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Restore secret CA state from CBOR bytes.
    pub fn from_secret_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }

    /// Load an external X.509v3 Root or Intermediate Issuing CA (such as `OpenH2C Home Cloud Issuing CA R1`)
    /// from PEM-encoded certificate and ECDSA P-256 PKCS#8 private key strings, preserving its exact
    /// DER Subject Distinguished Name (`issuer_name_der`) and Subject Key Identifier (`key_id`).
    pub fn from_external_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let root_cert_der = decode_first_pem_block(cert_pem, "CERTIFICATE")?;
        let raw_key_der = decode_first_pem_block(key_pem, "PRIVATE KEY")?;

        let (subject_der, cert_pub_point, maybe_ski) = parse_x509_ca_der_fields(&root_cert_der)?;
        let pkcs8_der = if EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &raw_key_der)
            .is_ok()
        {
            raw_key_der
        } else {
            let scalar_32 = extract_p256_private_scalar(&raw_key_der)?;
            build_p256_pkcs8_v1_with_pubkey(&scalar_32, &cert_pub_point)
        };

        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der)
            .map_err(|_| H2cError::Crypto("invalid ECDSA P-256 Issuing CA private key".to_string()))?;
        if kp.public_key().as_ref() != cert_pub_point.as_slice() {
            return Err(H2cError::KeyBindingMismatch(
                "Issuing CA private key does not match Issuing CA certificate public key",
            ));
        }

        let key_id = maybe_ski.unwrap_or_else(|| compute_ski(&cert_pub_point));
        Ok(Self {
            common_name: "OpenH2C Home Cloud Issuing CA R1".to_string(),
            organization: "OpenH2C Foundation".to_string(),
            pkcs8_der,
            issuer_name_der: subject_der,
            key_id,
            root_cert_der,
            root_cert_pem: cert_pem.trim().to_string() + "\n",
        })
    }
}

/// Unsigned payload of [`ZeroKnowledgeCertRequest`] submitted to `ca.openh2c.org`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroKnowledgeCertRequestPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    pub root_public_key: HybridRootPublicKey,
    pub leaf_p256_public_point: Vec<u8>,
    pub requested_at_unix: u64,
}

/// Post-quantum proof-of-possession certificate signing request submitted to `ca.openh2c.org`.
///
/// Reveals neither the home's cleartext `#domain` name nor its TLS private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroKnowledgeCertRequest {
    pub payload: ZeroKnowledgeCertRequestPayload,
    pub signature: HybridRootSignature,
}

impl ZeroKnowledgeCertRequest {
    /// Sign a zero-knowledge CSR for `leaf_key` using `#my-home`'s [`RootIdentity`].
    pub fn sign(
        home_root: &RootIdentity,
        leaf_key: &TlsLeafKeyMaterial,
        requested_at_unix: u64,
    ) -> Result<Self> {
        let payload = ZeroKnowledgeCertRequestPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: *home_root.vlan_id(),
            root_public_key: home_root.public_key().clone(),
            leaf_p256_public_point: leaf_key.public_point.clone(),
            requested_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = home_root.sign_root(ZK_CERT_REQ_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Verify the `Ed448 + SLH-DSA-SHAKE-256f` proof-of-possession signature and freshness window.
    pub fn verify(&self, now_unix: u64) -> Result<()> {
        if self.payload.leaf_p256_public_point.len() != 65
            || self.payload.leaf_p256_public_point[0] != 0x04
        {
            return Err(H2cError::Crypto(
                "CSR leaf_p256_public_point must be 65-byte uncompressed P-256 point".to_string(),
            ));
        }
        if self.payload.requested_at_unix > now_unix.saturating_add(300) {
            return Err(H2cError::NotYetValid {
                now: now_unix,
                not_before: self.payload.requested_at_unix,
            });
        }
        if now_unix > self.payload.requested_at_unix.saturating_add(900) {
            return Err(H2cError::Expired {
                now: now_unix,
                expires_at: self.payload.requested_at_unix + 900,
            });
        }
        let derived_vlan = VlanId::from_root_public_key(&self.payload.root_public_key)?;
        if derived_vlan != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        let encoded = to_canonical_cbor(&self.payload)?;
        self.payload
            .root_public_key
            .verify(ZK_CERT_REQ_CTX, &encoded, &self.signature)
    }
}

// ============================================================================
// Minimal RFC 5280 ASN.1 DER Encoding Helpers (`#![forbid(unsafe_code)]`)
// ============================================================================

fn sign_tbs_certificate(kp: &EcdsaKeyPair, tbs_der: &[u8]) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let sig = kp
        .sign(&rng, tbs_der)
        .map_err(|_| H2cError::Crypto("X.509 ECDSA-P256 signing failed".to_string()))?;
    let alg_id = der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]);
    Ok(der_seq(&[
        tbs_der.to_vec(),
        alg_id,
        der_bit_string(0, sig.as_ref()),
    ]))
}

fn encode_tbs_certificate(
    serial_positive: &[u8],
    issuer_der: &[u8],
    not_before_unix: u64,
    not_after_unix: u64,
    subject_der: &[u8],
    spki_der: &[u8],
    extensions_seq_der: &[u8],
) -> Vec<u8> {
    let version_v3 = der_tlv(0xa0, &der_u8_int(2));
    let serial_int = der_positive_int(serial_positive);
    let sig_alg = der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]);
    let validity = der_seq(&[
        encode_asn1_time(not_before_unix),
        encode_asn1_time(not_after_unix),
    ]);
    let exts_explicit = der_tlv(0xa3, extensions_seq_der);

    der_seq(&[
        version_v3,
        serial_int,
        sig_alg,
        issuer_der.to_vec(),
        validity,
        subject_der.to_vec(),
        spki_der.to_vec(),
        exts_explicit,
    ])
}

fn encode_p256_spki(uncompressed_point: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
    der_seq(&[alg, der_bit_string(0, uncompressed_point)])
}

fn encode_x500_name(cn: &str, org: &str) -> Vec<u8> {
    let rdn_org = der_set(&[der_seq(&[
        der_oid(OID_ORGANIZATION),
        der_utf8_string(org),
    ])]);
    let rdn_cn = der_set(&[der_seq(&[der_oid(OID_COMMON_NAME), der_utf8_string(cn)])]);
    der_seq(&[rdn_org, rdn_cn])
}

fn encode_x509_ext(oid: &[u8], critical: bool, extn_value_der: &[u8]) -> Vec<u8> {
    if critical {
        der_seq(&[
            der_oid(oid),
            der_bool(true),
            der_octet_string(extn_value_der),
        ])
    } else {
        der_seq(&[der_oid(oid), der_octet_string(extn_value_der)])
    }
}

fn compute_ski(pub_point: &[u8]) -> [u8; 20] {
    let hash = Sha256::digest(pub_point);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[..20]);
    out
}

fn random_positive_serial() -> Result<[u8; 16]> {
    let mut s = random_array::<16>()?;
    s[0] &= 0x7f;
    if s[0] == 0 {
        s[0] = 0x01;
    }
    Ok(s)
}

/// Convert UNIX timestamp into RFC 5280 §4.1.2.5 `UTCTime` (`< 2050`) or `GeneralizedTime` (`>= 2050`).
fn encode_asn1_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    if (1950..2050).contains(&y) {
        let yy = (y % 100) as u64;
        let s = format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!("{y:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(0x18, s.as_bytes()) // GeneralizedTime
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn der_u8_int(val: u8) -> Vec<u8> {
    if val & 0x80 != 0 {
        der_tlv(0x02, &[0x00, val])
    } else {
        der_tlv(0x02, &[val])
    }
}

fn der_positive_int(bytes: &[u8]) -> Vec<u8> {
    let stripped = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0],
    };
    if stripped[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(1 + stripped.len());
        padded.push(0x00);
        padded.extend_from_slice(stripped);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, stripped)
    }
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn decode_first_pem_block(pem: &str, expected_label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start_idx = pem
        .find(&begin)
        .ok_or_else(|| H2cError::Serialization(format!("missing `{begin}` header")))?
        + begin.len();
    let rest = &pem[start_idx..];
    let end_idx = rest
        .find(&end)
        .ok_or_else(|| H2cError::Serialization(format!("missing `{end}` footer")))?;
    let b64_clean: String = rest[..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    BASE64_STANDARD
        .decode(b64_clean.as_bytes())
        .map_err(|e| H2cError::Serialization(format!("invalid PEM base64: {e}")))
}

/// Read one ASN.1 DER TLV at `input`, returning `(tag, header_plus_value_slice, value_slice, remainder)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(H2cError::Serialization("truncated ASN.1 DER TLV".to_string()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (hdr_len, content_len) = if (len_byte & 0x80) == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(H2cError::Serialization("invalid ASN.1 DER length".to_string()));
        }
        let mut acc = 0usize;
        for &b in &input[2..2 + num_octets] {
            acc = (acc << 8) | usize::from(b);
        }
        (2 + num_octets, acc)
    };
    let total = hdr_len
        .checked_add(content_len)
        .ok_or_else(|| H2cError::Serialization("ASN.1 DER length overflow".to_string()))?;
    if input.len() < total {
        return Err(H2cError::Serialization("ASN.1 DER value truncated".to_string()));
    }
    Ok((
        tag,
        &input[..total],
        &input[hdr_len..total],
        &input[total..],
    ))
}

/// Extract `(subject_name_full_tlv, uncompressed_p256_pub_65b, optional_20b_ski)` from X.509 DER.
fn parse_x509_ca_der_fields(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Option<[u8; 20]>)> {
    let (t_cert, _, cert_body, _) = read_der_tlv(cert_der)?;
    if t_cert != 0x30 {
        return Err(H2cError::Serialization("X.509 cert is not SEQUENCE".to_string()));
    }
    let (t_tbs, _, mut cursor, _) = read_der_tlv(cert_body)?;
    if t_tbs != 0x30 {
        return Err(H2cError::Serialization("TBSCertificate is not SEQUENCE".to_string()));
    }

    // Optional [0] EXPLICIT version (0xa0)
    let (first_tag, _, _, after_first) = read_der_tlv(cursor)?;
    if first_tag == 0xa0 {
        cursor = after_first;
        // serialNumber
        let (_, _, _, c) = read_der_tlv(cursor)?;
        cursor = c;
    } else {
        // first element WAS serialNumber
        cursor = after_first;
    }
    // signature AlgorithmIdentifier
    let (_, _, _, c) = read_der_tlv(cursor)?;
    cursor = c;
    // issuer Name
    let (_, _, _, c) = read_der_tlv(cursor)?;
    cursor = c;
    // validity
    let (_, _, _, c) = read_der_tlv(cursor)?;
    cursor = c;
    // subject Name (keep complete TLV!)
    let (t_subj, subj_tlv, _, c) = read_der_tlv(cursor)?;
    if t_subj != 0x30 {
        return Err(H2cError::Serialization("X.509 subject is not SEQUENCE".to_string()));
    }
    let subject_der = subj_tlv.to_vec();
    cursor = c;

    // subjectPublicKeyInfo SEQUENCE -> [alg_seq, BIT STRING]
    let (t_spki, _, spki_body, mut tail) = read_der_tlv(cursor)?;
    if t_spki != 0x30 {
        return Err(H2cError::Serialization("SPKI is not SEQUENCE".to_string()));
    }
    let (_, _, _, spki_rest) = read_der_tlv(spki_body)?;
    let (t_bs, _, bs_val, _) = read_der_tlv(spki_rest)?;
    if t_bs != 0x03 || bs_val.len() != 66 || bs_val[0] != 0x00 || bs_val[1] != 0x04 {
        return Err(H2cError::Crypto(
            "Issuing CA SPKI must be uncompressed ECDSA P-256 (65-byte point)".to_string(),
        ));
    }
    let pub_point = bs_val[1..].to_vec();

    // Walk remaining optional fields in TBSCertificate for [3] EXPLICIT Extensions (0xa3)
    let mut found_ski = None;
    while !tail.is_empty() {
        let (tag, _, val, next_tail) = read_der_tlv(tail)?;
        tail = next_tail;
        if tag == 0xa3 {
            let (t_eseq, _, mut exts_cur, _) = read_der_tlv(val)?;
            if t_eseq == 0x30 {
                while !exts_cur.is_empty() {
                    let (t_ext, _, ext_body, next_ext) = read_der_tlv(exts_cur)?;
                    exts_cur = next_ext;
                    if t_ext != 0x30 {
                        continue;
                    }
                    let (t_oid, _, oid_val, ext_rest) = read_der_tlv(ext_body)?;
                    if t_oid == 0x06 && oid_val == OID_SUBJECT_KEY_ID && !ext_rest.is_empty() {
                        let (nt, _, nv, nr) = read_der_tlv(ext_rest)?;
                        let oct_val = if nt == 0x01 && !nr.is_empty() {
                            let (_, _, v2, _) = read_der_tlv(nr)?;
                            v2
                        } else {
                            nv
                        };
                        if let Ok((0x04, _, ski_bytes, _)) = read_der_tlv(oct_val)
                            && let Ok(arr) = <[u8; 20]>::try_from(ski_bytes)
                        {
                            found_ski = Some(arr);
                        }
                    }
                }
            }
        }
    }

    Ok((subject_der, pub_point, found_ski))
}

fn extract_p256_private_scalar(pkcs8_der: &[u8]) -> Result<[u8; 32]> {
    // PKCS#8 PrivateKeyInfo ::= SEQUENCE { version INTEGER, alg SEQUENCE, privateKey OCTET STRING }
    let (0x30, _, body, _) = read_der_tlv(pkcs8_der)? else {
        return Err(H2cError::Serialization("PKCS#8 is not SEQUENCE".to_string()));
    };
    let (_, _, _, r1) = read_der_tlv(body)?; // version
    let (_, _, _, r2) = read_der_tlv(r1)?; // privateKeyAlgorithm
    let (0x04, _, ec_priv_der, _) = read_der_tlv(r2)? else {
        return Err(H2cError::Serialization("PKCS#8 privateKey missing".to_string()));
    };
    // RFC 5915 ECPrivateKey ::= SEQUENCE { version INTEGER(1), privateKey OCTET STRING (32B), ... }
    let (0x30, _, ec_body, _) = read_der_tlv(ec_priv_der)? else {
        return Err(H2cError::Serialization("ECPrivateKey is not SEQUENCE".to_string()));
    };
    let (_, _, _, er1) = read_der_tlv(ec_body)?;
    let (0x04, _, d_bytes, _) = read_der_tlv(er1)? else {
        return Err(H2cError::Serialization("ECPrivateKey scalar missing".to_string()));
    };
    <[u8; 32]>::try_from(d_bytes)
        .map_err(|_| H2cError::Crypto("ECDSA P-256 private scalar must be 32 bytes".to_string()))
}

fn build_p256_pkcs8_v1_with_pubkey(scalar_32: &[u8; 32], pub_point_65: &[u8]) -> Vec<u8> {
    let pub_explicit = der_tlv(0xa1, &der_bit_string(0, pub_point_65));
    let ec_priv = der_seq(&[der_u8_int(1), der_octet_string(scalar_32), pub_explicit]);
    let alg = der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
    der_seq(&[der_u8_int(0), alg, der_octet_string(&ec_priv)])
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn zero_knowledge_ca_scopes_sans_to_vlan_id_and_blocks_cross_home_mitm() {
        let openh2c_ca = X509CaAuthority::generate(
            "OpenH2C Global Root CA",
            "OpenH2C Foundation",
            T0 - 86_400,
            T0 + 86_400 * 3650,
        )
        .unwrap();

        let home_alice = RootIdentity::generate().unwrap();
        let home_bob = RootIdentity::generate().unwrap();
        let alice_leaf = TlsLeafKeyMaterial::generate().unwrap();

        // Bob tries to forge a CSR claiming Alice's VlanId -> rejected!
        let mut forged = ZeroKnowledgeCertRequest::sign(&home_bob, &alice_leaf, T0).unwrap();
        forged.payload.vlan_id = *home_alice.vlan_id();
        assert!(
            openh2c_ca
                .issue_zero_knowledge_home_cert(&forged, T0, 86_400 * 90)
                .is_err()
        );

        // Alice submits her valid zero-knowledge CSR -> issued cert strictly scoped to Alice's VlanId prefix!
        let valid_csr = ZeroKnowledgeCertRequest::sign(&home_alice, &alice_leaf, T0).unwrap();
        let issued = openh2c_ca
            .issue_zero_knowledge_home_cert(&valid_csr, T0, 86_400 * 90)
            .unwrap();

        let alice_endpoints = HomeArpaEndpoints::for_vlan_id(home_alice.vlan_id());
        let bob_endpoints = HomeArpaEndpoints::for_vlan_id(home_bob.vlan_id());
        assert_eq!(issued.dns_sans, alice_endpoints.global_ca_dns_sans());
        assert!(!issued.dns_sans.contains(&"s3.home.arpa".to_string()));
        assert!(!issued.dns_sans.contains(&bob_endpoints.s3_global_ca));
        assert!(issued.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    }
}
