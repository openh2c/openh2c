//! OpenH2C (`openh2c.org`) Zero-Knowledge Global Root Zone Registration, Private `NS` Delegation,
//! Expiration/Renewal Governance, Signed Tree Head (STH) Witness Checkpoints, and Signed Provider Directory.
//!
//! ## Privacy-First Home `#domain` Architecture
//! Because OpenH2C `#<label>` names (e.g. `#my-home`) represent private residential networks,
//! **`openh2c.org` and `log.openh2c.org` never receive, store, or expose cleartext `#domain` names**:
//! - Every [`RootZoneClaim`] commits only to a blinded 256-bit `BLAKE3` commitment
//!   ([`DomainCommitment`]) and encrypts its delegated VPN provider `NS` records (`encrypted_ns`)
//!   with `XChaCha20-Poly1305` under a domain-derived AEAD key (`H2C-v1-PRIVATE-DOMAIN-NS-KEY`).
//! - Public witnesses and transparency-log auditors verify `Ed448 + SLH-DSA-SHAKE-256f` signatures,
//!   anti-hijacking ownership continuity, 30-day renewal grace rules, and hash-chain integrity
//!   without being able to enumerate or scrape home `#domain` names.
//! - Only a resolver or user who already knows `#my-home` can compute its [`DomainCommitment`] and
//!   decrypt its delegated VPN provider `NS` records in volatile memory.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::SocketAddr,
    str::FromStr,
};

use base64::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        HybridOpKeypair, HybridOpPublicKey, HybridOpSignature, HybridRootPublicKey,
        HybridRootSignature,
        aead::{AEAD_TAG_LEN, XCHACHA_NONCE_LEN, open, seal_random_nonce},
        hash::domain_hash,
        sign::{ED448_KEY_LEN, SLH_DSA_PK_LEN},
    },
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::{H2cDomain, VlanId},
    routing::VpnTransport,
};

/// Exact byte length of a concatenated `Ed448` (57B) + `SLH-DSA-SHAKE-256f` (64B) root public key.
pub const COMPACT_ROOT_PK_LEN: usize = ED448_KEY_LEN + SLH_DSA_PK_LEN; // 121 bytes

/// Grace period (30 days in seconds) after `expires_at_unix` during which *only* the existing
/// domain owner's `RootIdentity` may renew `#domain`. Once `now >= expires_at + RENEWAL_GRACE_PERIOD_SECS`,
/// an unrenewed `#domain` is released back to the global pool for new registration.
pub const RENEWAL_GRACE_PERIOD_SECS: u64 = 30 * 86_400;

/// `BLAKE3` key-derivation context used to blind `#<label>` names into a 32-byte [`DomainCommitment`].
pub const DOMAIN_COMMITMENT_CTX: &str = "H2C-v1-PRIVATE-DOMAIN-COMMITMENT";
/// `BLAKE3` key-derivation context used to derive the 256-bit `XChaCha20-Poly1305` key encrypting `NS` records.
pub const DOMAIN_NS_ENVELOPE_CTX: &str = "H2C-v1-PRIVATE-DOMAIN-NS-KEY";

/// Domain-separation context for [`RootZoneClaim`] owner signatures.
pub const ROOT_ZONE_CLAIM_CTX: &[u8] = b"H2C-v1-ROOT-ZONE-CLAIM";
/// Domain-separation context for OpenH2C Registry [`SignedTreeHead`] signatures.
pub const REGISTRY_STH_SIGNING_CTX: &[u8] = b"H2C-v1-OPENH2C-STH";
/// Domain-separation context for independent VPN provider witness cosignatures on [`SignedTreeHead`].
pub const WITNESS_STH_SIGNING_CTX: &[u8] = b"H2C-v1-WITNESS-STH";
/// Domain-separation context for OpenH2C [`SignedProviderDirectory`] signatures.
pub const PROVIDER_DIR_SIGNING_CTX: &[u8] = b"H2C-v1-PROVIDER-DIRECTORY";

const ROOT_ZONE_PROTOCOL_VERSION: u8 = 1;

/// Blinded 256-bit `BLAKE3` commitment to a private `#<label>` home domain.
///
/// Serializes as a 64-character lowercase hexadecimal string so both CBOR and JSON maps/APIs
/// handle commitments uniformly without ever exposing the cleartext `#domain`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainCommitment([u8; 32]);

impl DomainCommitment {
    /// Deterministically compute the blinded 32-byte commitment for `domain` (e.g. `#my-home`).
    #[must_use]
    pub fn from_domain(domain: &H2cDomain) -> Self {
        Self(domain_hash(
            DOMAIN_COMMITMENT_CTX,
            &[domain.as_str().as_bytes()],
        ))
    }

    /// Wrap raw 32-byte commitment digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for DomainCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl FromStr for DomainCommitment {
    type Err = H2cError;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.len() != 64 {
            return Err(H2cError::InvalidDomain(format!(
                "DomainCommitment must be 64 hex chars (32 bytes), got {} chars",
                trimmed.len()
            )));
        }
        let decoded = hex::decode(trimmed).map_err(|e| {
            H2cError::InvalidDomain(format!("invalid DomainCommitment hex `{trimmed}`: {e}"))
        })?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| H2cError::InvalidDomain("DomainCommitment must be 32 bytes".to_string()))?;
        Ok(Self(arr))
    }
}

impl TryFrom<String> for DomainCommitment {
    type Error = H2cError;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<DomainCommitment> for String {
    fn from(c: DomainCommitment) -> Self {
        c.to_string()
    }
}

/// Derive the 256-bit `XChaCha20-Poly1305` envelope key protecting `#domain`'s delegated `NS` records.
#[must_use]
pub fn compute_domain_ns_key(domain: &H2cDomain) -> [u8; 32] {
    domain_hash(DOMAIN_NS_ENVELOPE_CTX, &[domain.as_str().as_bytes()])
}

impl HybridRootPublicKey {
    /// Pack this hybrid root public key (`Ed448` 57B + `SLH-DSA-SHAKE-256f` 64B) into 121 raw bytes.
    pub fn to_compact_bytes(&self) -> Result<[u8; COMPACT_ROOT_PK_LEN]> {
        self.validate()?;
        let mut out = [0u8; COMPACT_ROOT_PK_LEN];
        out[0..ED448_KEY_LEN].copy_from_slice(&self.ed448);
        out[ED448_KEY_LEN..COMPACT_ROOT_PK_LEN].copy_from_slice(&self.slh_dsa);
        Ok(out)
    }

    /// Unpack and validate a 121-byte compact hybrid root public key.
    pub fn from_compact_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COMPACT_ROOT_PK_LEN {
            return Err(H2cError::Crypto(format!(
                "compact HybridRootPublicKey must be {COMPACT_ROOT_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let pk = Self {
            ed448: bytes[0..ED448_KEY_LEN].to_vec(),
            slh_dsa: bytes[ED448_KEY_LEN..COMPACT_ROOT_PK_LEN].to_vec(),
        };
        pk.validate()?;
        Ok(pk)
    }
}

/// Format `#my-home`'s 121-byte post-quantum [`HybridRootPublicKey`] into a single-string
/// RFC 1035 DNS `TXT` value (`"v=h2c1; pk=<164-char-base64>; vlan=<64-char-hex>"`, 246 bytes <= 255).
pub fn format_h2c_dns_txt(root_pk: &HybridRootPublicKey) -> Result<String> {
    let compact = root_pk.to_compact_bytes()?;
    let vlan_id = VlanId::from_root_public_key(root_pk)?;
    let b64 = BASE64_STANDARD.encode(compact);
    Ok(format!("v=h2c1; pk={b64}; vlan={vlan_id}"))
}

/// Parse and cryptographically validate a DNS `TXT` value formatted by [`format_h2c_dns_txt`].
pub fn parse_h2c_dns_txt(txt: &str) -> Result<(HybridRootPublicKey, VlanId)> {
    let mut version_ok = false;
    let mut pk_b64: Option<&str> = None;
    let mut claimed_vlan: Option<VlanId> = None;

    for part in txt.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim() {
            "v" if v.trim() == "h2c1" => version_ok = true,
            "pk" => pk_b64 = Some(v.trim()),
            "vlan" => {
                claimed_vlan = Some(v.trim().parse()?);
            }
            _ => {}
        }
    }

    if !version_ok {
        return Err(H2cError::Serialization(
            "missing `v=h2c1` tag in H2C DNS TXT record".to_string(),
        ));
    }
    let raw_b64 = pk_b64.ok_or_else(|| {
        H2cError::Serialization("missing `pk=` attribute in H2C DNS TXT record".to_string())
    })?;
    let decoded = BASE64_STANDARD
        .decode(raw_b64)
        .map_err(|e| H2cError::Serialization(format!("invalid Base64 in H2C DNS TXT `pk`: {e}")))?;
    let root_pk = HybridRootPublicKey::from_compact_bytes(&decoded)?;
    let derived_vlan = VlanId::from_root_public_key(&root_pk)?;

    if let Some(expected) = claimed_vlan
        && expected != derived_vlan
    {
        return Err(H2cError::VlanIdMismatch);
    }

    Ok((root_pk, derived_vlan))
}

/// Authoritative VPN provider DNS nameserver delegation (`NS` + glue socket endpoints) in the OpenH2C Root Zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedProviderNs {
    /// DNS nameserver hostname (e.g. `"ns1.provider-alpha.net"`).
    pub ns_hostname: String,
    /// Glue IPv4/IPv6 DNS socket endpoints (`ip:port`, port 53 in production or custom port in testbeds).
    pub glue_endpoints: Vec<SocketAddr>,
}

impl DelegatedProviderNs {
    /// Validate non-empty nameserver hostname and glue endpoints.
    pub fn validate(&self) -> Result<()> {
        let host = self.ns_hostname.trim().trim_end_matches('.');
        if host.is_empty() {
            return Err(H2cError::InvalidDomain(
                "DelegatedProviderNs ns_hostname cannot be empty".to_string(),
            ));
        }
        if self.glue_endpoints.is_empty() {
            return Err(H2cError::InvalidAddress(format!(
                "DelegatedProviderNs `{host}` requires at least one glue endpoint"
            )));
        }
        Ok(())
    }
}

/// Lifecycle state of a blinded `#domain` commitment in the OpenH2C Root Zone at a given timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainRegistrationState {
    /// Active and resolved in Root DNS (`now < expires_at_unix`).
    Active,
    /// Expired from DNS resolution, but reserved exclusively for owner renewal
    /// (`expires_at_unix <= now < expires_at_unix + RENEWAL_GRACE_PERIOD_SECS`).
    RenewalGracePeriod,
    /// Released back to the global pool (`now >= expires_at_unix + RENEWAL_GRACE_PERIOD_SECS`).
    ReleasedExpired,
}

/// Zero-knowledge availability response for a blinded [`DomainCommitment`] (`api.openh2c.org`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainAvailabilityStatus {
    pub domain_commitment: DomainCommitment,
    /// `true` if the commitment has never been registered or has passed its 30-day renewal grace period.
    pub available: bool,
    pub state: Option<DomainRegistrationState>,
    pub expires_at_unix: Option<u64>,
    pub grace_ends_at_unix: Option<u64>,
}

/// Unsigned payload of a privacy-preserving global OpenH2C [`RootZoneClaim`].
///
/// Notice that neither `#domain` nor `DelegatedProviderNs` appears in cleartext:
/// - `domain_commitment` is a blinded 256-bit `BLAKE3` digest.
/// - `encrypted_ns` is an `XChaCha20-Poly1305` ciphertext decryptable only by someone who already
///   knows the exact `#domain` string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootZoneClaimPayload {
    pub version: u8,
    /// Blinded 32-byte `BLAKE3` commitment to `#<label>` (`DomainCommitment::from_domain`).
    pub domain_commitment: DomainCommitment,
    pub vlan_id: VlanId,
    pub root_public_key: HybridRootPublicKey,
    /// Optional registrar ID of the accredited VPN provider submitting this claim/renewal.
    #[serde(default)]
    pub registrar_id: Option<String>,
    /// 24-byte `XChaCha20-Poly1305` nonce for `encrypted_ns`.
    pub ns_nonce: [u8; XCHACHA_NONCE_LEN],
    /// `XChaCha20-Poly1305` encrypted CBOR `Vec<DelegatedProviderNs>` (AAD = `domain_commitment`).
    pub encrypted_ns: Vec<u8>,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Post-quantum root-signed private registration, renewal, or provider-transfer record in OpenH2C.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootZoneClaim {
    pub payload: RootZoneClaimPayload,
    pub signature: HybridRootSignature,
}

impl RootZoneClaim {
    /// Sign a privacy-preserving registration, renewal, or VPN-provider `NS` transfer for `domain`.
    pub fn sign_claim(
        root: &RootIdentity,
        domain: H2cDomain,
        delegated_ns: Vec<DelegatedProviderNs>,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        Self::sign_claim_with_registrar(
            root,
            domain,
            None,
            delegated_ns,
            sequence,
            issued_at_unix,
            expires_at_unix,
        )
    }

    /// Sign a privacy-preserving [`RootZoneClaim`] recording the submitting accredited `registrar_id`.
    pub fn sign_claim_with_registrar(
        root: &RootIdentity,
        domain: H2cDomain,
        registrar_id: Option<String>,
        delegated_ns: Vec<DelegatedProviderNs>,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        if delegated_ns.is_empty() {
            return Err(H2cError::MissingTrunkEndpoint);
        }
        for ns in &delegated_ns {
            ns.validate()?;
        }

        let domain_commitment = DomainCommitment::from_domain(&domain);
        let ns_key = compute_domain_ns_key(&domain);
        let ns_plaintext = to_canonical_cbor(&delegated_ns)?;
        let (ns_nonce, encrypted_ns) =
            seal_random_nonce(&ns_key, domain_commitment.as_bytes(), &ns_plaintext)?;

        let payload = RootZoneClaimPayload {
            version: ROOT_ZONE_PROTOCOL_VERSION,
            domain_commitment,
            vlan_id: *root.vlan_id(),
            root_public_key: root.public_key().clone(),
            registrar_id,
            ns_nonce,
            encrypted_ns,
            sequence,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(ROOT_ZONE_CLAIM_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Decrypt and validate the private delegated VPN provider `NS` records given `domain` (`#my-home`).
    pub fn decrypt_delegated_ns(&self, domain: &H2cDomain) -> Result<Vec<DelegatedProviderNs>> {
        let expected_commitment = DomainCommitment::from_domain(domain);
        if expected_commitment != self.payload.domain_commitment {
            return Err(H2cError::KeyBindingMismatch(
                "domain does not match blinded RootZoneClaim domain_commitment",
            ));
        }
        let ns_key = compute_domain_ns_key(domain);
        let plaintext = open(
            &ns_key,
            &self.payload.ns_nonce,
            self.payload.domain_commitment.as_bytes(),
            &self.payload.encrypted_ns,
        )?;
        let ns_list: Vec<DelegatedProviderNs> = from_cbor_bytes(&plaintext)?;
        if ns_list.is_empty() {
            return Err(H2cError::MissingTrunkEndpoint);
        }
        for ns in &ns_list {
            ns.validate()?;
        }
        Ok(ns_list)
    }

    /// Evaluate the registration lifecycle state of this claim at `now_unix`.
    #[must_use]
    pub fn registration_state(&self, now_unix: u64) -> DomainRegistrationState {
        if now_unix < self.payload.expires_at_unix {
            DomainRegistrationState::Active
        } else if now_unix
            < self
                .payload
                .expires_at_unix
                .saturating_add(RENEWAL_GRACE_PERIOD_SECS)
        {
            DomainRegistrationState::RenewalGracePeriod
        } else {
            DomainRegistrationState::ReleasedExpired
        }
    }

    /// Cryptographically verify the `Ed448 + SLH-DSA-SHAKE-256f` root signature, `VlanId` binding,
    /// encrypted NS envelope framing, and time window at `now_unix` (zero-knowledge of `#domain`).
    pub fn verify(&self, now_unix: u64) -> Result<()> {
        self.verify_signature_only()?;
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
        Ok(())
    }

    /// Verify cryptographic signature and structural invariants independent of wall-clock expiry
    /// (used when replaying historical log entries from genesis without knowing cleartext `#domain`s).
    pub fn verify_signature_only(&self) -> Result<()> {
        if self.payload.version != ROOT_ZONE_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(format!(
                "unsupported RootZoneClaim version {}",
                self.payload.version
            )));
        }
        if self.payload.issued_at_unix >= self.payload.expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: self.payload.issued_at_unix,
                expires_at: self.payload.expires_at_unix,
            });
        }
        if self.payload.encrypted_ns.len() <= AEAD_TAG_LEN {
            return Err(H2cError::MissingTrunkEndpoint);
        }

        let derived_id = VlanId::from_root_public_key(&self.payload.root_public_key)?;
        if derived_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        self.payload
            .root_public_key
            .verify(ROOT_ZONE_CLAIM_CTX, &encoded, &self.signature)
    }

    /// Encode to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        to_canonical_cbor(self)
    }

    /// Decode from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor_bytes(bytes)
    }
}

/// Single hash-chained entry in the OpenH2C (`log.openh2c.org`) Zero-Knowledge Root Zone Transparency Log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootLogEntry {
    pub index: u64,
    pub committed_at_unix: u64,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    pub claim: RootZoneClaim,
}

/// Verifiable append-only post-quantum transparency log compiling the OpenH2C Root Zone
/// using blinded [`DomainCommitment`] keys so private home `#domain`s are never enumerable.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootZoneLog {
    entries: Vec<RootLogEntry>,
    active_claims: BTreeMap<DomainCommitment, RootZoneClaim>,
}

impl RootZoneLog {
    /// Create an empty genesis OpenH2C Root Zone log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current head digest of the append-only transparency chain (`[0u8; 32]` at genesis).
    #[must_use]
    pub fn head_hash(&self) -> [u8; 32] {
        self.entries.last().map_or([0u8; 32], |e| e.entry_hash)
    }

    /// Number of entries committed to the transparency log (`tree_size`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no claims have been committed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borrow all historical log entries (each containing only blinded commitments & encrypted NS envelopes).
    #[must_use]
    pub fn entries(&self) -> &[RootLogEntry] {
        &self.entries
    }

    /// Look up a [`RootZoneClaim`] by its blinded 32-byte [`DomainCommitment`] (zero-knowledge).
    #[must_use]
    pub fn lookup_by_commitment(&self, commitment: &DomainCommitment) -> Option<&RootZoneClaim> {
        self.active_claims.get(commitment)
    }

    /// Look up the current [`RootZoneClaim`] for an extensionless `#domain` by computing its
    /// [`DomainCommitment`] in memory without storing `#domain`.
    #[must_use]
    pub fn lookup(&self, domain: &H2cDomain) -> Option<&RootZoneClaim> {
        let commitment = DomainCommitment::from_domain(domain);
        self.active_claims.get(&commitment)
    }

    /// Evaluate zero-knowledge availability and lifecycle status for a blinded [`DomainCommitment`].
    #[must_use]
    pub fn check_availability(
        &self,
        commitment: &DomainCommitment,
        now_unix: u64,
    ) -> DomainAvailabilityStatus {
        let Some(claim) = self.active_claims.get(commitment) else {
            return DomainAvailabilityStatus {
                domain_commitment: *commitment,
                available: true,
                state: None,
                expires_at_unix: None,
                grace_ends_at_unix: None,
            };
        };

        let state = claim.registration_state(now_unix);
        let grace_ends = claim
            .payload
            .expires_at_unix
            .saturating_add(RENEWAL_GRACE_PERIOD_SECS);
        DomainAvailabilityStatus {
            domain_commitment: *commitment,
            available: state == DomainRegistrationState::ReleasedExpired,
            state: Some(state),
            expires_at_unix: Some(claim.payload.expires_at_unix),
            grace_ends_at_unix: Some(grace_ends),
        }
    }

    /// Borrow all tracked blinded [`DomainCommitment`] claims in the OpenH2C Root Zone.
    #[must_use]
    pub fn active_claims(&self) -> &BTreeMap<DomainCommitment, RootZoneClaim> {
        &self.active_claims
    }

    /// Count how many unique blinded domain commitments are currently in `Active` state at `now_unix`.
    #[must_use]
    pub fn active_commitment_count(&self, now_unix: u64) -> usize {
        self.active_claims
            .values()
            .filter(|c| c.registration_state(now_unix) == DomainRegistrationState::Active)
            .count()
    }

    /// Verify and append a blinded `#domain` registration, renewal, VPN-provider transfer, or
    /// post-grace re-registration to the OpenH2C Root Zone:
    /// - During `Active` or `RenewalGracePeriod`, **only** the incumbent `RootIdentity` (`vlan_id`)
    ///   can update or renew the commitment, and `sequence` must strictly increase.
    /// - Once `ReleasedExpired` (`now_unix >= prev.expires_at_unix + RENEWAL_GRACE_PERIOD_SECS`),
    ///   the abandoned commitment is released back to the global pool and a new `RootIdentity` may claim it.
    pub fn append_claim(&mut self, claim: RootZoneClaim, now_unix: u64) -> Result<RootLogEntry> {
        claim.verify(now_unix)?;

        if let Some(existing) = self.active_claims.get(&claim.payload.domain_commitment) {
            match existing.registration_state(now_unix) {
                DomainRegistrationState::Active | DomainRegistrationState::RenewalGracePeriod => {
                    if existing.payload.vlan_id != claim.payload.vlan_id {
                        return Err(H2cError::KeyBindingMismatch(
                            "OpenH2C domain commitment is actively registered (or in 30-day renewal grace) to a different RootPublicKey",
                        ));
                    }
                    if claim.payload.sequence <= existing.payload.sequence {
                        return Err(H2cError::StaleRouteSequence {
                            received: claim.payload.sequence,
                            last_seen: existing.payload.sequence,
                        });
                    }
                }
                DomainRegistrationState::ReleasedExpired => {
                    if existing.payload.vlan_id == claim.payload.vlan_id
                        && claim.payload.sequence <= existing.payload.sequence
                    {
                        return Err(H2cError::StaleRouteSequence {
                            received: claim.payload.sequence,
                            last_seen: existing.payload.sequence,
                        });
                    }
                }
            }
        }

        let index = self.entries.len() as u64;
        let prev_hash = self.head_hash();
        let claim_cbor = claim.to_cbor()?;
        let entry_hash = compute_log_entry_hash(index, now_unix, &prev_hash, &claim_cbor);

        let entry = RootLogEntry {
            index,
            committed_at_unix: now_unix,
            prev_hash,
            entry_hash,
            claim: claim.clone(),
        };
        self.active_claims
            .insert(claim.payload.domain_commitment, claim);
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Issue a post-quantum [`SignedTreeHead`] checkpoint for the current log state signed by
    /// the OpenH2C Registry's [`RootIdentity`] (`Ed448 + SLH-DSA-SHAKE-256f`).
    pub fn sign_tree_head(
        &self,
        registry_domain: impl Into<String>,
        registry_root: &RootIdentity,
        issued_at_unix: u64,
    ) -> Result<SignedTreeHead> {
        let payload = TreeHeadPayload {
            version: ROOT_ZONE_PROTOCOL_VERSION,
            registry_domain: registry_domain.into(),
            tree_size: self.entries.len() as u64,
            head_hash: self.head_hash(),
            issued_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let registry_signature = registry_root.sign_root(REGISTRY_STH_SIGNING_CTX, &encoded)?;
        Ok(SignedTreeHead {
            payload,
            registry_signature,
            witness_cosignatures: Vec::new(),
        })
    }

    /// Replay and audit the entire hash chain, ownership/grace-period transitions, and post-quantum
    /// signatures from genesis (completely zero-knowledge of cleartext `#domain` names).
    pub fn verify_full_chain(&self, _now_unix: u64) -> Result<[u8; 32]> {
        let mut prev_hash = [0u8; 32];
        let mut replayed: BTreeMap<DomainCommitment, RootZoneClaim> = BTreeMap::new();
        let mut prev_commit_time = 0u64;

        for (i, entry) in self.entries.iter().enumerate() {
            if entry.index != i as u64 || entry.prev_hash != prev_hash {
                return Err(H2cError::Crypto(
                    "OpenH2C Root Zone transparency log hash chain broken".to_string(),
                ));
            }
            if entry.committed_at_unix < prev_commit_time {
                return Err(H2cError::Crypto(
                    "OpenH2C Root Zone non-monotonic committed_at_unix timestamp".to_string(),
                ));
            }
            prev_commit_time = entry.committed_at_unix;

            entry.claim.verify_signature_only()?;
            if entry.committed_at_unix >= entry.claim.payload.expires_at_unix {
                return Err(H2cError::Expired {
                    now: entry.committed_at_unix,
                    expires_at: entry.claim.payload.expires_at_unix,
                });
            }

            let claim_cbor = entry.claim.to_cbor()?;
            let expected_hash = compute_log_entry_hash(
                entry.index,
                entry.committed_at_unix,
                &prev_hash,
                &claim_cbor,
            );
            if expected_hash != entry.entry_hash {
                return Err(H2cError::Crypto(
                    "OpenH2C Root Zone entry_hash mismatch".to_string(),
                ));
            }

            if let Some(incumbent) = replayed.get(&entry.claim.payload.domain_commitment) {
                match incumbent.registration_state(entry.committed_at_unix) {
                    DomainRegistrationState::Active
                    | DomainRegistrationState::RenewalGracePeriod => {
                        if incumbent.payload.vlan_id != entry.claim.payload.vlan_id {
                            return Err(H2cError::VlanIdMismatch);
                        }
                        if entry.claim.payload.sequence <= incumbent.payload.sequence {
                            return Err(H2cError::StaleRouteSequence {
                                received: entry.claim.payload.sequence,
                                last_seen: incumbent.payload.sequence,
                            });
                        }
                    }
                    DomainRegistrationState::ReleasedExpired => {
                        if incumbent.payload.vlan_id == entry.claim.payload.vlan_id
                            && entry.claim.payload.sequence <= incumbent.payload.sequence
                        {
                            return Err(H2cError::StaleRouteSequence {
                                received: entry.claim.payload.sequence,
                                last_seen: incumbent.payload.sequence,
                            });
                        }
                    }
                }
            }
            replayed.insert(
                entry.claim.payload.domain_commitment,
                entry.claim.clone(),
            );
            prev_hash = entry.entry_hash;
        }
        Ok(prev_hash)
    }
}

fn compute_log_entry_hash(
    index: u64,
    committed_at_unix: u64,
    prev_hash: &[u8; 32],
    claim_cbor: &[u8],
) -> [u8; 32] {
    domain_hash(
        "H2C-v1-ROOT-LOG-ENTRY",
        &[
            &index.to_be_bytes(),
            &committed_at_unix.to_be_bytes(),
            prev_hash,
            claim_cbor,
        ],
    )
}

// ============================================================================
// Signed Tree Head (STH) Witness Checkpoints (`log.openh2c.org`)
// ============================================================================

/// Checkpoint payload summarizing the state of `RootZoneLog` at `tree_size`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHeadPayload {
    pub version: u8,
    pub registry_domain: String,
    pub tree_size: u64,
    pub head_hash: [u8; 32],
    pub issued_at_unix: u64,
}

/// Independent VPN provider witness cosignature (`Ed448 + ML-DSA-87`) attesting to a [`TreeHeadPayload`]
/// to prevent split-view equivocation by `log.openh2c.org`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    pub witness_id: String,
    pub witness_pk_fingerprint: [u8; 32],
    pub cosigned_at_unix: u64,
    pub signature: HybridOpSignature,
}

/// Post-quantum Signed Tree Head checkpoint published at `log.openh2c.org/v1/log/sth`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    pub payload: TreeHeadPayload,
    pub registry_signature: HybridRootSignature,
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

impl SignedTreeHead {
    /// Produce a [`WitnessCosignature`] over this STH using an independent VPN provider's witness keypair.
    pub fn create_witness_cosignature(
        &self,
        witness_id: impl Into<String>,
        witness_keys: &HybridOpKeypair,
        cosigned_at_unix: u64,
    ) -> Result<WitnessCosignature> {
        let encoded = to_canonical_cbor(&self.payload)?;
        let signature = witness_keys.sign(WITNESS_STH_SIGNING_CTX, &encoded)?;
        Ok(WitnessCosignature {
            witness_id: witness_id.into(),
            witness_pk_fingerprint: witness_keys.public_key().fingerprint(),
            cosigned_at_unix,
            signature,
        })
    }

    /// Verify and attach a [`WitnessCosignature`] from a known `witness_pk`.
    pub fn attach_verified_witness(
        &mut self,
        cosig: WitnessCosignature,
        witness_pk: &HybridOpPublicKey,
    ) -> Result<()> {
        if cosig.witness_pk_fingerprint != witness_pk.fingerprint() {
            return Err(H2cError::KeyBindingMismatch(
                "witness public key fingerprint mismatch",
            ));
        }
        let encoded = to_canonical_cbor(&self.payload)?;
        witness_pk.verify(WITNESS_STH_SIGNING_CTX, &encoded, &cosig.signature)?;

        self.witness_cosignatures
            .retain(|w| w.witness_id != cosig.witness_id);
        self.witness_cosignatures.push(cosig);
        Ok(())
    }

    /// Verify the OpenH2C Registry root signature and require at least `min_witness_quorum`
    /// distinct valid witness cosignatures from `trusted_witnesses`.
    pub fn verify_quorum(
        &self,
        registry_root_pk: &HybridRootPublicKey,
        trusted_witnesses: &[(String, HybridOpPublicKey)],
        min_witness_quorum: usize,
    ) -> Result<usize> {
        if self.payload.version != ROOT_ZONE_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(
                "unsupported SignedTreeHead version".to_string(),
            ));
        }
        let encoded = to_canonical_cbor(&self.payload)?;
        registry_root_pk.verify(REGISTRY_STH_SIGNING_CTX, &encoded, &self.registry_signature)?;

        let mut valid_witness_ids = BTreeSet::new();
        for cosig in &self.witness_cosignatures {
            if let Some((_, wpk)) = trusted_witnesses.iter().find(|(id, pk)| {
                id == &cosig.witness_id && pk.fingerprint() == cosig.witness_pk_fingerprint
            }) && wpk
                .verify(WITNESS_STH_SIGNING_CTX, &encoded, &cosig.signature)
                .is_ok()
            {
                valid_witness_ids.insert(cosig.witness_id.clone());
            }
        }

        if valid_witness_ids.len() < min_witness_quorum {
            return Err(H2cError::SignatureVerificationFailed(
                "insufficient independent witness cosignatures on SignedTreeHead",
            ));
        }
        Ok(valid_witness_ids.len())
    }
}

// ============================================================================
// Signed Accredited VPN Provider Directory (`providers.openh2c.org`)
// ============================================================================

/// Accredited H2C VPN Provider / Registrar entry published at `providers.openh2c.org`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccreditedVpnProvider {
    pub provider_id: String,
    pub display_name: String,
    pub asn: u32,
    /// Public `h2c-advd` base URL queried by commercial applications (`https://adv.provider.net`).
    pub advd_url: String,
    /// Authoritative DNS nameservers operated by this VPN provider for `#*` delegations.
    pub authoritative_ns: Vec<DelegatedProviderNs>,
    pub supported_transports: Vec<VpnTransport>,
    /// Optional witness public key used by this provider to cosign `log.openh2c.org` STHs.
    pub witness_public_key: Option<HybridOpPublicKey>,
    pub website_url: Option<String>,
}

/// Unsigned payload of [`SignedProviderDirectory`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDirectoryPayload {
    pub version: u8,
    pub registry_domain: String,
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub providers: Vec<AccreditedVpnProvider>,
}

/// OpenH2C-signed bootstrap manifest of accredited VPN providers (`providers.openh2c.org`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProviderDirectory {
    pub payload: ProviderDirectoryPayload,
    pub signature: HybridRootSignature,
}

impl SignedProviderDirectory {
    /// Sign an updated [`SignedProviderDirectory`] using the OpenH2C Foundation's [`RootIdentity`].
    pub fn issue(
        registry_root: &RootIdentity,
        registry_domain: impl Into<String>,
        providers: Vec<AccreditedVpnProvider>,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        for p in &providers {
            if p.provider_id.trim().is_empty() || p.advd_url.trim().is_empty() {
                return Err(H2cError::Serialization(
                    "AccreditedVpnProvider provider_id and advd_url cannot be empty".to_string(),
                ));
            }
            for ns in &p.authoritative_ns {
                ns.validate()?;
            }
            if let Some(wpk) = &p.witness_public_key {
                wpk.validate()?;
            }
        }

        let payload = ProviderDirectoryPayload {
            version: ROOT_ZONE_PROTOCOL_VERSION,
            registry_domain: registry_domain.into(),
            sequence,
            issued_at_unix,
            expires_at_unix,
            providers,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = registry_root.sign_root(PROVIDER_DIR_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Cryptographically verify the OpenH2C Foundation signature and expiry window.
    pub fn verify(&self, registry_root_pk: &HybridRootPublicKey, now_unix: u64) -> Result<()> {
        if self.payload.version != ROOT_ZONE_PROTOCOL_VERSION {
            return Err(H2cError::Serialization(
                "unsupported SignedProviderDirectory version".to_string(),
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
        let encoded = to_canonical_cbor(&self.payload)?;
        registry_root_pk.verify(PROVIDER_DIR_SIGNING_CTX, &encoded, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn zero_knowledge_domain_commitment_hides_cleartext_home_names_and_ns_records() {
        let domain = H2cDomain::new("#secret-family-home").unwrap();
        let other_domain = H2cDomain::new("#different-home").unwrap();
        let owner = RootIdentity::generate().unwrap();

        let ns = vec![DelegatedProviderNs {
            ns_hostname: "ns1.private-provider.vpn".to_string(),
            glue_endpoints: vec!["198.51.100.53:53".parse().unwrap()],
        }];

        let claim = RootZoneClaim::sign_claim(
            &owner,
            domain.clone(),
            ns.clone(),
            1,
            T0,
            T0 + 86_400 * 365,
        )
        .unwrap();

        let mut log = RootZoneLog::new();
        log.append_claim(claim.clone(), T0 + 10).unwrap();

        // Serialize the entire transparency log to both CBOR and JSON and verify ZERO cleartext leakage!
        let cbor_bytes = to_canonical_cbor(&log).unwrap();
        let json_string = serde_json::to_string(&log).unwrap();

        assert!(
            !cbor_bytes
                .windows(b"secret-family-home".len())
                .any(|w| w == b"secret-family-home"),
            "CBOR transparency log must NEVER contain cleartext home #domain"
        );
        assert!(
            !cbor_bytes
                .windows(b"ns1.private-provider.vpn".len())
                .any(|w| w == b"ns1.private-provider.vpn"),
            "CBOR transparency log must NEVER contain cleartext delegated NS hostname"
        );
        assert!(!json_string.contains("secret-family-home"));
        assert!(!json_string.contains("ns1.private-provider.vpn"));
        assert!(!json_string.contains("198.51.100.53"));

        // Yet anyone who knows `#secret-family-home` decrypts the exact NS delegation, while guesses fail!
        let recovered = claim.decrypt_delegated_ns(&domain).unwrap();
        assert_eq!(recovered, ns);
        assert!(claim.decrypt_delegated_ns(&other_domain).is_err());

        // And public witnesses audit the entire log hash chain zero-knowledge!
        assert_eq!(log.verify_full_chain(T0 + 20).unwrap(), log.head_hash());
    }

    #[test]
    fn renewal_grace_period_witness_sth_quorum_and_signed_provider_directory() {
        let domain = H2cDomain::new("#my-home").unwrap();
        let commitment = DomainCommitment::from_domain(&domain);
        let owner_a = RootIdentity::generate().unwrap();
        let owner_b = RootIdentity::generate().unwrap();
        let ns = vec![DelegatedProviderNs {
            ns_hostname: "ns1.alpha.openh2c.org".to_string(),
            glue_endpoints: vec!["198.51.100.10:53".parse().unwrap()],
        }];

        let mut log = RootZoneLog::new();
        let claim_v1 =
            RootZoneClaim::sign_claim(&owner_a, domain.clone(), ns.clone(), 1, T0, T0 + 1000)
                .unwrap();
        log.append_claim(claim_v1, T0 + 10).unwrap();

        // 1. During Active window: unavailable to others
        let avail_active = log.check_availability(&commitment, T0 + 500);
        assert!(!avail_active.available);
        assert_eq!(avail_active.state, Some(DomainRegistrationState::Active));

        // 2. During 30-day RenewalGracePeriod (`T0 + 1000` .. `T0 + 1000 + 30d`):
        //    owner_b hijack is rejected, while owner_a can renew!
        let during_grace = T0 + 1000 + 86_400 * 5;
        let hijack = RootZoneClaim::sign_claim(
            &owner_b,
            domain.clone(),
            ns.clone(),
            1,
            during_grace - 10,
            during_grace + 10_000,
        )
        .unwrap();
        assert!(log.append_claim(hijack, during_grace).is_err());

        let renewal = RootZoneClaim::sign_claim(
            &owner_a,
            domain.clone(),
            ns.clone(),
            2,
            during_grace - 10,
            during_grace + 1000,
        )
        .unwrap();
        log.append_claim(renewal, during_grace).unwrap();

        // 3. After RenewalGracePeriod expires without further renewal (`during_grace + 1000 + 30d + 1`):
        //    domain is ReleasedExpired and owner_b can cleanly register it!
        let after_grace = during_grace + 1000 + RENEWAL_GRACE_PERIOD_SECS + 10;
        let avail_released = log.check_availability(&commitment, after_grace);
        assert!(avail_released.available);
        assert_eq!(
            avail_released.state,
            Some(DomainRegistrationState::ReleasedExpired)
        );

        let new_owner_claim = RootZoneClaim::sign_claim(
            &owner_b,
            domain,
            ns.clone(),
            1,
            after_grace - 5,
            after_grace + 86_400,
        )
        .unwrap();
        log.append_claim(new_owner_claim, after_grace).unwrap();
        log.verify_full_chain(after_grace).unwrap();

        // 4. OpenH2C Foundation signs STH + 2 independent VPN provider witnesses cosign!
        let openh2c_root = RootIdentity::generate().unwrap();
        let witness_1 = HybridOpKeypair::generate().unwrap();
        let witness_2 = HybridOpKeypair::generate().unwrap();

        let mut sth = log
            .sign_tree_head("openh2c.org", &openh2c_root, after_grace)
            .unwrap();
        let c1 = sth
            .create_witness_cosignature("witness-mullvad-example", &witness_1, after_grace + 1)
            .unwrap();
        let c2 = sth
            .create_witness_cosignature("witness-proton-example", &witness_2, after_grace + 2)
            .unwrap();
        sth.attach_verified_witness(c1, witness_1.public_key())
            .unwrap();
        sth.attach_verified_witness(c2, witness_2.public_key())
            .unwrap();

        let trusted = vec![
            (
                "witness-mullvad-example".to_string(),
                witness_1.public_key().clone(),
            ),
            (
                "witness-proton-example".to_string(),
                witness_2.public_key().clone(),
            ),
        ];
        assert_eq!(
            sth.verify_quorum(openh2c_root.public_key(), &trusted, 2)
                .unwrap(),
            2
        );

        // 5. OpenH2C SignedProviderDirectory verification
        let directory = SignedProviderDirectory::issue(
            &openh2c_root,
            "openh2c.org",
            vec![AccreditedVpnProvider {
                provider_id: "provider-alpha".to_string(),
                display_name: "Alpha Privacy VPN".to_string(),
                asn: 64512,
                advd_url: "https://adv.alpha-vpn.example".to_string(),
                authoritative_ns: ns,
                supported_transports: vec![
                    VpnTransport::WireGuard,
                    VpnTransport::IpsecIkev2,
                    VpnTransport::OpenVpn,
                ],
                witness_public_key: Some(witness_1.public_key().clone()),
                website_url: Some("https://alpha-vpn.example".to_string()),
            }],
            1,
            after_grace,
            after_grace + 86_400 * 30,
        )
        .unwrap();
        directory
            .verify(openh2c_root.public_key(), after_grace + 5)
            .unwrap();
    }
}
