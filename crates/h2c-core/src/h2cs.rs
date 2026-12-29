//! Native OpenH2C Application Wire Protocol (`h2c://` & `h2cs://`), Cross-Ecosystem
//! Folder/Bucket `ShareCapabilityGrant`s, and Anti-Honeypot `DbSchemaCapabilityToken`s.
//!
//! - **`h2c://` (`H2cScheme::H2c`):** Low-overhead application framing inside the already
//!   VPN-encrypted Cloud VLAN (`h2c://s3.home.arpa/documents/tax.pdf`, `h2c://db.home.arpa/...`).
//! - **`h2cs://` (`H2cScheme::H2cs`):** End-to-end hybrid post-quantum application channel
//!   (`X448 + ML-KEM-1024` + `Ed448 + SLH-DSA-SHAKE-256f` + `XChaCha20-Poly1305`) supporting
//!   extensionless `#<label>` authorities directly (`h2cs://#my-home/s3/photos/2026/family.jpg`)
//!   with **zero X.509 CA intermediaries**.
//! - **[`ShareCapabilityGrant`]:** Quota-free, account-free cross-ecosystem sharing token
//!   (`ReadOnly`, `UploadOnly`, `ReadWrite`) scoped to a bucket + path prefix.
//! - **[`DbSchemaCapabilityToken`]:** Anti-honeypot per-schema relational database capability token
//!   isolating personal vaults (`vault_cards`, `vault_passwords`) and migrated corporate schemas.

use std::{collections::BTreeMap, fmt};

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    agility::SuiteId,
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridRootPublicKey,
        HybridRootSignature,
        aead::{AEAD_KEY_LEN, XCHACHA_NONCE_LEN, open, seal},
        hash::{domain_hash, keyed_prf, random_array},
    },
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::{H2cDomain, VlanId},
};

const H2CS_SERVER_AUTH_CTX: &[u8] = b"H2C-v1-H2CS-APP-HANDSHAKE";
const SHARE_GRANT_SIGNING_CTX: &[u8] = b"H2C-v1-SHARE-CAPABILITY-GRANT";
const DB_CAPABILITY_SIGNING_CTX: &[u8] = b"H2C-v1-DB-SCHEMA-CAPABILITY";

/// OpenH2C application protocol scheme (`h2c://` inside VPN/LAN, `h2cs://` end-to-end PQ encrypted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum H2cScheme {
    /// `h2c://` — Runs directly over the local LAN or VPN-encrypted Cloud VLAN.
    H2c,
    /// `h2cs://` — End-to-end `X448 + ML-KEM-1024` + `Ed448 + SLH-DSA-SHAKE-256f` encrypted session.
    H2cs,
}

impl H2cScheme {
    /// Canonical scheme prefix (`"h2c"` or `"h2cs"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H2c => "h2c",
            Self::H2cs => "h2cs",
        }
    }
}

/// Authority host target inside an [`H2cUri`] — supports both `#my-home` and `s3.home.arpa`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum H2cAuthorityHost {
    /// Native extensionless H2C home domain (e.g. `#my-home`) — parsed directly without RFC 3986 fragment breakage.
    H2cDomain(H2cDomain),
    /// Standard DNS / RFC 8375 `home.arpa` hostname or IP literal (e.g. `s3.home.arpa`, `db.home.arpa`).
    Hostname(String),
}

/// Parsed `h2c://` or `h2cs://` URI (e.g. `h2cs://#my-home:9443/s3/documents/budget.xlsx`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2cUri {
    pub scheme: H2cScheme,
    pub host: H2cAuthorityHost,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
}

impl H2cUri {
    /// Parse an `h2c://` or `h2cs://` URI, natively supporting `#<label>` authorities.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("h2cs://") {
            (H2cScheme::H2cs, r)
        } else if let Some(r) = trimmed.strip_prefix("h2c://") {
            (H2cScheme::H2c, r)
        } else {
            return Err(H2cError::Serialization(format!(
                "H2C URI must start with `h2c://` or `h2cs://`, got `{raw}`"
            )));
        };

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(H2cError::InvalidDomain("empty authority in H2C URI".to_string()));
        }

        let (raw_host, port) = if let Some((h, p_str)) = authority.rsplit_once(':')
            && !h.is_empty()
            && !h.contains(':')
        {
            let p: u16 = p_str.parse().map_err(|_| {
                H2cError::InvalidAddress(format!("invalid port `{p_str}` in H2C URI"))
            })?;
            (h, Some(p))
        } else {
            (authority, None)
        };

        let host = if raw_host.starts_with('#') {
            H2cAuthorityHost::H2cDomain(H2cDomain::parse_normalized(raw_host)?)
        } else {
            H2cAuthorityHost::Hostname(raw_host.to_ascii_lowercase())
        };

        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (path_and_query.to_string(), None),
        };

        Ok(Self {
            scheme,
            host,
            port,
            path,
            query,
        })
    }
}

impl fmt::Display for H2cUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme.as_str())?;
        match &self.host {
            H2cAuthorityHost::H2cDomain(d) => write!(f, "{d}")?,
            H2cAuthorityHost::Hostname(h) => write!(f, "{h}")?,
        }
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        write!(f, "{}", self.path)?;
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        Ok(())
    }
}

// ============================================================================
// `H2CS` (`h2cs://`) 1-RTT Post-Quantum Application Channel
// ============================================================================

/// Client flight 1 initiating an `h2cs://` session with a home server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2csClientHello {
    pub suite: SuiteId,
    pub client_nonce: [u8; 32],
    pub expected_vlan_id: Option<VlanId>,
    pub ephemeral_kem_pk: HybridKemPublicKey,
}

/// Server flight 2 authenticating `#my-home`'s `RootIdentity` and encapsulating the session secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2csServerHello {
    pub suite: SuiteId,
    pub server_nonce: [u8; 32],
    pub vlan_id: VlanId,
    pub root_public_key: HybridRootPublicKey,
    pub kem_ciphertext: HybridKemCiphertext,
    pub issued_at_unix: u64,
    pub signature: HybridRootSignature,
}

/// Application-layer request frame carried inside an encrypted `h2cs://` channel (or `h2c://`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2csAppRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Application-layer response frame carried inside an encrypted `h2cs://` channel (or `h2c://`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2csAppResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Encrypted AEAD record transmitted over an established [`H2csSession`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2csEncryptedRecord {
    pub session_id: [u8; 32],
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

/// Client handshake state awaiting [`H2csServerHello`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct H2csClientHandshake {
    #[zeroize(skip)]
    suite: SuiteId,
    client_nonce: [u8; 32],
    #[zeroize(skip)]
    expected_vlan_id: Option<VlanId>,
    #[zeroize(skip)]
    ephemeral_kem: HybridKemKeypair,
}

impl H2csClientHandshake {
    /// Start a new `h2cs://` client handshake using `Suite1Curve448HybridPq`.
    pub fn initiate(expected_vlan_id: Option<VlanId>) -> Result<(Self, H2csClientHello)> {
        let suite = SuiteId::Suite1Curve448HybridPq;
        let client_nonce = random_array::<32>()?;
        let ephemeral_kem = HybridKemKeypair::generate()?;
        let hello = H2csClientHello {
            suite,
            client_nonce,
            expected_vlan_id,
            ephemeral_kem_pk: ephemeral_kem.public_key().clone(),
        };
        Ok((
            Self {
                suite,
                client_nonce,
                expected_vlan_id,
                ephemeral_kem,
            },
            hello,
        ))
    }

    /// Verify [`H2csServerHello`] against `#my-home`'s post-quantum root key and derive [`H2csSession`].
    pub fn finalize(self, server_hello: &H2csServerHello) -> Result<(H2csSession, VlanId)> {
        if server_hello.suite != self.suite {
            return Err(H2cError::Serialization("H2CS suite mismatch".to_string()));
        }
        let derived_vlan = VlanId::from_root_public_key(&server_hello.root_public_key)?;
        if derived_vlan != server_hello.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if let Some(expected) = &self.expected_vlan_id
            && expected != &derived_vlan
        {
            return Err(H2cError::VlanIdMismatch);
        }

        let ct_cbor = to_canonical_cbor(&server_hello.kem_ciphertext)?;
        let transcript = compute_h2cs_transcript(
            self.suite,
            &self.client_nonce,
            &server_hello.server_nonce,
            &derived_vlan,
            &ct_cbor,
            server_hello.issued_at_unix,
        );
        server_hello.root_public_key.verify(
            H2CS_SERVER_AUTH_CTX,
            &transcript,
            &server_hello.signature,
        )?;

        let shared = self.ephemeral_kem.decapsulate(&server_hello.kem_ciphertext)?;
        let session = H2csSession::derive(shared.as_bytes(), &transcript, true);
        Ok((session, derived_vlan))
    }
}

/// Respond on the home server (`h2c-homed`) to an incoming [`H2csClientHello`].
pub fn accept_h2cs_client_hello(
    hello: &H2csClientHello,
    home_root: &RootIdentity,
    now_unix: u64,
) -> Result<(H2csServerHello, H2csSession)> {
    if hello.suite != SuiteId::Suite1Curve448HybridPq {
        return Err(H2cError::Serialization(format!(
            "unsupported H2CS suite 0x{:02x}",
            hello.suite.as_byte()
        )));
    }
    if let Some(expected) = &hello.expected_vlan_id
        && expected != home_root.vlan_id()
    {
        return Err(H2cError::VlanIdMismatch);
    }

    let server_nonce = random_array::<32>()?;
    let (shared, kem_ciphertext) = hello.ephemeral_kem_pk.encapsulate()?;
    let ct_cbor = to_canonical_cbor(&kem_ciphertext)?;
    let transcript = compute_h2cs_transcript(
        hello.suite,
        &hello.client_nonce,
        &server_nonce,
        home_root.vlan_id(),
        &ct_cbor,
        now_unix,
    );
    let signature = home_root.sign_root(H2CS_SERVER_AUTH_CTX, &transcript)?;

    let server_hello = H2csServerHello {
        suite: hello.suite,
        server_nonce,
        vlan_id: *home_root.vlan_id(),
        root_public_key: home_root.public_key().clone(),
        kem_ciphertext,
        issued_at_unix: now_unix,
        signature,
    };
    let session = H2csSession::derive(shared.as_bytes(), &transcript, false);
    Ok((server_hello, session))
}

/// Bidirectional `XChaCha20-Poly1305` encrypted `h2cs://` application session.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct H2csSession {
    session_id: [u8; 32],
    tx_key: [u8; AEAD_KEY_LEN],
    rx_key: [u8; AEAD_KEY_LEN],
    tx_seq: u64,
    rx_expected_seq: u64,
}

impl H2csSession {
    fn derive(shared_secret: &[u8; 32], transcript: &[u8; 32], is_client: bool) -> Self {
        let session_id = keyed_prf(shared_secret, "h2cs-session-id", &[transcript]);
        let c2s = keyed_prf(shared_secret, "h2cs-c2s-key", &[transcript]);
        let s2c = keyed_prf(shared_secret, "h2cs-s2c-key", &[transcript]);
        let (tx_key, rx_key) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            session_id,
            tx_key,
            rx_key,
            tx_seq: 0,
            rx_expected_seq: 0,
        }
    }

    /// Unique 32-byte `h2cs://` session identifier.
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// Seal a CBOR-serializable frame (`H2csAppRequest` or `H2csAppResponse`).
    pub fn seal_message<T: Serialize>(&mut self, msg: &T) -> Result<H2csEncryptedRecord> {
        let plaintext = to_canonical_cbor(msg)?;
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| H2cError::Crypto("H2CS sequence counter exhausted".to_string()))?;

        let nonce = derive_h2cs_nonce(&self.session_id, seq);
        let mut aad = [0u8; 40];
        aad[..32].copy_from_slice(&self.session_id);
        aad[32..].copy_from_slice(&seq.to_be_bytes());
        let ciphertext = seal(&self.tx_key, &nonce, &aad, &plaintext)?;

        Ok(H2csEncryptedRecord {
            session_id: self.session_id,
            sequence: seq,
            ciphertext,
        })
    }

    /// Verify sequence ordering, decrypt, and decode a CBOR frame.
    pub fn open_message<T: for<'de> Deserialize<'de>>(
        &mut self,
        rec: &H2csEncryptedRecord,
    ) -> Result<T> {
        if rec.session_id != self.session_id {
            return Err(H2cError::KeyBindingMismatch("H2CS session_id mismatch"));
        }
        if rec.sequence != self.rx_expected_seq {
            return Err(H2cError::ReplayDetected(rec.sequence));
        }
        let nonce = derive_h2cs_nonce(&self.session_id, rec.sequence);
        let mut aad = [0u8; 40];
        aad[..32].copy_from_slice(&self.session_id);
        aad[32..].copy_from_slice(&rec.sequence.to_be_bytes());
        let plaintext = open(&self.rx_key, &nonce, &aad, &rec.ciphertext)?;
        self.rx_expected_seq += 1;
        from_cbor_bytes(&plaintext)
    }
}

fn compute_h2cs_transcript(
    suite: SuiteId,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    vlan_id: &VlanId,
    ct_cbor: &[u8],
    issued_at_unix: u64,
) -> [u8; 32] {
    domain_hash(
        "H2C-v1-H2CS-TRANSCRIPT",
        &[
            &[suite.as_byte()],
            client_nonce,
            server_nonce,
            vlan_id.as_bytes(),
            ct_cbor,
            &issued_at_unix.to_be_bytes(),
        ],
    )
}

fn derive_h2cs_nonce(session_id: &[u8; 32], seq: u64) -> [u8; XCHACHA_NONCE_LEN] {
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce[..16].copy_from_slice(&session_id[..16]);
    nonce[16..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

// ============================================================================
// Quota-Free Cross-Ecosystem Sharing (`ShareCapabilityGrant`)
// ============================================================================

/// Allowed operations for an account-free cross-ecosystem [`ShareCapabilityGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SharePermission {
    /// Browse and download files/objects under `bucket/prefix`.
    ReadOnly,
    /// Upload/drop files into `bucket/prefix` without reading existing contents.
    UploadOnly,
    /// Full read + write access under `bucket/prefix`.
    ReadWrite,
}

/// Unsigned payload of [`ShareCapabilityGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCapabilityPayload {
    pub suite: SuiteId,
    pub issuer_vlan_id: VlanId,
    /// Target storage bucket (e.g. `"documents"`, `"photos"`, `"downloads"`).
    pub bucket: String,
    /// Path prefix restriction within `bucket` (e.g. `"family-album/"` or `"tax-2026.pdf"`).
    pub prefix: String,
    pub permission: SharePermission,
    /// Optional recipient `VlanId` lock (if `None`, functions as a self-contained bearer capability link).
    pub recipient_vlan_id: Option<VlanId>,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Root-signed (`Ed448 + SLH-DSA-SHAKE-256f`) capability token enabling quota-free, account-free
/// folder/file sharing across iPhone, Android, macOS, Windows, and Linux.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCapabilityGrant {
    pub payload: ShareCapabilityPayload,
    pub signature: HybridRootSignature,
}

impl ShareCapabilityGrant {
    /// Mint a new scoped [`ShareCapabilityGrant`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        root: &RootIdentity,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
        permission: SharePermission,
        recipient_vlan_id: Option<VlanId>,
        epoch: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        let bucket = bucket.into();
        if bucket.trim().is_empty() || bucket.contains("..") {
            return Err(H2cError::InvalidDomain(
                "invalid bucket name in ShareCapabilityGrant".to_string(),
            ));
        }
        let prefix = prefix.into();
        if prefix.contains("..") {
            return Err(H2cError::InvalidDomain(
                "path traversal `..` forbidden in ShareCapabilityGrant prefix".to_string(),
            ));
        }

        let payload = ShareCapabilityPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            issuer_vlan_id: *root.vlan_id(),
            bucket,
            prefix,
            permission,
            recipient_vlan_id,
            epoch,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(SHARE_GRANT_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Verify cryptographic signature, revocation epoch, expiry, bucket/prefix scope, and operation.
    pub fn verify_access(
        &self,
        issuer_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
        requested_bucket: &str,
        requested_key: &str,
        is_write: bool,
    ) -> Result<()> {
        if self.payload.epoch < min_epoch {
            return Err(H2cError::RevokedEpoch {
                token_epoch: self.payload.epoch,
                min_accepted_epoch: min_epoch,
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
        if VlanId::from_root_public_key(issuer_root_pk)? != self.payload.issuer_vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if requested_bucket != self.payload.bucket
            || !requested_key.starts_with(&self.payload.prefix)
            || requested_key.contains("..")
        {
            return Err(H2cError::CapabilityDenied(
                "requested object path is outside ShareCapabilityGrant scope".to_string(),
            ));
        }
        match (is_write, self.payload.permission) {
            (true, SharePermission::ReadOnly) => {
                return Err(H2cError::CapabilityDenied(
                    "ShareCapabilityGrant is ReadOnly".to_string(),
                ));
            }
            (false, SharePermission::UploadOnly) => {
                return Err(H2cError::CapabilityDenied(
                    "ShareCapabilityGrant is UploadOnly".to_string(),
                ));
            }
            _ => {}
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        issuer_root_pk.verify(SHARE_GRANT_SIGNING_CTX, &encoded, &self.signature)
    }

    /// Encode as a URL-safe Base64 token string for `X-H2C-Share-Grant` headers or `?grant=` URLs.
    pub fn to_token_string(&self) -> Result<String> {
        Ok(BASE64_URL_SAFE_NO_PAD.encode(to_canonical_cbor(self)?))
    }

    /// Decode from a URL-safe Base64 token string.
    pub fn from_token_string(token: &str) -> Result<Self> {
        let raw = BASE64_URL_SAFE_NO_PAD
            .decode(token.trim())
            .map_err(|e| H2cError::Serialization(format!("invalid ShareCapabilityGrant token: {e}")))?;
        from_cbor_bytes(&raw)
    }
}

// ============================================================================
// Anti-Honeypot Isolated Database Capabilities (`DbSchemaCapabilityToken`)
// ============================================================================

/// Granular SQL & vault permissions for an isolated home relational database.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DbOperation {
    /// Apply DDL schema migrations (`CREATE TABLE`, `ALTER TABLE`, `CREATE INDEX`) inside `db_name`.
    MigrateSchema,
    /// Execute read queries (`SELECT`) inside `db_name`.
    Select,
    /// Execute `INSERT` / `UPDATE` statements inside `db_name`.
    InsertUpdate,
    /// Execute `DELETE` statements inside `db_name`.
    Delete,
    /// Unseal field-level `XChaCha20-Poly1305` encrypted columns (e.g., credit cards or passwords).
    ReadEncryptedVaultField,
}

/// Unsigned payload of [`DbSchemaCapabilityToken`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbSchemaCapabilityPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    /// Isolated physical database name (e.g. `"vault_cards"`, `"vault_passwords"`, `"corp_acme_app"`).
    pub db_name: String,
    /// Grantee identifier recorded in the homeowner's local `BLAKE3` audit ledger.
    pub grantee_id: String,
    pub allowed_ops: Vec<DbOperation>,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Root-signed (`Ed448 + SLH-DSA-SHAKE-256f`) anti-honeypot database capability token strictly
/// confining a personal device or corporate service to a single isolated home database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbSchemaCapabilityToken {
    pub payload: DbSchemaCapabilityPayload,
    pub signature: HybridRootSignature,
}

impl DbSchemaCapabilityToken {
    /// Issue a scoped [`DbSchemaCapabilityToken`] for `db_name` and `grantee_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        root: &RootIdentity,
        db_name: impl Into<String>,
        grantee_id: impl Into<String>,
        allowed_ops: Vec<DbOperation>,
        epoch: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        let db_name = db_name.into();
        validate_isolated_db_name(&db_name)?;
        let grantee_id = grantee_id.into();
        if grantee_id.trim().is_empty() {
            return Err(H2cError::Serialization(
                "DbSchemaCapabilityToken grantee_id cannot be empty".to_string(),
            ));
        }
        if allowed_ops.is_empty() {
            return Err(H2cError::CapabilityDenied(
                "DbSchemaCapabilityToken must grant at least one DbOperation".to_string(),
            ));
        }

        let payload = DbSchemaCapabilityPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: *root.vlan_id(),
            db_name,
            grantee_id,
            allowed_ops,
            epoch,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = root.sign_root(DB_CAPABILITY_SIGNING_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Unique 32-byte token digest used for instant 1-click individual token revocation.
    pub fn token_id(&self) -> Result<[u8; 32]> {
        let encoded = to_canonical_cbor(&self.payload)?;
        Ok(domain_hash("H2C-v1-DB-TOKEN-ID", &[&encoded]))
    }

    /// Verify signature, epoch, expiry, strict database isolation (`requested_db == payload.db_name`),
    /// and required [`DbOperation`].
    pub fn verify_operation(
        &self,
        home_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
        requested_db: &str,
        required_op: DbOperation,
    ) -> Result<()> {
        if self.payload.epoch < min_epoch {
            return Err(H2cError::RevokedEpoch {
                token_epoch: self.payload.epoch,
                min_accepted_epoch: min_epoch,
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
        if VlanId::from_root_public_key(home_root_pk)? != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        if requested_db != self.payload.db_name {
            return Err(H2cError::CapabilityDenied(
                "cross-database access forbidden: token is strictly isolated to a different db_name"
                    .to_string(),
            ));
        }
        if !self.payload.allowed_ops.contains(&required_op) {
            return Err(H2cError::CapabilityDenied(
                "DbSchemaCapabilityToken does not grant the requested DbOperation".to_string(),
            ));
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        home_root_pk.verify(DB_CAPABILITY_SIGNING_CTX, &encoded, &self.signature)
    }

    /// Encode as a URL-safe Base64 header token (`X-H2C-Db-Token`).
    pub fn to_token_string(&self) -> Result<String> {
        Ok(BASE64_URL_SAFE_NO_PAD.encode(to_canonical_cbor(self)?))
    }

    /// Decode from a URL-safe Base64 header token.
    pub fn from_token_string(token: &str) -> Result<Self> {
        let raw = BASE64_URL_SAFE_NO_PAD
            .decode(token.trim())
            .map_err(|e| H2cError::Serialization(format!("invalid DbSchemaCapabilityToken: {e}")))?;
        from_cbor_bytes(&raw)
    }
}

/// Validate an isolated relational database identifier or scoped namespace
/// (`[a-z0-9_:-]{2,96}`, e.g. `vault_cards`, `member:ryan:vault_cards`, `family:chores`, `corp:ryan:acme_crm`).
pub fn validate_isolated_db_name(name: &str) -> Result<()> {
    if name.len() < 2
        || name.len() > 96
        || name.starts_with('_')
        || name.starts_with(':')
        || name.ends_with(':')
        || !name.split(':').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('_')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
    {
        return Err(H2cError::InvalidDomain(format!(
            "isolated database name `{name}` must be 2..=96 chars of colon-separated `[a-z0-9_-]` segments"
        )));
    }
    Ok(())
}
