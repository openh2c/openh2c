//! Household Family Member Account Isolation, Global `family` Shared Namespace,
//! and Default-Deny Opt-In Remote Desktop Protocol (`RDP` — TCP/UDP `3389`) Grants.
//!
//! ## Household Namespace & Isolation Model
//! Within a single `#my-home` Cloud VLAN:
//! 1. **Per-Member Private Namespace (`users/<member_id>/...` & `member:<member_id>:<db>`):**
//!    - Strictly isolated to `<member_id>`. Siblings, children, or guests cannot list, read,
//!      search, or mount another member's private `documents`, `downloads`, `photos`, `mail`,
//!      or encrypted database vaults (`vault_cards`, `vault_passwords`).
//! 2. **Global `family` Shared Namespace (`family/...` & `family:<db>`):**
//!    - Shared household space (`family/photos`, `family/documents`, `family/downloads`,
//!      `family/mail`, `family:<db>`) accessible to all enrolled family members according to
//!      their [`FamilyRole`] (`ParentAdmin`, `AdultMember`, `ChildMember`, `Guest`).
//! 3. **Opt-In RDP Remote Control ([`RdpOptInGrant`]):**
//!    - Remote Desktop (`TCP/UDP 3389`) is **blocked by default** across the Cloud VLAN.
//!    - A device becomes reachable over RDP *only* when its owning family member explicitly
//!      issues a time-bounded [`RdpOptInGrant`] naming the permitted controller member(s),
//!      and revoking the grant terminates active remote-control sessions immediately.

use std::net::SocketAddr;

use base64::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    agility::SuiteId,
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{HybridOpKeypair, HybridOpPublicKey, HybridOpSignature, HybridRootPublicKey, HybridRootSignature},
    error::{H2cError, Result},
    identity::RootIdentity,
    naming::VlanId,
};

/// Reserved identifier for the shared household-wide global namespace (`"family"`).
pub const GLOBAL_FAMILY_NAMESPACE: &str = "family";

const FAMILY_MEMBER_CERT_CTX: &[u8] = b"H2C-v1-FAMILY-MEMBER-CERT";
const RDP_OPT_IN_SIGNING_CTX: &[u8] = b"H2C-v1-RDP-OPT-IN-GRANT";
const OBJECT_STORAGE_OPT_IN_CTX: &[u8] = b"H2C-v1-OBJECT-STORAGE-OPT-IN-GRANT";
const DATABASE_OPT_IN_CTX: &[u8] = b"H2C-v1-DATABASE-OPT-IN-GRANT";

/// Optional home server features guarded by native default-deny firewall controls.
///
/// Unused features remain completely closed at the firewall and socket levels until
/// explicitly opted in via a signed grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HomeFeatureService {
    /// Unified S3 + WebDAV Object/File Storage (`s3.home.arpa`, `files.home.arpa`, `photos.home.arpa`).
    ObjectStorage,
    /// Plain-IP ONC-RPC NFSv3 File Mount (`nfs.home.arpa:2049`).
    NfsFileMount,
    /// Isolated Per-Schema SQLite Relational Database Server (`db.home.arpa`).
    RelationalDatabase,
    /// Opt-In MS-RDPBCGR Remote Desktop Broker (`rdp.home.arpa:3389`).
    RdpRemoteControl,
    /// Personal `.eml` / IMAP4rev1 Email Hosting (`mail.home.arpa`).
    MailVault,
    /// Zero-Knowledge Home-to-Home Encrypted Disaster Recovery (`buddy.home.arpa`).
    BuddyBackup,
}

/// Household role governing access to the global `family` namespace and admin operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FamilyRole {
    /// Household administrator: full RW on own private space + RW on global `family` + snapshot/admin authority.
    ParentAdmin,
    /// Adult household member: full RW on own private space + RW on global `family` (cannot read other members' private spaces!).
    AdultMember,
    /// Child / teen member: full RW on own private space + Read/Upload on global `family/photos` & Read-Only on `family/documents`.
    ChildMember,
    /// Temporary household guest: Read-Only access to `family/photos` & `family/downloads`; no private vault DBs unless explicitly granted.
    Guest,
}

impl FamilyRole {
    /// Check whether this role may read from the shared global `family/<collection>` namespace.
    #[must_use]
    pub fn can_read_family_collection(self, collection: &str) -> bool {
        match self {
            Self::ParentAdmin | Self::AdultMember => true,
            Self::ChildMember => collection != "mail",
            Self::Guest => matches!(collection, "photos" | "downloads" | "media"),
        }
    }

    /// Check whether this role may write/upload into the shared global `family/<collection>` namespace.
    #[must_use]
    pub fn can_write_family_collection(self, collection: &str) -> bool {
        match self {
            Self::ParentAdmin | Self::AdultMember => true,
            Self::ChildMember => matches!(collection, "photos" | "downloads"),
            Self::Guest => false,
        }
    }
}

/// Validate a family member account username (`[a-z0-9_-]{2,32}`, cannot be `"family"`, `"users"`, or `"root"`).
pub fn validate_family_member_id(member_id: &str) -> Result<()> {
    if member_id == GLOBAL_FAMILY_NAMESPACE || member_id == "users" || member_id == "root" {
        return Err(H2cError::InvalidDomain(format!(
            "`{member_id}` is a reserved namespace identifier and cannot be a member_id"
        )));
    }
    if member_id.len() < 2
        || member_id.len() > 32
        || !member_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        || !member_id.as_bytes()[0].is_ascii_lowercase()
    {
        return Err(H2cError::InvalidDomain(format!(
            "family member_id `{member_id}` must be 2..=32 chars `[a-z0-9_-]` starting with `[a-z]`"
        )));
    }
    Ok(())
}

/// Target storage namespace inside `h2c-homed` (`users/<member_id>/...` vs `family/...`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StorageNamespace {
    /// Private, strictly isolated family-member space (`users/<member_id>/<collection>/<key>`).
    MemberPrivate(String),
    /// Shared household global `family` space (`family/<collection>/<key>`).
    FamilyGlobal,
}

impl StorageNamespace {
    /// Verify whether an authenticated caller `(caller_member_id, caller_role)` may access `(self, collection)`.
    pub fn check_member_access(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        collection: &str,
        is_write: bool,
    ) -> Result<()> {
        match self {
            Self::MemberPrivate(owner_id) => {
                // Strict inter-member privacy: NOT EVEN another ParentAdmin's routine session
                // reads a different member's private vault/mail/files!
                if caller_member_id != owner_id {
                    return Err(H2cError::CapabilityDenied(
                        "family member isolation violation: cannot access another member's private namespace"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            Self::FamilyGlobal => {
                let allowed = if is_write {
                    caller_role.can_write_family_collection(collection)
                } else {
                    caller_role.can_read_family_collection(collection)
                };
                if !allowed {
                    return Err(H2cError::CapabilityDenied(
                        "family role does not permit requested operation on global `family` namespace"
                            .to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Unsigned payload of a household [`FamilyMemberCert`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyMemberCertPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    pub member_id: String,
    pub display_name: String,
    pub role: FamilyRole,
    /// Member's own hybrid post-quantum operational public key (`Ed448 + ML-DSA-87`) used to sign
    /// opt-in RDP consents and member-scoped requests without needing the offline home `RootIdentity`.
    pub member_public_key: HybridOpPublicKey,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Root-signed (`Ed448 + SLH-DSA-SHAKE-256f`) certificate enrolling a family member into `#my-home`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyMemberCert {
    pub payload: FamilyMemberCertPayload,
    pub signature: HybridRootSignature,
}

impl FamilyMemberCert {
    /// Enroll a family member (`alice`, `ryan`, `leo`) with a given [`FamilyRole`] and operational keypair.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        home_root: &RootIdentity,
        member_id: impl Into<String>,
        display_name: impl Into<String>,
        role: FamilyRole,
        member_public_key: HybridOpPublicKey,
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
        let member_id = member_id.into();
        validate_family_member_id(&member_id)?;
        member_public_key.validate()?;

        let payload = FamilyMemberCertPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: *home_root.vlan_id(),
            member_id,
            display_name: display_name.into(),
            role,
            member_public_key,
            epoch,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = home_root.sign_root(FAMILY_MEMBER_CERT_CTX, &encoded)?;
        Ok(Self { payload, signature })
    }

    /// Cryptographically verify this [`FamilyMemberCert`] against `#my-home`'s `HybridRootPublicKey`.
    pub fn verify(
        &self,
        home_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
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
        validate_family_member_id(&self.payload.member_id)?;
        self.payload.member_public_key.validate()?;
        if VlanId::from_root_public_key(home_root_pk)? != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
        }
        let encoded = to_canonical_cbor(&self.payload)?;
        home_root_pk.verify(FAMILY_MEMBER_CERT_CTX, &encoded, &self.signature)
    }
}

// ============================================================================
// Default-Deny Opt-In Remote Desktop Protocol (`RDP` — TCP/UDP 3389) Consent
// ============================================================================

/// Remote desktop interaction mode granted by the device owner during an opt-in RDP window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdpControlMode {
    /// Observe screen only (tech-support guidance without input injection policy).
    ViewOnly,
    /// Full keyboard, mouse, clipboard, and display remote control over MS-RDPBCGR (`TCP/UDP 3389`).
    FullControl,
}

/// Unsigned payload of [`RdpOptInGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptInPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    /// Unique device slug within `#my-home` (e.g. `"ryan-workstation"`, `"leo-gaming-pc"`).
    pub device_id: String,
    /// Family member who owns `device_id` and explicitly consented to remote control.
    pub owner_member_id: String,
    /// Target LAN or Cloud VLAN RDP socket (`<ip>:3389`) of the opted-in device.
    pub target_rdp_addr: SocketAddr,
    /// Explicit allowlist of family `member_id`s (or `"family"` for any household adult/member)
    /// permitted to initiate an RDP session during this opt-in window.
    pub allowed_controllers: Vec<String>,
    pub mode: RdpControlMode,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Cryptographically signed (`Ed448 + ML-DSA-87` by the device owner's `FamilyMemberCert` key)
/// opt-in consent enabling Remote Desktop (`TCP/UDP 3389`) to `device_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptInGrant {
    pub payload: RdpOptInPayload,
    pub owner_cert: FamilyMemberCert,
    pub owner_signature: HybridOpSignature,
}

impl RdpOptInGrant {
    /// Sign an opt-in RDP remote-control grant using the device owner's [`FamilyMemberCert`] and keypair.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_opt_in(
        owner_cert: FamilyMemberCert,
        owner_keys: &HybridOpKeypair,
        device_id: impl Into<String>,
        target_rdp_addr: SocketAddr,
        allowed_controllers: Vec<String>,
        mode: RdpControlMode,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        let device_id = device_id.into();
        if device_id.len() < 2
            || device_id.len() > 48
            || !device_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(H2cError::InvalidDomain(format!(
                "invalid RDP device_id `{device_id}`"
            )));
        }
        if allowed_controllers.is_empty() {
            return Err(H2cError::CapabilityDenied(
                "RdpOptInGrant requires at least one allowed controller member_id".to_string(),
            ));
        }

        let payload = RdpOptInPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: owner_cert.payload.vlan_id,
            device_id,
            owner_member_id: owner_cert.payload.member_id.clone(),
            target_rdp_addr,
            allowed_controllers,
            mode,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let owner_signature = owner_keys.sign(RDP_OPT_IN_SIGNING_CTX, &encoded)?;
        Ok(Self {
            payload,
            owner_cert,
            owner_signature,
        })
    }

    /// Verify that:
    /// 1. `owner_cert` is validly signed by `home_root_pk` and matches `payload.owner_member_id`.
    /// 2. `owner_signature` is validly signed by `owner_cert.payload.member_public_key` (`Ed448 + ML-DSA-87`).
    /// 3. The opt-in window is currently active (`issued_at_unix <= now_unix < expires_at_unix`).
    /// 4. `controller_member_id` is explicitly authorized in `allowed_controllers` (or `"family"`).
    pub fn verify_controller(
        &self,
        home_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
        controller_member_id: &str,
    ) -> Result<()> {
        self.owner_cert.verify(home_root_pk, min_epoch, now_unix)?;
        if self.owner_cert.payload.member_id != self.payload.owner_member_id {
            return Err(H2cError::KeyBindingMismatch(
                "RdpOptInGrant owner_member_id does not match signing FamilyMemberCert",
            ));
        }
        if self.owner_cert.payload.vlan_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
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

        let permitted = self.payload.allowed_controllers.iter().any(|c| {
            c == controller_member_id || c == GLOBAL_FAMILY_NAMESPACE
        });
        if !permitted {
            return Err(H2cError::CapabilityDenied(
                "connecting family member is not authorized in this device's RdpOptInGrant"
                    .to_string(),
            ));
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        self.owner_cert.payload.member_public_key.verify(
            RDP_OPT_IN_SIGNING_CTX,
            &encoded,
            &self.owner_signature,
        )
    }

    /// Encode as a compact URL-safe Base64 routing token usable inside `.rdp` `mstshash` cookies.
    pub fn to_token_string(&self) -> Result<String> {
        Ok(BASE64_URL_SAFE_NO_PAD.encode(to_canonical_cbor(self)?))
    }

    /// Decode from a URL-safe Base64 routing token.
    pub fn from_token_string(token: &str) -> Result<Self> {
        let raw = BASE64_URL_SAFE_NO_PAD
            .decode(token.trim())
            .map_err(|e| H2cError::Serialization(format!("invalid RdpOptInGrant token: {e}")))?;
        from_cbor_bytes(&raw)
    }
}

// ============================================================================
// Default-Deny Opt-In Grant for Object Storage (`ObjectStorageOptInGrant`)
// ============================================================================

/// Unsigned payload of [`ObjectStorageOptInGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectStorageOptInPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    /// Family member authorizing object/file storage on `namespace`.
    pub owner_member_id: String,
    /// Target namespace (`MemberPrivate(member_id)` or `FamilyGlobal` if `ParentAdmin`).
    pub namespace: StorageNamespace,
    /// Explicitly enabled collections (e.g. `["documents", "downloads", "photos"]`).
    pub enabled_collections: Vec<String>,
    /// Enable S3 REST protocol (`s3.home.arpa`) for this namespace.
    pub enable_s3: bool,
    /// Enable WebDAV browsing (`files.home.arpa` / `photos.home.arpa`) for this namespace.
    pub enable_webdav: bool,
    /// Enable plain-IP NFS mount (`nfs.home.arpa:2049`) for this namespace.
    pub enable_nfs: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Cryptographically signed (`Ed448 + ML-DSA-87`) default-deny opt-in token enabling Object Storage
/// (S3, WebDAV, and/or NFS) on a family member's private namespace or the global `family` namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectStorageOptInGrant {
    pub payload: ObjectStorageOptInPayload,
    pub signer_cert: FamilyMemberCert,
    pub signature: HybridOpSignature,
}

impl ObjectStorageOptInGrant {
    /// Sign a default-deny opt-in grant opening Object Storage for `namespace`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_opt_in(
        signer_cert: FamilyMemberCert,
        signer_keys: &HybridOpKeypair,
        namespace: StorageNamespace,
        enabled_collections: Vec<String>,
        enable_s3: bool,
        enable_webdav: bool,
        enable_nfs: bool,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        if enabled_collections.is_empty() || (!enable_s3 && !enable_webdav && !enable_nfs) {
            return Err(H2cError::CapabilityDenied(
                "ObjectStorageOptInGrant must enable at least one collection and protocol"
                    .to_string(),
            ));
        }
        match &namespace {
            StorageNamespace::MemberPrivate(owner) => {
                if owner != &signer_cert.payload.member_id {
                    return Err(H2cError::CapabilityDenied(
                        "member can only opt in their own private ObjectStorage namespace"
                            .to_string(),
                    ));
                }
            }
            StorageNamespace::FamilyGlobal => {
                if signer_cert.payload.role != FamilyRole::ParentAdmin {
                    return Err(H2cError::CapabilityDenied(
                        "only a ParentAdmin may opt in global `family` ObjectStorage".to_string(),
                    ));
                }
            }
        }

        let payload = ObjectStorageOptInPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: signer_cert.payload.vlan_id,
            owner_member_id: signer_cert.payload.member_id.clone(),
            namespace,
            enabled_collections,
            enable_s3,
            enable_webdav,
            enable_nfs,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = signer_keys.sign(OBJECT_STORAGE_OPT_IN_CTX, &encoded)?;
        Ok(Self {
            payload,
            signer_cert,
            signature,
        })
    }

    /// Verify signature, time window, and signer authority over `payload.namespace`.
    pub fn verify(
        &self,
        home_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<()> {
        self.signer_cert.verify(home_root_pk, min_epoch, now_unix)?;
        if self.signer_cert.payload.member_id != self.payload.owner_member_id {
            return Err(H2cError::KeyBindingMismatch(
                "ObjectStorageOptInGrant signer mismatch",
            ));
        }
        if self.signer_cert.payload.vlan_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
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
        match &self.payload.namespace {
            StorageNamespace::MemberPrivate(owner) if owner != &self.payload.owner_member_id => {
                return Err(H2cError::CapabilityDenied(
                    "ObjectStorageOptInGrant cross-member namespace forbidden".to_string(),
                ));
            }
            StorageNamespace::FamilyGlobal
                if self.signer_cert.payload.role != FamilyRole::ParentAdmin =>
            {
                return Err(H2cError::CapabilityDenied(
                    "ObjectStorageOptInGrant on global `family` requires ParentAdmin".to_string(),
                ));
            }
            _ => {}
        }

        let encoded = to_canonical_cbor(&self.payload)?;
        self.signer_cert.payload.member_public_key.verify(
            OBJECT_STORAGE_OPT_IN_CTX,
            &encoded,
            &self.signature,
        )
    }
}

// ============================================================================
// Default-Deny Opt-In Grant for Relational Databases (`DatabaseOptInGrant`)
// ============================================================================

/// Unsigned payload of [`DatabaseOptInGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseOptInPayload {
    pub suite: SuiteId,
    pub vlan_id: VlanId,
    /// Family member consenting to activate `db_scope`.
    pub owner_member_id: String,
    /// Fully-qualified isolated database scope:
    /// - `"member:<member_id>:<db_name>"` (e.g. `"member:ryan:vault_cards"`)
    /// - `"family:<db_name>"` (e.g. `"family:household_budget"`)
    /// - `"corp:<member_id_or_family>:<vendor_db>"` (e.g. `"corp:ryan:acme_finance"`)
    pub db_scope: String,
    /// Explicitly allow external corporate schema DDL migrations (`CREATE TABLE` / `ALTER TABLE`).
    pub allow_schema_migration: bool,
    /// Allow field-level `XChaCha20-Poly1305` encrypted vault columns (`vault_cards`, `vault_passwords`).
    pub allow_encrypted_vault_fields: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Cryptographically signed (`Ed448 + ML-DSA-87`) default-deny opt-in token required before any
/// isolated SQLite relational database (`db.home.arpa`) can be opened, migrated, or queried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseOptInGrant {
    pub payload: DatabaseOptInPayload,
    pub signer_cert: FamilyMemberCert,
    pub signature: HybridOpSignature,
}

impl DatabaseOptInGrant {
    /// Sign a default-deny opt-in grant activating an isolated home relational database (`db_scope`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_opt_in(
        signer_cert: FamilyMemberCert,
        signer_keys: &HybridOpKeypair,
        db_scope: impl Into<String>,
        allow_schema_migration: bool,
        allow_encrypted_vault_fields: bool,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self> {
        if issued_at_unix >= expires_at_unix {
            return Err(H2cError::InvalidTimeWindow {
                issued_at: issued_at_unix,
                expires_at: expires_at_unix,
            });
        }
        let db_scope = db_scope.into();
        validate_db_scope_ownership(&db_scope, &signer_cert)?;

        let payload = DatabaseOptInPayload {
            suite: SuiteId::Suite1Curve448HybridPq,
            vlan_id: signer_cert.payload.vlan_id,
            owner_member_id: signer_cert.payload.member_id.clone(),
            db_scope,
            allow_schema_migration,
            allow_encrypted_vault_fields,
            issued_at_unix,
            expires_at_unix,
        };
        let encoded = to_canonical_cbor(&payload)?;
        let signature = signer_keys.sign(DATABASE_OPT_IN_CTX, &encoded)?;
        Ok(Self {
            payload,
            signer_cert,
            signature,
        })
    }

    /// Verify signature, expiry, and strict member/family ownership over `payload.db_scope`.
    pub fn verify(
        &self,
        home_root_pk: &HybridRootPublicKey,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<()> {
        self.signer_cert.verify(home_root_pk, min_epoch, now_unix)?;
        if self.signer_cert.payload.member_id != self.payload.owner_member_id {
            return Err(H2cError::KeyBindingMismatch(
                "DatabaseOptInGrant signer mismatch",
            ));
        }
        if self.signer_cert.payload.vlan_id != self.payload.vlan_id {
            return Err(H2cError::VlanIdMismatch);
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
        validate_db_scope_ownership(&self.payload.db_scope, &self.signer_cert)?;

        let encoded = to_canonical_cbor(&self.payload)?;
        self.signer_cert.payload.member_public_key.verify(
            DATABASE_OPT_IN_CTX,
            &encoded,
            &self.signature,
        )
    }
}

fn validate_db_scope_ownership(db_scope: &str, signer_cert: &FamilyMemberCert) -> Result<()> {
    let parts: Vec<&str> = db_scope.split(':').collect();
    match parts.as_slice() {
        ["member", owner_id, _db] => {
            if *owner_id != signer_cert.payload.member_id {
                return Err(H2cError::CapabilityDenied(
                    "member can only opt in databases inside their own `member:<id>:<db>` namespace"
                        .to_string(),
                ));
            }
            Ok(())
        }
        ["family", _db] => {
            if signer_cert.payload.role != FamilyRole::ParentAdmin {
                return Err(H2cError::CapabilityDenied(
                    "only a ParentAdmin may opt in global `family:<db>` databases".to_string(),
                ));
            }
            Ok(())
        }
        ["corp", target_owner, _vendor_db] => {
            if *target_owner == GLOBAL_FAMILY_NAMESPACE {
                if signer_cert.payload.role != FamilyRole::ParentAdmin {
                    return Err(H2cError::CapabilityDenied(
                        "only a ParentAdmin may opt in `corp:family:<db>` corporate schemas"
                            .to_string(),
                    ));
                }
            } else if *target_owner != signer_cert.payload.member_id {
                return Err(H2cError::CapabilityDenied(
                    "member can only opt in corporate schemas inside their own `corp:<id>:<db>` sandbox"
                        .to_string(),
                ));
            }
            Ok(())
        }
        _ => Err(H2cError::InvalidDomain(format!(
            "invalid db_scope `{db_scope}` (expected `member:<id>:<db>`, `family:<db>`, or `corp:<owner>:<db>`)"
        ))),
    }
}
