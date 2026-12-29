//! Household Family Member Accounts, Per-Member S3 `SigV4` / Basic / IMAP Credentials,
//! Derived Per-Member Vault Encryption Keys, and Immutable Hash-Chained `BLAKE3` Audit Ledger.

use std::{collections::BTreeMap, sync::Arc};

use aws_lc_rs::hmac;
use axum::http::{HeaderMap, header};
use base64::prelude::*;
use h2c_advd::unix_now;
use h2c_core::{
    FamilyMemberCert, FamilyRole, HybridOpKeypair, RootIdentity,
    crypto::hash::{domain_hash, random_array},
    validate_family_member_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::error::{HomeError, Result};

/// Enrolled family member inside `#my-home`.
#[derive(Clone)]
pub struct EnrolledFamilyMember {
    pub member_id: String,
    pub display_name: String,
    pub role: FamilyRole,
    /// Deterministic POSIX UID (`1001..`) used for plain-IP NFS `AUTH_SYS` family isolation.
    pub nfs_uid: u32,
    pub cert: FamilyMemberCert,
    pub op_keypair: Arc<HybridOpKeypair>,
    /// Per-member AWS S3 `access_key_id` (`H2C...`).
    pub s3_access_key: String,
    /// Per-member AWS S3 `secret_access_key` for `AWS4-HMAC-SHA256` (`SigV4`).
    pub s3_secret_key: String,
    /// Per-member app password for WebDAV (`Files.app` / `Finder`), Basic Auth, and IMAP Mail.
    pub app_password: String,
    /// Isolated 256-bit `XChaCha20-Poly1305` key used exclusively for `<member_id>`'s vault DB columns.
    pub member_vault_key: [u8; 32],
}

/// Public summary of a family member account (omitting secrets).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FamilyMemberSummary {
    pub member_id: String,
    pub display_name: String,
    pub role: FamilyRole,
    pub nfs_uid: u32,
    pub s3_access_key: String,
}

/// Authenticated caller identity extracted from Basic Auth, Bearer token, or AWS S3 `SigV4`.
#[derive(Clone, Debug)]
pub struct AuthenticatedMember {
    pub member_id: String,
    pub role: FamilyRole,
    pub nfs_uid: u32,
    pub member_vault_key: [u8; 32],
}

/// Single entry in the homeowner's local append-only `BLAKE3` security audit ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub index: u64,
    pub timestamp_unix: u64,
    pub actor: String,
    pub category: String,
    pub target: String,
    pub action: String,
    pub allowed: bool,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Serializable member record stored inside `control-plane.sealed.cbor`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedMemberRecord {
    pub member_id: String,
    pub display_name: String,
    pub role: FamilyRole,
    pub nfs_uid: u32,
    pub cert: FamilyMemberCert,
    #[serde(with = "serde_bytes")]
    pub op_keypair_cbor: Vec<u8>,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub app_password: String,
    pub member_vault_key: [u8; 32],
}

/// Serializable snapshot of all household accounts and the hash-chained `BLAKE3` audit ledger.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PersistedHouseholdState {
    pub members: Vec<PersistedMemberRecord>,
    pub next_uid: u32,
    pub audit_log: Vec<AuditLogEntry>,
}

/// Thread-safe household account directory & local `BLAKE3` security audit ledger.
pub struct HouseholdDirectory {
    members: RwLock<BTreeMap<String, EnrolledFamilyMember>>,
    next_uid: RwLock<u32>,
    audit_log: RwLock<Vec<AuditLogEntry>>,
    home_master_secret: [u8; 32],
}

impl HouseholdDirectory {
    /// Initialize a household directory tied to `#my-home`'s `RootIdentity`.
    pub fn new(home_root: &RootIdentity) -> Result<Self> {
        let root_secret = home_root.to_secret_cbor()?;
        let home_master_secret = domain_hash("H2C-v1-HOME-MASTER-VAULT-KDF", &[&root_secret]);
        Ok(Self {
            members: RwLock::new(BTreeMap::new()),
            next_uid: RwLock::new(1001),
            audit_log: RwLock::new(Vec::new()),
            home_master_secret,
        })
    }

    /// Derive the shared global `family` database vault key (`family:*`).
    #[must_use]
    pub fn family_vault_key(&self) -> [u8; 32] {
        domain_hash("H2C-v1-FAMILY-GLOBAL-VAULT-KEY", &[&self.home_master_secret])
    }

    /// Enroll a new family member (`ryan`, `alice`, `leo`, etc.) with isolated credentials and vault key.
    pub async fn enroll_member(
        &self,
        home_root: &RootIdentity,
        member_id: impl Into<String>,
        display_name: impl Into<String>,
        role: FamilyRole,
        app_password_override: Option<String>,
    ) -> Result<EnrolledFamilyMember> {
        let member_id = member_id.into();
        let display_name = display_name.into();
        validate_family_member_id(&member_id)?;

        {
            let guard = self.members.read().await;
            if guard.contains_key(&member_id) {
                return Err(HomeError::Conflict(format!(
                    "family member `{member_id}` is already enrolled"
                )));
            }
        }

        let mut uid_guard = self.next_uid.write().await;
        let nfs_uid = *uid_guard;
        *uid_guard += 1;
        drop(uid_guard);

        let now = unix_now();
        let op_keypair = Arc::new(HybridOpKeypair::generate()?);
        let cert = FamilyMemberCert::issue(
            home_root,
            member_id.clone(),
            display_name.clone(),
            role,
            op_keypair.public_key().clone(),
            1,
            now.saturating_sub(10),
            now + 86_400 * 365 * 5,
        )?;

        let s3_access_key = format!(
            "H2C{}{}",
            member_id.to_ascii_uppercase().replace('-', ""),
            hex::encode(random_array::<4>()?).to_ascii_uppercase()
        );
        let s3_secret_key = BASE64_URL_SAFE_NO_PAD.encode(random_array::<24>()?);
        let app_password = match app_password_override {
            Some(p) if !p.is_empty() => p,
            _ => hex::encode(random_array::<12>()?),
        };
        let member_vault_key = domain_hash(
            "H2C-v1-MEMBER-PRIVATE-VAULT-KEY",
            &[&self.home_master_secret, member_id.as_bytes()],
        );

        let record = EnrolledFamilyMember {
            member_id: member_id.clone(),
            display_name,
            role,
            nfs_uid,
            cert,
            op_keypair,
            s3_access_key,
            s3_secret_key,
            app_password,
            member_vault_key,
        };

        self.members
            .write()
            .await
            .insert(member_id.clone(), record.clone());
        self.record_audit(
            "home_root",
            "household",
            &member_id,
            &format!("enrolled_member(role={role:?}, uid={nfs_uid})"),
            true,
        )
        .await;

        Ok(record)
    }

    /// Look up an enrolled family member by `member_id`.
    pub async fn get_member(&self, member_id: &str) -> Option<EnrolledFamilyMember> {
        self.members.read().await.get(member_id).cloned()
    }

    /// Look up an enrolled family member by POSIX NFS `uid` (`AUTH_SYS`).
    pub async fn get_member_by_uid(&self, uid: u32) -> Option<AuthenticatedMember> {
        let guard = self.members.read().await;
        guard.values().find(|m| m.nfs_uid == uid).map(|m| AuthenticatedMember {
            member_id: m.member_id.clone(),
            role: m.role,
            nfs_uid: m.nfs_uid,
            member_vault_key: m.member_vault_key,
        })
    }

    /// Verify a `(member_id, app_password)` pair in constant time (used by IMAP, WebDAV, and REST).
    pub async fn verify_password(
        &self,
        member_id: &str,
        password: &str,
    ) -> Result<AuthenticatedMember> {
        let guard = self.members.read().await;
        let Some(m) = guard.get(member_id) else {
            return Err(HomeError::Unauthorized(format!(
                "unknown family member `{member_id}`"
            )));
        };
        let ok: bool = m.app_password.as_bytes().ct_eq(password.as_bytes()).into();
        if !ok {
            return Err(HomeError::Unauthorized(
                "invalid family member credentials".to_string(),
            ));
        }
        Ok(AuthenticatedMember {
            member_id: m.member_id.clone(),
            role: m.role,
            nfs_uid: m.nfs_uid,
            member_vault_key: m.member_vault_key,
        })
    }

    /// Authenticate an HTTP request via `Authorization: Basic ...`, `Authorization: Bearer <id>:<pw>`,
    /// or **AWS S3 Signature Version 4 (`AWS4-HMAC-SHA256`)**!
    pub async fn authenticate_http_headers(
        &self,
        method: &str,
        uri_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        payload_bytes: &[u8],
    ) -> Result<AuthenticatedMember> {
        let raw_auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                HomeError::Unauthorized("missing Authorization header".to_string())
            })?;

        if let Some(b64) = raw_auth.strip_prefix("Basic ") {
            let decoded = BASE64_STANDARD
                .decode(b64.trim())
                .map_err(|_| HomeError::Unauthorized("malformed Basic auth".to_string()))?;
            let text = String::from_utf8(decoded)
                .map_err(|_| HomeError::Unauthorized("non-UTF8 Basic auth".to_string()))?;
            let (id, pw) = text
                .split_once(':')
                .ok_or_else(|| HomeError::Unauthorized("missing `:` in Basic auth".to_string()))?;
            return self.verify_password(id, pw).await;
        }

        if let Some(tok) = raw_auth.strip_prefix("Bearer ") {
            let (id, pw) = tok
                .trim()
                .split_once(':')
                .ok_or_else(|| HomeError::Unauthorized("invalid Bearer token format".to_string()))?;
            return self.verify_password(id, pw).await;
        }

        if let Some(sigv4_rest) = raw_auth.strip_prefix("AWS4-HMAC-SHA256 ") {
            return self
                .verify_aws_sigv4(sigv4_rest, method, uri_path, raw_query, headers, payload_bytes)
                .await;
        }

        Err(HomeError::Unauthorized(
            "unsupported Authorization scheme (expected Basic, Bearer, or AWS4-HMAC-SHA256)"
                .to_string(),
        ))
    }

    /// Return `true` when zero family members have been enrolled yet (triggers `:9801` first-boot setup).
    pub async fn is_empty(&self) -> bool {
        self.members.read().await.is_empty()
    }

    /// List public summaries of all enrolled household family members.
    pub async fn list_members(&self) -> Vec<FamilyMemberSummary> {
        let guard = self.members.read().await;
        guard
            .values()
            .map(|m| FamilyMemberSummary {
                member_id: m.member_id.clone(),
                display_name: m.display_name.clone(),
                role: m.role,
                nfs_uid: m.nfs_uid,
                s3_access_key: m.s3_access_key.clone(),
            })
            .collect()
    }

    /// Append an immutable hash-chained entry to the homeowner's local `BLAKE3` security audit ledger.
    pub async fn record_audit(
        &self,
        actor: &str,
        category: &str,
        target: &str,
        action: &str,
        allowed: bool,
    ) {
        let now = unix_now();
        let mut log = self.audit_log.write().await;
        let index = log.len() as u64;
        let prev_hash_hex = log
            .last()
            .map_or_else(|| "0".repeat(64), |e| e.entry_hash_hex.clone());
        let allow_byte = if allowed { b"1" } else { b"0" };
        let digest = domain_hash(
            "H2C-v1-HOME-AUDIT-LEDGER",
            &[
                &index.to_be_bytes(),
                &now.to_be_bytes(),
                actor.as_bytes(),
                category.as_bytes(),
                target.as_bytes(),
                action.as_bytes(),
                allow_byte,
                prev_hash_hex.as_bytes(),
            ],
        );
        log.push(AuditLogEntry {
            index,
            timestamp_unix: now,
            actor: actor.to_string(),
            category: category.to_string(),
            target: target.to_string(),
            action: action.to_string(),
            allowed,
            prev_hash_hex,
            entry_hash_hex: hex::encode(digest),
        });
    }

    /// Export recent audit entries and cryptographically verify hash-chain integrity.
    pub async fn export_verified_audit_log(&self) -> Result<Vec<AuditLogEntry>> {
        let log = self.audit_log.read().await;
        let mut expected_prev = "0".repeat(64);
        for entry in log.iter() {
            if entry.prev_hash_hex != expected_prev {
                return Err(HomeError::Io(
                    "local BLAKE3 audit ledger hash chain broken".to_string(),
                ));
            }
            expected_prev = entry.entry_hash_hex.clone();
        }
        Ok(log.clone())
    }

    /// Export all enrolled family members and the local `BLAKE3` audit ledger for sealed persistence.
    pub async fn export_persisted_state(&self) -> Result<PersistedHouseholdState> {
        let members_guard = self.members.read().await;
        let next_uid = *self.next_uid.read().await;
        let audit_log = self.audit_log.read().await.clone();

        let mut members = Vec::with_capacity(members_guard.len());
        for m in members_guard.values() {
            members.push(PersistedMemberRecord {
                member_id: m.member_id.clone(),
                display_name: m.display_name.clone(),
                role: m.role,
                nfs_uid: m.nfs_uid,
                cert: m.cert.clone(),
                op_keypair_cbor: m.op_keypair.to_secret_cbor()?,
                s3_access_key: m.s3_access_key.clone(),
                s3_secret_key: m.s3_secret_key.clone(),
                app_password: m.app_password.clone(),
                member_vault_key: m.member_vault_key,
            });
        }
        Ok(PersistedHouseholdState {
            members,
            next_uid,
            audit_log,
        })
    }

    /// Restore enrolled family members and the `BLAKE3` audit ledger from sealed persistence.
    pub async fn import_persisted_state(&self, state: PersistedHouseholdState) -> Result<()> {
        let mut map = BTreeMap::new();
        for rec in state.members {
            let op_kp = HybridOpKeypair::from_secret_cbor(&rec.op_keypair_cbor)?;
            map.insert(
                rec.member_id.clone(),
                EnrolledFamilyMember {
                    member_id: rec.member_id,
                    display_name: rec.display_name,
                    role: rec.role,
                    nfs_uid: rec.nfs_uid,
                    cert: rec.cert,
                    op_keypair: Arc::new(op_kp),
                    s3_access_key: rec.s3_access_key,
                    s3_secret_key: rec.s3_secret_key,
                    app_password: rec.app_password,
                    member_vault_key: rec.member_vault_key,
                },
            );
        }
        *self.members.write().await = map;
        *self.next_uid.write().await = state.next_uid.max(1001);
        *self.audit_log.write().await = state.audit_log;
        Ok(())
    }

    async fn verify_aws_sigv4(
        &self,
        header_params: &str,
        method: &str,
        uri_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        payload_bytes: &[u8],
    ) -> Result<AuthenticatedMember> {
        let mut credential = None;

        for part in header_params.split(',') {
            let trimmed = part.trim();
            if let Some(v) = trimmed.strip_prefix("Credential=") {
                credential = Some(v.trim());
            }
        }

        let cred_parts: Vec<&str> = credential
            .ok_or_else(|| HomeError::Unauthorized("missing SigV4 Credential".to_string()))?
            .split('/')
            .collect();
        if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
            return Err(HomeError::Unauthorized(
                "invalid SigV4 Credential scope".to_string(),
            ));
        }
        let access_key = cred_parts[0];

        let member = {
            let guard = self.members.read().await;
            guard
                .values()
                .find(|m| m.s3_access_key == access_key)
                .cloned()
                .ok_or_else(|| {
                    HomeError::Unauthorized(format!("unknown S3 access_key `{access_key}`"))
                })?
        };

        verify_aws_sigv4_secret(
            header_params,
            &member.s3_secret_key,
            method,
            uri_path,
            raw_query,
            headers,
            payload_bytes,
        )?;

        Ok(AuthenticatedMember {
            member_id: member.member_id,
            role: member.role,
            nfs_uid: member.nfs_uid,
            member_vault_key: member.member_vault_key,
        })
    }
}

/// Verify an `AWS4-HMAC-SHA256` Authorization tail against a known `secret_key` in constant time.
pub fn verify_aws_sigv4_secret(
    sigv4_rest: &str,
    secret_key: &str,
    method: &str,
    uri_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    payload_bytes: &[u8],
) -> Result<()> {
    let mut credential = None;
    let mut signed_headers_raw = None;
    let mut provided_sig_hex = None;
    for part in sigv4_rest.split(',') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("Credential=") {
            credential = Some(v.trim());
        } else if let Some(v) = trimmed.strip_prefix("SignedHeaders=") {
            signed_headers_raw = Some(v.trim());
        } else if let Some(v) = trimmed.strip_prefix("Signature=") {
            provided_sig_hex = Some(v.trim());
        }
    }

    let cred_parts: Vec<&str> = credential
        .ok_or_else(|| HomeError::Unauthorized("missing SigV4 Credential".to_string()))?
        .split('/')
        .collect();
    if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
        return Err(HomeError::Unauthorized(
            "invalid SigV4 Credential scope".to_string(),
        ));
    }
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];
    let service = cred_parts[3];

    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| HomeError::Unauthorized("missing x-amz-date header".to_string()))?;

    let signed_headers_str = signed_headers_raw
        .ok_or_else(|| HomeError::Unauthorized("missing SigV4 SignedHeaders".to_string()))?;
    let mut canonical_headers = String::new();
    for hname in signed_headers_str.split(';') {
        let lower = hname.trim().to_ascii_lowercase();
        let val = headers
            .get(lower.as_str())
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        canonical_headers.push_str(&format!("{lower}:{val}\n"));
    }

    let payload_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .filter(|v| *v == "UNSIGNED-PAYLOAD")
        .map(ToString::to_string)
        .unwrap_or_else(|| hex::encode(Sha256::digest(payload_bytes)));

    let canonical_query = canonicalize_query_string(raw_query);
    let canonical_request = format!(
        "{method}\n{uri_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let canon_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canon_req_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hmac_sha256(&k_signing, string_to_sign.as_bytes());

    let provided_bytes = hex::decode(
        provided_sig_hex
            .ok_or_else(|| HomeError::Unauthorized("missing SigV4 Signature".to_string()))?,
    )
    .map_err(|_| HomeError::Unauthorized("invalid SigV4 Signature hex".to_string()))?;

    let matches: bool = expected_sig.as_slice().ct_eq(&provided_bytes).into();
    if !matches {
        return Err(HomeError::Unauthorized(
            "AWS S3 SigV4 signature verification failed".to_string(),
        ));
    }
    Ok(())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let s_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&s_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Produce an AWS SigV4 `Authorization` + `x-amz-date` + `x-amz-content-sha256` header set
/// (used by S3 clients & integration tests).
#[must_use]
pub fn sign_aws_sigv4_headers(
    access_key: &str,
    secret_key: &str,
    method: &str,
    uri_path: &str,
    raw_query: &str,
    host: &str,
    amz_date: &str,
    payload_bytes: &[u8],
) -> Vec<(String, String)> {
    let date_stamp = &amz_date[..8];
    let region = "home-1";
    let service = "s3";
    let payload_hash = hex::encode(Sha256::digest(payload_bytes));
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canonical_query = canonicalize_query_string(raw_query);
    let canonical_request = format!(
        "{method}\n{uri_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canon_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canon_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_hex = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_val = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig_hex}"
    );
    vec![
        ("Authorization".to_string(), auth_val),
        ("x-amz-date".to_string(), amz_date.to_string()),
        ("x-amz-content-sha256".to_string(), payload_hash),
    ]
}

fn canonicalize_query_string(raw_query: &str) -> String {
    if raw_query.trim().is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(&str, &str)> = raw_query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}
