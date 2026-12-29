//! Commercial Service Integration: Opaque API Keys (`h2c_ak_...`), Scoped AWS S3 SigV4 Keys
//! (`AKIAH2C...`), and OAuth2 Authorization Code + PKCE (`S256`) "Connect My Home Cloud" Flow.
//!
//! All three mechanisms layer directly on top of `h2c-homed`'s default-deny `HomeFeatureFirewall`
//! (`ObjectStorageOptInGrant`, `DatabaseOptInGrant`) and physically isolated SQLite/storage namespaces.

use std::{collections::BTreeMap, time::Duration};

use axum::http::{HeaderMap, header};
use base64::prelude::*;
use h2c_advd::unix_now;
use h2c_core::{
    DbOperation,
    crypto::hash::{domain_hash, random_array},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::{
    accounts::verify_aws_sigv4_secret,
    db::DbTenantScope,
    error::{HomeError, Result},
};

/// Header carrying a revocable opaque commercial API key (`h2c_ak_...`).
pub const API_KEY_HEADER: &str = "x-h2c-api-key";
/// Default authorization code lifetime (5 minutes).
pub const OAUTH_CODE_TTL_SECS: u64 = 300;
/// Default minted commercial API key lifetime (90 days).
pub const DEFAULT_API_KEY_TTL_SECS: u64 = 90 * 86_400;

/// Bucket + prefix permission scope bound to a commercial API key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommercialStorageScope {
    pub bucket: String,
    pub prefix: String,
    pub allow_read: bool,
    pub allow_write: bool,
}

impl CommercialStorageScope {
    /// Check whether this scope permits `is_write` access to `(bucket, key)`.
    #[must_use]
    pub fn permits(&self, bucket: &str, key: &str, is_write: bool) -> bool {
        if self.bucket != bucket && self.bucket != "*" {
            return false;
        }
        let clean_prefix = self.prefix.trim_start_matches('/');
        let clean_key = key.trim_start_matches('/');
        if !clean_prefix.is_empty() && !clean_key.starts_with(clean_prefix) {
            return false;
        }
        if is_write {
            self.allow_write
        } else {
            self.allow_read
        }
    }
}

/// Isolated SQLite database scope bound to a commercial API key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommercialDbScope {
    pub db_scope: String,
    pub allow_select: bool,
    pub allow_write: bool,
    pub allow_migrate: bool,
    pub allow_vault_read: bool,
}

impl CommercialDbScope {
    /// Check whether this scope permits `op` on `db_scope`.
    #[must_use]
    pub fn permits(&self, db_scope: &str, op: DbOperation) -> bool {
        if self.db_scope != db_scope {
            return false;
        }
        match op {
            DbOperation::Select => self.allow_select,
            DbOperation::InsertUpdate | DbOperation::Delete => self.allow_write,
            DbOperation::MigrateSchema => self.allow_migrate,
            DbOperation::ReadEncryptedVaultField => self.allow_vault_read,
        }
    }
}

/// Persisted record for a minted commercial API key & paired S3 SigV4 access key.
///
/// The plaintext opaque `h2c_ak_...` bearer key is NEVER stored — only its `BLAKE3` digest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommercialApiKeyRecord {
    pub key_id: String,
    pub label: String,
    pub client_id: Option<String>,
    pub created_by: String,
    pub api_key_hash_hex: String,
    pub s3_access_key_id: String,
    pub s3_secret_key: String,
    pub storage_scopes: Vec<CommercialStorageScope>,
    pub db_scopes: Vec<CommercialDbScope>,
    pub scope_string: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub revoked: bool,
}

/// Public summary safe to display in the `:9801` web panel (omits secret material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommercialApiKeySummary {
    pub key_id: String,
    pub label: String,
    pub client_id: Option<String>,
    pub created_by: String,
    pub s3_access_key_id: String,
    pub storage_scopes: Vec<CommercialStorageScope>,
    pub db_scopes: Vec<CommercialDbScope>,
    pub scope_string: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub revoked: bool,
}

impl From<&CommercialApiKeyRecord> for CommercialApiKeySummary {
    fn from(r: &CommercialApiKeyRecord) -> Self {
        Self {
            key_id: r.key_id.clone(),
            label: r.label.clone(),
            client_id: r.client_id.clone(),
            created_by: r.created_by.clone(),
            s3_access_key_id: r.s3_access_key_id.clone(),
            storage_scopes: r.storage_scopes.clone(),
            db_scopes: r.db_scopes.clone(),
            scope_string: r.scope_string.clone(),
            created_at_unix: r.created_at_unix,
            expires_at_unix: r.expires_at_unix,
            revoked: r.revoked,
        }
    }
}

/// Returned once when minting a new commercial API key or completing `POST /oauth/token`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MintedCommercialKey {
    pub key_id: String,
    pub api_key: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: String,
    pub scope_string: String,
    pub expires_at_unix: u64,
    pub expires_in: u64,
}

/// Request body to mint a commercial API key directly from the `:9801` admin panel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MintCommercialKeyRequest {
    pub label: String,
    pub client_id: Option<String>,
    pub scope: String,
    pub ttl_days: Option<u64>,
}

/// Pending single-use OAuth2 authorization code (held in volatile memory only).
#[derive(Clone, Debug)]
struct PendingOAuthCode {
    client_id: String,
    app_label: String,
    redirect_uri: String,
    approved_by: String,
    scope_string: String,
    storage_scopes: Vec<CommercialStorageScope>,
    db_scopes: Vec<CommercialDbScope>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    expires_at_unix: u64,
}

/// Verified commercial caller identity resolved from `Bearer h2c_ak_...`, `X-H2C-Api-Key`,
/// or `AWS4-HMAC-SHA256` SigV4 using a commercial `AKIAH2C...` access key.
#[derive(Clone, Debug)]
pub struct CommercialCaller {
    pub key_id: String,
    pub label: String,
    pub owner_member_id: String,
    pub storage_scopes: Vec<CommercialStorageScope>,
    pub db_scopes: Vec<CommercialDbScope>,
}

impl CommercialCaller {
    /// Ensure this commercial key allows `is_write` access to S3/WebDAV `(bucket, key)`.
    pub fn enforce_storage(&self, bucket: &str, key: &str, is_write: bool) -> Result<()> {
        if self
            .storage_scopes
            .iter()
            .any(|s| s.permits(bucket, key, is_write))
        {
            Ok(())
        } else {
            Err(HomeError::Forbidden(format!(
                "commercial API key `{}` does not grant {} access to `{bucket}/{key}`",
                self.label,
                if is_write { "write" } else { "read" }
            )))
        }
    }

    /// Ensure this commercial key allows `op` on isolated SQLite database `db_scope`.
    pub fn enforce_db(&self, db_scope: &str, op: DbOperation) -> Result<()> {
        if self.db_scopes.iter().any(|s| s.permits(db_scope, op)) {
            Ok(())
        } else {
            Err(HomeError::Forbidden(format!(
                "commercial API key `{}` does not grant `{op:?}` on database `{db_scope}`",
                self.label
            )))
        }
    }
}

/// Serializable state persisted inside `control-plane.sealed.cbor`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PersistedCommercialState {
    pub keys: BTreeMap<String, CommercialApiKeyRecord>,
}

/// Thread-safe registry of opaque commercial API keys, paired SigV4 keys, and OAuth2 PKCE codes.
#[derive(Default)]
pub struct CommercialAccessRegistry {
    keys: RwLock<BTreeMap<String, CommercialApiKeyRecord>>,
    pending_codes: RwLock<BTreeMap<String, PendingOAuthCode>>,
}

impl CommercialAccessRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a new revocable opaque API key (`h2c_ak_...`) + paired S3 SigV4 keypair (`AKIAH2C...`).
    pub async fn mint_key(
        &self,
        label: impl Into<String>,
        client_id: Option<String>,
        created_by: impl Into<String>,
        scope_string: &str,
        ttl_secs: u64,
    ) -> Result<MintedCommercialKey> {
        let (storage_scopes, db_scopes) = parse_oauth_scope_string(scope_string)?;
        let now = unix_now();
        let effective_ttl = ttl_secs.max(60);
        let expires_at_unix = now.saturating_add(effective_ttl);

        let key_id = format!("h2c_key_{}", hex::encode(random_array::<8>()?));
        let api_key = format!("h2c_ak_{}", hex::encode(random_array::<24>()?));
        let api_key_hash_hex = hash_opaque_api_key(&api_key);
        let s3_access_key_id = format!(
            "AKIAH2C{}",
            hex::encode_upper(random_array::<8>()?)
        );
        let s3_secret_key = BASE64_URL_SAFE_NO_PAD.encode(random_array::<30>()?);

        let rec = CommercialApiKeyRecord {
            key_id: key_id.clone(),
            label: label.into(),
            client_id,
            created_by: created_by.into(),
            api_key_hash_hex,
            s3_access_key_id: s3_access_key_id.clone(),
            s3_secret_key: s3_secret_key.clone(),
            storage_scopes,
            db_scopes,
            scope_string: scope_string.trim().to_string(),
            created_at_unix: now,
            expires_at_unix,
            revoked: false,
        };
        self.keys.write().await.insert(key_id.clone(), rec);

        Ok(MintedCommercialKey {
            key_id,
            api_key,
            s3_access_key_id,
            s3_secret_access_key: s3_secret_key,
            scope_string: scope_string.trim().to_string(),
            expires_at_unix,
            expires_in: effective_ttl,
        })
    }

    /// List public summaries of all commercial API keys (active and revoked).
    pub async fn list_summaries(&self) -> Vec<CommercialApiKeySummary> {
        self.keys
            .read()
            .await
            .values()
            .map(CommercialApiKeySummary::from)
            .collect()
    }

    /// Revoke a commercial API key and its paired S3 SigV4 credentials immediately.
    pub async fn revoke_key(&self, key_id: &str) -> Result<CommercialApiKeySummary> {
        let mut guard = self.keys.write().await;
        let rec = guard
            .get_mut(key_id)
            .ok_or_else(|| HomeError::NotFound(format!("commercial API key `{key_id}`")))?;
        rec.revoked = true;
        Ok(CommercialApiKeySummary::from(&*rec))
    }

    /// Attempt to authenticate an HTTP request via `X-H2C-Api-Key: h2c_ak_...` or
    /// `Authorization: Bearer h2c_ak_...`. Returns `Ok(None)` if no opaque API key is present.
    pub async fn try_authenticate_bearer_or_header(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<CommercialCaller>> {
        let candidate = headers
            .get(API_KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .or_else(|| {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|h| h.strip_prefix("Bearer "))
                    .map(str::trim)
                    .filter(|tok| tok.starts_with("h2c_ak_"))
            });

        let Some(raw_key) = candidate else {
            return Ok(None);
        };

        let provided_hash = hash_opaque_api_key(raw_key);
        let now = unix_now();
        let guard = self.keys.read().await;
        for rec in guard.values() {
            let eq: bool = rec
                .api_key_hash_hex
                .as_bytes()
                .ct_eq(provided_hash.as_bytes())
                .into();
            if eq {
                if rec.revoked {
                    return Err(HomeError::Forbidden(format!(
                        "commercial API key `{}` has been revoked",
                        rec.key_id
                    )));
                }
                if now >= rec.expires_at_unix {
                    return Err(HomeError::Unauthorized(format!(
                        "commercial API key `{}` has expired",
                        rec.key_id
                    )));
                }
                return Ok(Some(CommercialCaller {
                    key_id: rec.key_id.clone(),
                    label: rec.label.clone(),
                    owner_member_id: rec.created_by.clone(),
                    storage_scopes: rec.storage_scopes.clone(),
                    db_scopes: rec.db_scopes.clone(),
                }));
            }
        }
        Err(HomeError::Unauthorized(
            "invalid commercial API key".to_string(),
        ))
    }

    /// Attempt to authenticate an `AWS4-HMAC-SHA256` request whose `Credential` starts with
    /// a commercial `AKIAH2C...` access key. Returns `Ok(None)` if not a commercial SigV4 key.
    pub async fn try_authenticate_sigv4(
        &self,
        method: &str,
        uri_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        payload_bytes: &[u8],
    ) -> Result<Option<CommercialCaller>> {
        let Some(auth_val) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Ok(None);
        };
        let Some(sigv4_rest) = auth_val.strip_prefix("AWS4-HMAC-SHA256 ") else {
            return Ok(None);
        };
        let Some(access_key) = extract_sigv4_access_key(sigv4_rest) else {
            return Ok(None);
        };
        if !access_key.starts_with("AKIAH2C") {
            return Ok(None);
        }

        let rec = {
            let guard = self.keys.read().await;
            guard
                .values()
                .find(|r| r.s3_access_key_id == access_key)
                .cloned()
                .ok_or_else(|| {
                    HomeError::Unauthorized(format!(
                        "unknown commercial S3 access key `{access_key}`"
                    ))
                })?
        };
        if rec.revoked {
            return Err(HomeError::Forbidden(format!(
                "commercial S3 key `{access_key}` has been revoked"
            )));
        }
        if unix_now() >= rec.expires_at_unix {
            return Err(HomeError::Unauthorized(format!(
                "commercial S3 key `{access_key}` has expired"
            )));
        }

        verify_aws_sigv4_secret(
            sigv4_rest,
            &rec.s3_secret_key,
            method,
            uri_path,
            raw_query,
            headers,
            payload_bytes,
        )?;

        Ok(Some(CommercialCaller {
            key_id: rec.key_id,
            label: rec.label,
            owner_member_id: rec.created_by,
            storage_scopes: rec.storage_scopes,
            db_scopes: rec.db_scopes,
        }))
    }

    /// Create a short-lived, single-use OAuth2 authorization code after homeowner consent.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_authorization_code(
        &self,
        client_id: String,
        app_label: String,
        redirect_uri: String,
        approved_by: String,
        scope_string: &str,
        code_challenge: Option<String>,
        code_challenge_method: Option<String>,
    ) -> Result<String> {
        validate_oauth_redirect_uri(&redirect_uri)?;
        let (storage_scopes, db_scopes) = parse_oauth_scope_string(scope_string)?;
        let code = format!("h2c_code_{}", hex::encode(random_array::<16>()?));
        let now = unix_now();

        let pending = PendingOAuthCode {
            client_id,
            app_label,
            redirect_uri,
            approved_by,
            scope_string: scope_string.trim().to_string(),
            storage_scopes,
            db_scopes,
            code_challenge,
            code_challenge_method,
            expires_at_unix: now.saturating_add(OAUTH_CODE_TTL_SECS),
        };
        self.pending_codes
            .write()
            .await
            .insert(code.clone(), pending);
        Ok(code)
    }

    /// Exchange a single-use OAuth2 authorization code (verifying `client_id`, `redirect_uri`,
    /// and PKCE `S256` challenge when provided) for a scoped opaque API key + S3 SigV4 keypair.
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        ttl_secs: u64,
    ) -> Result<MintedCommercialKey> {
        let pending = self
            .pending_codes
            .write()
            .await
            .remove(code.trim())
            .ok_or_else(|| {
                HomeError::Unauthorized("invalid or already-consumed OAuth2 code".to_string())
            })?;

        if unix_now() >= pending.expires_at_unix {
            return Err(HomeError::Unauthorized("OAuth2 authorization code expired".to_string()));
        }
        if pending.client_id != client_id || pending.redirect_uri != redirect_uri {
            return Err(HomeError::Forbidden(
                "OAuth2 client_id or redirect_uri mismatch".to_string(),
            ));
        }

        // Enforce PKCE S256 if a code_challenge was supplied at `/oauth/authorize`
        if let Some(expected_challenge) = &pending.code_challenge {
            let method = pending
                .code_challenge_method
                .as_deref()
                .unwrap_or("S256");
            if method != "S256" {
                return Err(HomeError::BadRequest(format!(
                    "unsupported PKCE code_challenge_method `{method}` (only S256 allowed)"
                )));
            }
            let verifier = code_verifier.ok_or_else(|| {
                HomeError::Unauthorized("missing PKCE code_verifier".to_string())
            })?;
            let computed = compute_pkce_s256_challenge(verifier);
            let ok: bool = computed
                .as_bytes()
                .ct_eq(expected_challenge.trim().as_bytes())
                .into();
            if !ok {
                return Err(HomeError::Unauthorized(
                    "PKCE S256 code_verifier mismatch".to_string(),
                ));
            }
        }

        // Keep exact parsed scopes intact
        let _ = (&pending.storage_scopes, &pending.db_scopes);
        self.mint_key(
            pending.app_label,
            Some(pending.client_id),
            pending.approved_by,
            &pending.scope_string,
            ttl_secs,
        )
        .await
    }

    pub async fn export_persisted_state(&self) -> PersistedCommercialState {
        PersistedCommercialState {
            keys: self.keys.read().await.clone(),
        }
    }

    pub async fn import_persisted_state(&self, state: PersistedCommercialState) {
        *self.keys.write().await = state.keys;
    }

    /// Spawn a background cleanup note-free helper (unused placeholder kept synchronous-safe).
    #[must_use]
    pub const fn default_key_ttl() -> Duration {
        Duration::from_secs(DEFAULT_API_KEY_TTL_SECS)
    }
}

/// Compute RFC 7636 PKCE `S256` challenge (`BASE64URL_NOPAD(SHA256(verifier))`).
#[must_use]
pub fn compute_pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    BASE64_URL_SAFE_NO_PAD.encode(digest)
}

/// Hash an opaque `h2c_ak_...` key using domain-separated `BLAKE3`.
#[must_use]
pub fn hash_opaque_api_key(raw_key: &str) -> String {
    hex::encode(domain_hash("H2C-v1-COMMERCIAL-API-KEY", &[raw_key.as_bytes()]))
}

/// Parse space-separated OAuth2 / API-key scopes into storage and database scopes.
///
/// Examples:
/// - `s3:read:family-photos/2026/`
/// - `s3:write:photos/`
/// - `s3:readwrite:family-photos/`
/// - `db:select:corp:ryan:acme_photos`
/// - `db:write:corp:ryan:acme_photos`
/// - `db:migrate:corp:ryan:acme_photos`
/// - `db:vault_read:member:ryan:vault_cards`
pub fn parse_oauth_scope_string(
    raw: &str,
) -> Result<(Vec<CommercialStorageScope>, Vec<CommercialDbScope>)> {
    let mut storage = Vec::new();
    let mut db_map: BTreeMap<String, CommercialDbScope> = BTreeMap::new();

    for token in raw.split_whitespace() {
        if let Some(rest) = token.strip_prefix("s3:") {
            let (mode, target) = rest.split_once(':').ok_or_else(|| {
                HomeError::BadRequest(format!(
                    "invalid s3 scope `{token}` (expected `s3:<read|write|readwrite>:<bucket>[/<prefix>]`)"
                ))
            })?;
            let (allow_read, allow_write) = match mode {
                "read" => (true, false),
                "write" => (false, true),
                "readwrite" => (true, true),
                _ => {
                    return Err(HomeError::BadRequest(format!(
                        "invalid s3 scope mode `{mode}` in `{token}`"
                    )));
                }
            };
            let (bucket, prefix) = match target.split_once('/') {
                Some((b, p)) => (b.trim(), p.trim()),
                None => (target.trim(), ""),
            };
            if bucket.is_empty() {
                return Err(HomeError::BadRequest(format!(
                    "empty bucket name in scope `{token}`"
                )));
            }
            storage.push(CommercialStorageScope {
                bucket: bucket.to_string(),
                prefix: prefix.to_string(),
                allow_read,
                allow_write,
            });
        } else if let Some(rest) = token.strip_prefix("db:") {
            let (mode, db_scope) = rest.split_once(':').ok_or_else(|| {
                HomeError::BadRequest(format!(
                    "invalid db scope `{token}` (expected `db:<select|write|migrate|vault_read>:<db_scope>`)"
                ))
            })?;
            let parsed = DbTenantScope::parse(db_scope)?;
            let canonical = parsed.canonical_id();
            let entry = db_map.entry(canonical.clone()).or_insert(CommercialDbScope {
                db_scope: canonical,
                allow_select: false,
                allow_write: false,
                allow_migrate: false,
                allow_vault_read: false,
            });
            match mode {
                "select" => entry.allow_select = true,
                "write" => entry.allow_write = true,
                "migrate" => entry.allow_migrate = true,
                "vault_read" => entry.allow_vault_read = true,
                _ => {
                    return Err(HomeError::BadRequest(format!(
                        "invalid db scope mode `{mode}` in `{token}`"
                    )));
                }
            }
        } else {
            return Err(HomeError::BadRequest(format!(
                "unsupported OpenH2C scope `{token}` (expected `s3:...` or `db:...`)"
            )));
        }
    }

    if storage.is_empty() && db_map.is_empty() {
        return Err(HomeError::BadRequest(
            "at least one `s3:...` or `db:...` scope is required".to_string(),
        ));
    }
    Ok((storage, db_map.into_values().collect()))
}

fn extract_sigv4_access_key(sigv4_rest: &str) -> Option<&str> {
    for part in sigv4_rest.split(',') {
        if let Some(v) = part.trim().strip_prefix("Credential=") {
            return v.trim().split('/').next();
        }
    }
    None
}

fn validate_oauth_redirect_uri(uri: &str) -> Result<()> {
    let trimmed = uri.trim();
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("h2cs://")
        || trimmed.starts_with("h2c://")
    {
        Ok(())
    } else {
        Err(HomeError::BadRequest(format!(
            "unsupported OAuth2 redirect_uri `{trimmed}` (must use https://, h2cs://, h2c://, or loopback http://)"
        )))
    }
}

/// Render a clean, dependency-free "Connect My Home Cloud" OAuth2 consent page for `:9801`.
#[must_use]
pub fn render_oauth_consent_html(
    home_domain: &str,
    client_id: &str,
    app_label: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
) -> String {
    let scope_items: String = scope
        .split_whitespace()
        .map(|s| format!("<li><code>{}</code></li>", html_escape(s)))
        .collect();
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Connect {label} — {domain}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0a1020; color: #e8eefc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ max-width: 480px; width: 100%; background: #111a30; border: 1px solid #24345c; border-radius: 14px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  p {{ color: #9db0d6; font-size: 14px; line-height: 1.5; }}
  ul {{ background: #0c1428; border: 1px solid #1e2c4d; border-radius: 10px; padding: 14px 18px 14px 32px; margin: 16px 0; }}
  li {{ margin: 6px 0; font-size: 13px; }}
  code {{ color: #7cd4fd; }}
  .meta {{ font-size: 12px; color: #7c90b8; word-break: break-all; }}
  .actions {{ display: flex; gap: 10px; margin-top: 20px; }}
  button, a.deny {{ flex: 1; padding: 11px 16px; border-radius: 8px; font-weight: 600; font-size: 14px; text-align: center; text-decoration: none; cursor: pointer; border: none; }}
  button {{ background: #2563eb; color: #fff; }}
  a.deny {{ background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Connect {label} to {domain}</h1>
    <p>This app is requesting scoped access to your OpenH2C personal cloud. It will only be able to perform the actions listed below, and you can revoke its key in one click from your home panel.</p>
    <ul>{scope_items}</ul>
    <p class="meta"><strong>Client ID:</strong> {cid}<br/><strong>Redirect URI:</strong> {redir}</p>
    <form method="post" action="/oauth/approve">
      <input type="hidden" name="client_id" value="{cid}" />
      <input type="hidden" name="app_label" value="{label}" />
      <input type="hidden" name="redirect_uri" value="{redir}" />
      <input type="hidden" name="scope" value="{sc}" />
      <input type="hidden" name="state" value="{st}" />
      <input type="hidden" name="code_challenge" value="{cc}" />
      <input type="hidden" name="code_challenge_method" value="{ccm}" />
      <div class="actions">
        <a class="deny" href="{redir}?error=access_denied&state={st}">Deny</a>
        <button type="submit">Approve Access</button>
      </div>
    </form>
  </div>
</body>
</html>"#,
        label = html_escape(app_label),
        domain = html_escape(home_domain),
        cid = html_escape(client_id),
        redir = html_escape(redirect_uri),
        sc = html_escape(scope),
        st = html_escape(state),
        cc = html_escape(code_challenge),
        ccm = html_escape(code_challenge_method),
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
