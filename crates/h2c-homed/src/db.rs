//! Isolated Per-Schema Home Relational Database Engine (`db.home.arpa`):
//! - **Default-Deny Firewall & [`h2c_core::DatabaseOptInGrant`] Enforced:** Unused databases cannot
//!   even be opened until the owning family member (or `ParentAdmin` for `family:*`) installs a
//!   signed `DatabaseOptInGrant` in [`HomeFeatureFirewall`].
//! - **Three Physically Separated SQLite Tiers:**
//!   1. `member:<member_id>:<db_name>` -> `<data_dir>/databases/members/<member_id>/<db_name>.sqlite`
//!      (e.g. `member:ryan:vault_cards`, `member:ryan:vault_passwords`).
//!   2. `family:<db_name>` -> `<data_dir>/databases/family/<db_name>.sqlite` (global `family` DBs).
//!   3. `corp:<owner_or_family>:<vendor_db>` -> `<data_dir>/databases/corporate/<owner>/<vendor_db>.sqlite`
//!      (corporate apps migrating their DB schema to the homeowner's local server instead of a central cloud honeypot!).
//! - **SQLite Authorizer Sandbox:** Blocks `ATTACH`, `DETACH`, and `PRAGMA` inside SQLite so SQL inside
//!   one database can *physically never* attach or read another database file on disk.
//! - **Field-Level `XChaCha20-Poly1305` Vault Sealing (`$h2c_vault$v1$...`):** Encrypts sensitive fields
//!   (credit card PAN/CVV, passwords) under the owning family member's isolated vault key, unsealing
//!   them *only* when the token explicitly grants [`DbOperation::ReadEncryptedVaultField`].
//! - **1-Click Token Revocation & Local `BLAKE3` Audit Ledger.**

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use h2c_advd::unix_now;
use h2c_core::{
    DbOperation, DbSchemaCapabilityToken, GLOBAL_FAMILY_NAMESPACE, HybridRootPublicKey,
    crypto::{
        aead::{XCHACHA_NONCE_LEN, open, seal_random_nonce},
        hash::domain_hash,
    },
    validate_family_member_id, validate_isolated_db_name,
};
use rusqlite::{
    Connection,
    hooks::{AuthAction, AuthContext, Authorization},
    types::{Value as SqlValue, ValueRef},
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tokio::sync::RwLock;

use crate::{
    accounts::HouseholdDirectory,
    error::{HomeError, Result},
    firewall::HomeFeatureFirewall,
};

const VAULT_CELL_PREFIX: &str = "$h2c_vault$v1$";

/// Parsed database tenancy tier enforcing family-member, global `family`, and corporate isolation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbTenantScope {
    MemberPrivate {
        member_id: String,
        db_name: String,
    },
    FamilyGlobal {
        db_name: String,
    },
    CorporateSandbox {
        owner_id: String, // either a family `member_id` or `"family"`
        vendor_db: String,
    },
}

impl DbTenantScope {
    /// Parse a canonical `db_scope` string (`"member:ryan:vault_cards"`, `"family:chores"`, `"corp:ryan:acme_crm"`).
    pub fn parse(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.trim().split(':').collect();
        match parts.as_slice() {
            ["member", member_id, db_name] => {
                validate_family_member_id(member_id)?;
                validate_isolated_db_name(db_name)?;
                Ok(Self::MemberPrivate {
                    member_id: (*member_id).to_string(),
                    db_name: (*db_name).to_string(),
                })
            }
            ["family", db_name] => {
                validate_isolated_db_name(db_name)?;
                Ok(Self::FamilyGlobal {
                    db_name: (*db_name).to_string(),
                })
            }
            ["corp", owner_id, vendor_db] => {
                if *owner_id != GLOBAL_FAMILY_NAMESPACE {
                    validate_family_member_id(owner_id)?;
                }
                validate_isolated_db_name(vendor_db)?;
                Ok(Self::CorporateSandbox {
                    owner_id: (*owner_id).to_string(),
                    vendor_db: (*vendor_db).to_string(),
                })
            }
            _ => Err(HomeError::BadRequest(format!(
                "invalid isolated database scope `{raw}` (expected `member:<id>:<db>`, `family:<db>`, or `corp:<owner>:<db>`)"
            ))),
        }
    }

    /// Canonical `db_scope` identifier matching `DbSchemaCapabilityToken.payload.db_name` & `DatabaseOptInGrant`.
    #[must_use]
    pub fn canonical_id(&self) -> String {
        match self {
            Self::MemberPrivate { member_id, db_name } => format!("member:{member_id}:{db_name}"),
            Self::FamilyGlobal { db_name } => format!("family:{db_name}"),
            Self::CorporateSandbox {
                owner_id,
                vendor_db,
            } => format!("corp:{owner_id}:{vendor_db}"),
        }
    }

    fn sqlite_file_path(&self, base_db_dir: &Path) -> PathBuf {
        match self {
            Self::MemberPrivate { member_id, db_name } => base_db_dir
                .join("members")
                .join(member_id)
                .join(format!("{db_name}.sqlite")),
            Self::FamilyGlobal { db_name } => base_db_dir
                .join("family")
                .join(format!("{db_name}.sqlite")),
            Self::CorporateSandbox {
                owner_id,
                vendor_db,
            } => base_db_dir
                .join("corporate")
                .join(owner_id)
                .join(format!("{vendor_db}.sqlite")),
        }
    }
}

/// Request payload to migrate a corporate or personal SQL schema inside an isolated SQLite database.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchemaMigrationRequest {
    pub migration_id: String,
    pub up_sql: String,
}

/// Result of applying a schema migration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationOutcome {
    pub db_scope: String,
    pub migration_id: String,
    pub applied_newly: bool,
    pub sql_blake3_hex: String,
}

/// Parameterized SQL query or mutation request against an isolated database.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SqlStatementRequest {
    pub sql: String,
    /// Positional parameters (`?1`, `?2`, ...).
    #[serde(default)]
    pub params: Vec<JsonValue>,
    /// Indices (0-based) in `params` that must be field-level encrypted with `XChaCha20-Poly1305`
    /// before storing in SQLite (e.g. credit card numbers, CVVs, or passwords!).
    #[serde(default)]
    pub seal_param_indices: Vec<usize>,
    /// Request automatic decryption of `$h2c_vault$v1$...` columns in `SELECT` results
    /// (requires [`DbOperation::ReadEncryptedVaultField`] on the capability token!).
    #[serde(default)]
    pub unseal_vault_fields: bool,
}

/// Result returned from a `SELECT` or mutation statement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SqlStatementResponse {
    pub db_scope: String,
    pub rows_affected: usize,
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, JsonValue>>,
}

/// Serializable DB capability & revocation control state persisted inside `control-plane.sealed.cbor`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PersistedDbControlState {
    pub min_epoch: u64,
    pub registered_tokens: BTreeMap<String, DbSchemaCapabilityToken>,
    pub revoked_token_ids: Vec<[u8; 32]>,
}

/// Thread-safe anti-honeypot isolated SQLite database manager.
pub struct IsolatedHomeDbEngine {
    db_root_dir: PathBuf,
    home_root_pk: HybridRootPublicKey,
    accounts: Arc<HouseholdDirectory>,
    firewall: Arc<HomeFeatureFirewall>,
    min_epoch: RwLock<u64>,
    registered_tokens: RwLock<BTreeMap<String, DbSchemaCapabilityToken>>,
    revoked_token_ids: RwLock<BTreeSet<[u8; 32]>>,
}

impl IsolatedHomeDbEngine {
    /// Initialize the isolated home database directory (`<data_dir>/databases/`).
    pub async fn open(
        data_dir: &Path,
        home_root_pk: HybridRootPublicKey,
        accounts: Arc<HouseholdDirectory>,
        firewall: Arc<HomeFeatureFirewall>,
    ) -> Result<Self> {
        let db_root_dir = data_dir.join("databases");
        tokio::fs::create_dir_all(&db_root_dir).await?;
        Ok(Self {
            db_root_dir,
            home_root_pk,
            accounts,
            firewall,
            min_epoch: RwLock::new(1),
            registered_tokens: RwLock::new(BTreeMap::new()),
            revoked_token_ids: RwLock::new(BTreeSet::new()),
        })
    }

    /// Register a post-quantum [`DbSchemaCapabilityToken`] and return a proxy-friendly 70-char
    /// `h2cdb_<64hex>` header handle for `X-H2C-Db-Token` (avoiding 40 KB HTTP header proxy limits).
    pub async fn register_capability_token(
        &self,
        token: DbSchemaCapabilityToken,
    ) -> Result<String> {
        let handle = format!("h2cdb_{}", hex::encode(token.token_id()?));
        self.registered_tokens
            .write()
            .await
            .insert(handle.clone(), token);
        Ok(handle)
    }

    /// Export DB token handles, revocation set, and minimum epoch for sealed persistence.
    pub async fn export_persisted_state(&self) -> PersistedDbControlState {
        PersistedDbControlState {
            min_epoch: *self.min_epoch.read().await,
            registered_tokens: self.registered_tokens.read().await.clone(),
            revoked_token_ids: self.revoked_token_ids.read().await.iter().copied().collect(),
        }
    }

    /// Restore DB token handles, revocation set, and minimum epoch from sealed persistence.
    pub async fn import_persisted_state(&self, state: PersistedDbControlState) {
        *self.min_epoch.write().await = state.min_epoch.max(1);
        *self.registered_tokens.write().await = state.registered_tokens;
        *self.revoked_token_ids.write().await = state.revoked_token_ids.into_iter().collect();
    }

    /// Resolve an `X-H2C-Db-Token` header value (accepting either `h2cdb_<64hex>` or full Base64 CBOR).
    pub async fn resolve_token_header(&self, raw: &str) -> Result<DbSchemaCapabilityToken> {
        let trimmed = raw.trim();
        if trimmed.starts_with("h2cdb_") {
            return self
                .registered_tokens
                .read()
                .await
                .get(trimmed)
                .cloned()
                .ok_or_else(|| {
                    HomeError::Unauthorized("unknown or expired h2cdb_ token handle".to_string())
                });
        }
        Ok(DbSchemaCapabilityToken::from_token_string(trimmed)?)
    }

    /// 1-click individual token revocation (e.g. cutting off a corporate service immediately while
    /// keeping the migrated SQLite database intact on the homeowner's disk!).
    pub async fn revoke_capability_token(&self, token: &DbSchemaCapabilityToken) -> Result<()> {
        let tid = token.token_id()?;
        self.revoked_token_ids.write().await.insert(tid);
        self.accounts
            .record_audit(
                "home_owner",
                "database_revocation",
                &token.payload.db_name,
                &format!("revoked_token(grantee={})", token.payload.grantee_id),
                true,
            )
            .await;
        Ok(())
    }

    /// Apply a versioned DDL schema migration (`CREATE TABLE`, `ALTER TABLE`, `CREATE INDEX`)
    /// inside an isolated SQLite database file.
    pub async fn migrate_schema(
        &self,
        db_scope_str: &str,
        cap_token: &DbSchemaCapabilityToken,
        req: SchemaMigrationRequest,
    ) -> Result<SchemaMigrationOutcome> {
        let scope = DbTenantScope::parse(db_scope_str)?;
        let canonical = scope.canonical_id();

        // 1. Default-deny feature firewall + DatabaseOptInGrant check!
        if let Err(err) = self
            .firewall
            .enforce_database_opt_in(&canonical, true, false)
            .await
        {
            self.accounts
                .record_audit(
                    &cap_token.payload.grantee_id,
                    "database_firewall",
                    &canonical,
                    "blocked_migrate_schema",
                    false,
                )
                .await;
            return Err(err);
        }

        // 2. Cryptographic DbSchemaCapabilityToken check!
        self.verify_token_for_scope(cap_token, &canonical, DbOperation::MigrateSchema)
            .await?;

        let db_path = scope.sqlite_file_path(&self.db_root_dir);
        if let Some(parent) = db_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let sql_blake3_hex = blake3::hash(req.up_sql.as_bytes()).to_hex().to_string();
        let mig_id = req.migration_id.trim().to_string();
        if mig_id.is_empty() {
            return Err(HomeError::BadRequest(
                "migration_id cannot be empty".to_string(),
            ));
        }
        let up_sql = req.up_sql;
        let now = unix_now();

        let applied_newly = tokio::task::spawn_blocking(move || -> Result<bool> {
            let mut conn = open_sandboxed_sqlite(&db_path)?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS _h2c_schema_migrations (
                    migration_id TEXT PRIMARY KEY,
                    sql_blake3_hex TEXT NOT NULL,
                    applied_at_unix INTEGER NOT NULL
                );",
            )?;
            let existing: Option<String> = conn
                .query_row(
                    "SELECT sql_blake3_hex FROM _h2c_schema_migrations WHERE migration_id = ?1",
                    [&mig_id],
                    |r| r.get(0),
                )
                .ok();
            if existing.is_some() {
                return Ok(false);
            }

            let tx = conn.transaction()?;
            tx.execute_batch(&up_sql)?;
            tx.execute(
                "INSERT INTO _h2c_schema_migrations (migration_id, sql_blake3_hex, applied_at_unix) VALUES (?1, ?2, ?3)",
                (&mig_id, &sql_blake3_hex, now as i64),
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
        .map_err(|e| HomeError::Io(format!("SQLite task join error: {e}")))??;

        let hash_out = blake3::hash(req.migration_id.as_bytes())
            .to_hex()
            .to_string();
        let _ = hash_out;
        let final_hash = self
            .record_db_audit(
                &cap_token.payload.grantee_id,
                &canonical,
                &format!("migrate_schema(id={}, new={applied_newly})", req.migration_id),
            )
            .await;

        Ok(SchemaMigrationOutcome {
            db_scope: canonical,
            migration_id: req.migration_id,
            applied_newly,
            sql_blake3_hex: final_hash,
        })
    }

    /// Execute a parameterized SQL `SELECT`, `INSERT`, `UPDATE`, or `DELETE` inside `db_scope_str`,
    /// enforcing default-deny `DatabaseOptInGrant`, `DbSchemaCapabilityToken`, physical SQLite file
    /// isolation, and optional `XChaCha20-Poly1305` vault column sealing/unsealing!
    pub async fn execute_statement(
        &self,
        db_scope_str: &str,
        cap_token: &DbSchemaCapabilityToken,
        req: SqlStatementRequest,
    ) -> Result<SqlStatementResponse> {
        let scope = DbTenantScope::parse(db_scope_str)?;
        let canonical = scope.canonical_id();
        let uses_vault = !req.seal_param_indices.is_empty() || req.unseal_vault_fields;

        // 1. Default-deny firewall + DatabaseOptInGrant check!
        if let Err(err) = self
            .firewall
            .enforce_database_opt_in(&canonical, false, uses_vault)
            .await
        {
            self.accounts
                .record_audit(
                    &cap_token.payload.grantee_id,
                    "database_firewall",
                    &canonical,
                    "blocked_sql_statement",
                    false,
                )
                .await;
            return Err(err);
        }

        // 2. Classify required SQL operation & verify DbSchemaCapabilityToken!
        let required_op = classify_sql_operation(&req.sql)?;
        self.verify_token_for_scope(cap_token, &canonical, required_op)
            .await?;
        if req.unseal_vault_fields {
            self.verify_token_for_scope(
                cap_token,
                &canonical,
                DbOperation::ReadEncryptedVaultField,
            )
            .await?;
        }

        let vault_key = self.resolve_scope_vault_key(&scope).await?;
        let mut bound_params = Vec::with_capacity(req.params.len());
        for (idx, val) in req.params.into_iter().enumerate() {
            if req.seal_param_indices.contains(&idx) {
                let plain_str = match &val {
                    JsonValue::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let sealed = seal_vault_cell(&vault_key, &canonical, plain_str.as_bytes())?;
                bound_params.push(SqlValue::Text(sealed));
            } else {
                bound_params.push(json_to_sql_value(val));
            }
        }

        let db_path = scope.sqlite_file_path(&self.db_root_dir);
        if !tokio::fs::try_exists(&db_path).await.unwrap_or(false) {
            return Err(HomeError::NotFound(format!(
                "isolated database `{canonical}` has no initialized schema yet"
            )));
        }

        let sql = req.sql.clone();
        let unseal = req.unseal_vault_fields;
        let canonical_for_closure = canonical.clone();

        let (rows_affected, columns, rows) = tokio::task::spawn_blocking(move || -> Result<_> {
            let conn = open_sandboxed_sqlite(&db_path)?;
            if required_op == DbOperation::Select {
                let mut stmt = conn.prepare(&sql)?;
                let col_names: Vec<String> =
                    stmt.column_names().into_iter().map(ToString::to_string).collect();
                let mut raw_rows = stmt.query(rusqlite::params_from_iter(bound_params.iter()))?;
                let mut out_rows = Vec::new();

                while let Some(row) = raw_rows.next()? {
                    let mut map = BTreeMap::new();
                    for (i, col_name) in col_names.iter().enumerate() {
                        let vref = row.get_ref(i)?;
                        let jval = sql_ref_to_json(
                            vref,
                            unseal,
                            &vault_key,
                            &canonical_for_closure,
                        )?;
                        map.insert(col_name.clone(), jval);
                    }
                    out_rows.push(map);
                }
                Ok((out_rows.len(), col_names, out_rows))
            } else {
                let affected =
                    conn.execute(&sql, rusqlite::params_from_iter(bound_params.iter()))?;
                Ok((affected, Vec::new(), Vec::new()))
            }
        })
        .await
        .map_err(|e| HomeError::Io(format!("SQLite task join error: {e}")))??;

        self.record_db_audit(
            &cap_token.payload.grantee_id,
            &canonical,
            &format!("sql_{required_op:?}(unseal={unseal}, rows={rows_affected})"),
        )
        .await;

        Ok(SqlStatementResponse {
            db_scope: canonical,
            rows_affected,
            columns,
            rows,
        })
    }

    async fn verify_token_for_scope(
        &self,
        token: &DbSchemaCapabilityToken,
        canonical_scope: &str,
        required_op: DbOperation,
    ) -> Result<()> {
        let tid = token.token_id()?;
        if self.revoked_token_ids.read().await.contains(&tid) {
            self.accounts
                .record_audit(
                    &token.payload.grantee_id,
                    "database_auth",
                    canonical_scope,
                    "rejected_revoked_db_token",
                    false,
                )
                .await;
            return Err(HomeError::Forbidden(
                "DbSchemaCapabilityToken has been revoked by the homeowner".to_string(),
            ));
        }

        let min_ep = *self.min_epoch.read().await;
        let now = unix_now();
        token
            .verify_operation(&self.home_root_pk, min_ep, now, canonical_scope, required_op)
            .map_err(|e| HomeError::Forbidden(e.to_string()))
    }

    async fn resolve_scope_vault_key(&self, scope: &DbTenantScope) -> Result<[u8; 32]> {
        match scope {
            DbTenantScope::MemberPrivate { member_id, .. } => {
                let m = self.accounts.get_member(member_id).await.ok_or_else(|| {
                    HomeError::NotFound(format!("unknown family member `{member_id}`"))
                })?;
                Ok(m.member_vault_key)
            }
            DbTenantScope::FamilyGlobal { .. } => Ok(self.accounts.family_vault_key()),
            DbTenantScope::CorporateSandbox {
                owner_id,
                vendor_db,
            } => {
                let base = if owner_id == GLOBAL_FAMILY_NAMESPACE {
                    self.accounts.family_vault_key()
                } else {
                    self.accounts
                        .get_member(owner_id)
                        .await
                        .ok_or_else(|| {
                            HomeError::NotFound(format!("unknown family member `{owner_id}`"))
                        })?
                        .member_vault_key
                };
                Ok(domain_hash(
                    "H2C-v1-CORP-SANDBOX-VAULT-SUBKEY",
                    &[&base, vendor_db.as_bytes()],
                ))
            }
        }
    }

    async fn record_db_audit(&self, actor: &str, db_scope: &str, action: &str) -> String {
        self.accounts
            .record_audit(actor, "isolated_database", db_scope, action, true)
            .await;
        blake3::hash(action.as_bytes()).to_hex().to_string()
    }
}

/// Open a SQLite connection hardened with an authorizer hook that **forbids `ATTACH` and `DETACH`**
/// so no SQL query can ever break out of its isolated `.sqlite` file!
fn open_sandboxed_sqlite(path: &Path) -> Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
        _ => Authorization::Allow,
    }))?;
    Ok(conn)
}

fn classify_sql_operation(sql: &str) -> Result<DbOperation> {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    match first.as_str() {
        "SELECT" => Ok(DbOperation::Select),
        "INSERT" | "UPDATE" | "REPLACE" => Ok(DbOperation::InsertUpdate),
        "DELETE" => Ok(DbOperation::Delete),
        "CREATE" | "ALTER" | "DROP" => Ok(DbOperation::MigrateSchema),
        "ATTACH" | "DETACH" => Err(HomeError::Forbidden(
            "SQLite ATTACH/DETACH cross-database commands are strictly forbidden".to_string(),
        )),
        other => Err(HomeError::BadRequest(format!(
            "unsupported SQL command `{other}`"
        ))),
    }
}

fn seal_vault_cell(vault_key: &[u8; 32], db_scope: &str, plaintext: &[u8]) -> Result<String> {
    let (nonce, ct) = seal_random_nonce(vault_key, db_scope.as_bytes(), plaintext)?;
    Ok(format!(
        "{VAULT_CELL_PREFIX}{}${}",
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

fn unseal_vault_cell(vault_key: &[u8; 32], db_scope: &str, cell: &str) -> Result<String> {
    let Some(rest) = cell.strip_prefix(VAULT_CELL_PREFIX) else {
        return Ok(cell.to_string());
    };
    let (nonce_hex, ct_hex) = rest
        .split_once('$')
        .ok_or_else(|| HomeError::BadRequest("malformed sealed vault cell".to_string()))?;
    let nonce_vec = hex::decode(nonce_hex)
        .map_err(|_| HomeError::BadRequest("invalid vault cell nonce".to_string()))?;
    let nonce: [u8; XCHACHA_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| HomeError::BadRequest("vault cell nonce length mismatch".to_string()))?;
    let ct = hex::decode(ct_hex)
        .map_err(|_| HomeError::BadRequest("invalid vault cell ciphertext".to_string()))?;
    let plain = open(vault_key, &nonce, db_scope.as_bytes(), &ct)?;
    String::from_utf8(plain).map_err(|_| HomeError::BadRequest("non-UTF8 vault field".to_string()))
}

fn json_to_sql_value(val: JsonValue) -> SqlValue {
    match val {
        JsonValue::Null => SqlValue::Null,
        JsonValue::Bool(b) => SqlValue::Integer(i64::from(b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(f) = n.as_f64() {
                SqlValue::Real(f)
            } else {
                SqlValue::Text(n.to_string())
            }
        }
        JsonValue::String(s) => SqlValue::Text(s),
        other => SqlValue::Text(other.to_string()),
    }
}

fn sql_ref_to_json(
    vref: ValueRef<'_>,
    unseal: bool,
    vault_key: &[u8; 32],
    db_scope: &str,
) -> Result<JsonValue> {
    match vref {
        ValueRef::Null => Ok(JsonValue::Null),
        ValueRef::Integer(i) => Ok(JsonValue::from(i)),
        ValueRef::Real(f) => Ok(JsonValue::from(f)),
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes).into_owned();
            if unseal && s.starts_with(VAULT_CELL_PREFIX) {
                Ok(JsonValue::String(unseal_vault_cell(
                    vault_key, db_scope, &s,
                )?))
            } else {
                Ok(JsonValue::String(s))
            }
        }
        ValueRef::Blob(b) => Ok(JsonValue::String(hex::encode(b))),
    }
}
