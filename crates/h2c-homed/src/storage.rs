//! Family-Isolated + Global `family` Unified POSIX File & Object Store, Ransomware-Proof
//! `BLAKE3` Copy-on-Write Snapshots, and 100% Local Full-Text & Metadata Search Engine.
//!
//! ## Unified Directory Layout (`<data_dir>/live/`)
//! - `family/{documents,downloads,photos,mail,backups}/...` — Global household `family` namespace.
//! - `users/<member_id>/{documents,downloads,photos,mail,backups}/...` — Strictly isolated per-member private files.
//!
//! Every file written via S3 (`s3.home.arpa`), WebDAV (`files.home.arpa` / `photos.home.arpa`),
//! `h2cs://`, Mail (`.eml`), or plain-IP NFS (`nfs.home.arpa:2049`) lives in this single POSIX
//! tree while snapshots deduplicate immutable blobs into `<data_dir>/.cas/<blake3_hex>`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use h2c_advd::unix_now;
use h2c_core::{
    FamilyRole, HybridRootPublicKey, HybridRootSignature, RootIdentity, StorageNamespace,
    cbor::to_canonical_cbor,
    crypto::hash::domain_hash,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::{
    error::{HomeError, Result},
    usb::{AttachUsbVolumeRequest, AttachedUsbVolume},
};

/// Default collections created automatically for every family member AND for the global `family` namespace.
pub const DEFAULT_COLLECTIONS: &[&str] = &["documents", "downloads", "photos", "mail", "backups"];

const SNAPSHOT_ADMIN_CTX: &[u8] = b"H2C-v1-SNAPSHOT-ROOT-ADMIN";

/// Metadata for a stored file/object across S3, WebDAV, and NFS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObjectMeta {
    pub namespace: StorageNamespace,
    pub collection: String,
    pub key: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub content_type: String,
    pub modified_unix: u64,
}

/// Immutable file entry inside a Ransomware-Proof [`SnapshotManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileRecord {
    pub relative_live_path: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub content_type: String,
    pub modified_unix: u64,
}

/// Ransomware-proof Copy-on-Write snapshot backed by content-addressed `BLAKE3` blobs in `.cas/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub label: String,
    pub created_by: String,
    pub created_at_unix: u64,
    pub merkle_root_hex: String,
    pub files: Vec<SnapshotFileRecord>,
}

/// Root-signed (`Ed448 + SLH-DSA-SHAKE-256f`) admin command required to prune or restore over live data,
/// ensuring a ransomware-infected PC or stolen member password can NEVER delete historical snapshots.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootSignedSnapshotCommand {
    pub action: String, // "restore" or "delete"
    pub snapshot_id: String,
    pub issued_at_unix: u64,
    pub signature: HybridRootSignature,
}

impl RootSignedSnapshotCommand {
    /// Sign a snapshot `"restore"` or `"delete"` command using `#my-home`'s offline/admin `RootIdentity`.
    pub fn sign(
        home_root: &RootIdentity,
        action: impl Into<String>,
        snapshot_id: impl Into<String>,
        issued_at_unix: u64,
    ) -> Result<Self> {
        let action = action.into();
        let snapshot_id = snapshot_id.into();
        let transcript = to_canonical_cbor(&(&action, &snapshot_id, issued_at_unix))?;
        let signature = home_root.sign_root(SNAPSHOT_ADMIN_CTX, &transcript)?;
        Ok(Self {
            action,
            snapshot_id,
            issued_at_unix,
            signature,
        })
    }

    /// Verify against `#my-home`'s `HybridRootPublicKey`.
    pub fn verify(&self, home_root_pk: &HybridRootPublicKey) -> Result<()> {
        let transcript =
            to_canonical_cbor(&(&self.action, &self.snapshot_id, self.issued_at_unix))?;
        Ok(home_root_pk.verify(SNAPSHOT_ADMIN_CTX, &transcript, &self.signature)?)
    }
}

/// Local search hit returned by `GET /v1/search?q=...` (zero cloud scanning, strictly ACL-filtered!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSearchHit {
    pub namespace: StorageNamespace,
    pub collection: String,
    pub key: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub snippet: String,
}

#[derive(Clone, Debug)]
struct IndexedDocument {
    meta: StoredObjectMeta,
    searchable_text_lower: String,
    preview_snippet: String,
}

/// Serializable USB volume, overflow placement, and snapshot index state persisted in `control-plane.sealed.cbor`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PersistedStorageState {
    pub primary_drive_max_bytes: Option<u64>,
    pub usb_volumes: BTreeMap<String, AttachedUsbVolume>,
    pub usb_placements: BTreeMap<String, String>,
    pub snapshots: BTreeMap<String, SnapshotManifest>,
}

/// Thread-safe unified POSIX + S3 + WebDAV + NFS storage engine with USB add-on pool extension,
/// ransomware-proof snapshots, and 100% local full-text search.
pub struct UnifiedHomeStorage {
    data_dir: PathBuf,
    live_dir: PathBuf,
    cas_dir: PathBuf,
    /// Optional primary internal drive soft capacity limit; once exceeded, writes automatically
    /// spill over onto attached `StorageExtension` USB drives!
    primary_drive_max_bytes: RwLock<Option<u64>>,
    /// Attached external USB drives (`StorageExtension`, `BackupTarget`, `ExtensionAndBackup`).
    usb_volumes: RwLock<BTreeMap<String, AttachedUsbVolume>>,
    /// Tracks which USB volume (`volume_id`) stores an extended file (`relative_live_key -> volume_id`).
    usb_placements: RwLock<BTreeMap<String, String>>,
    snapshots: RwLock<BTreeMap<String, SnapshotManifest>>,
    search_index: RwLock<BTreeMap<String, IndexedDocument>>,
}

impl UnifiedHomeStorage {
    /// Open or initialize the unified storage directory tree (`live/family/...`, `.cas/`, `.snapshots/`).
    pub async fn open(data_dir: impl Into<PathBuf>) -> Result<Self> {
        let data_dir = data_dir.into();
        let live_dir = data_dir.join("live");
        let cas_dir = data_dir.join(".cas");
        tokio::fs::create_dir_all(&live_dir).await?;
        tokio::fs::create_dir_all(&cas_dir).await?;

        // Pre-create global `family` collections (`documents`, `downloads`, `photos`, `mail`, `backups`)
        for col in DEFAULT_COLLECTIONS {
            tokio::fs::create_dir_all(live_dir.join("family").join(col)).await?;
        }

        Ok(Self {
            data_dir,
            live_dir,
            cas_dir,
            primary_drive_max_bytes: RwLock::new(None),
            usb_volumes: RwLock::new(BTreeMap::new()),
            usb_placements: RwLock::new(BTreeMap::new()),
            snapshots: RwLock::new(BTreeMap::new()),
            search_index: RwLock::new(BTreeMap::new()),
        })
    }

    /// Configure an optional capacity threshold on the primary internal drive (e.g. a 16 GB router flash)
    /// above which writes automatically overflow onto attached `StorageExtension` USB drives!
    pub async fn set_primary_drive_max_bytes(&self, max_bytes: Option<u64>) {
        *self.primary_drive_max_bytes.write().await = max_bytes;
    }

    /// Export USB volume attachments, file placements, and snapshot manifests for sealed persistence.
    pub async fn export_persisted_state(&self) -> PersistedStorageState {
        PersistedStorageState {
            primary_drive_max_bytes: *self.primary_drive_max_bytes.read().await,
            usb_volumes: self.usb_volumes.read().await.clone(),
            usb_placements: self.usb_placements.read().await.clone(),
            snapshots: self.snapshots.read().await.clone(),
        }
    }

    /// Restore USB volume attachments, file placements, and snapshot manifests from sealed persistence.
    pub async fn import_persisted_state(&self, state: PersistedStorageState) {
        *self.primary_drive_max_bytes.write().await = state.primary_drive_max_bytes;
        *self.usb_volumes.write().await = state.usb_volumes;
        *self.usb_placements.write().await = state.usb_placements;
        *self.snapshots.write().await = state.snapshots;
    }

    /// Attach an external USB drive for live storage extension and/or local `BLAKE3` snapshot backups.
    pub async fn attach_usb_volume(
        &self,
        req: AttachUsbVolumeRequest,
    ) -> Result<AttachedUsbVolume> {
        if req.volume_id.trim().is_empty() {
            return Err(HomeError::BadRequest(
                "USB volume_id cannot be empty".to_string(),
            ));
        }
        tokio::fs::create_dir_all(&req.mount_path).await?;
        if req.role.extends_live_storage() {
            tokio::fs::create_dir_all(req.mount_path.join("h2c-pool").join("live")).await?;
        }
        if req.role.accepts_backups() {
            tokio::fs::create_dir_all(req.mount_path.join("h2c-usb-backups")).await?;
        }
        let vol = AttachedUsbVolume {
            volume_id: req.volume_id.clone(),
            label: req.label,
            mount_path: req.mount_path,
            role: req.role,
            pinned_collections: req.pinned_collections,
            quota_bytes: req.quota_bytes,
            online: true,
            attached_at_unix: unix_now(),
        };
        self.usb_volumes
            .write()
            .await
            .insert(req.volume_id, vol.clone());
        Ok(vol)
    }

    /// Safely detach / eject a USB volume so it can be unplugged without corruption.
    pub async fn detach_usb_volume(&self, volume_id: &str) -> Result<AttachedUsbVolume> {
        let mut guard = self.usb_volumes.write().await;
        let vol = guard
            .get_mut(volume_id)
            .ok_or_else(|| HomeError::NotFound(format!("USB volume `{volume_id}`")))?;
        vol.online = false;
        Ok(vol.clone())
    }

    /// List all attached USB storage & backup volumes.
    pub async fn list_usb_volumes(&self) -> Vec<AttachedUsbVolume> {
        self.usb_volumes.read().await.values().cloned().collect()
    }

    /// Fetch a specific attached USB volume by `volume_id`.
    pub async fn get_usb_volume(&self, volume_id: &str) -> Option<AttachedUsbVolume> {
        self.usb_volumes.read().await.get(volume_id).cloned()
    }

    /// Inspect which volume (`"primary"` or `<usb_volume_id>`) stores a given `(namespace, collection, key)`.
    pub async fn locate_object_volume(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        key: &str,
    ) -> String {
        let Ok(clean_key) = sanitize_relative_key(key) else {
            return "primary".to_string();
        };
        let rel_id = self.relative_live_key(namespace, collection, &clean_key);
        self.usb_placements
            .read()
            .await
            .get(&rel_id)
            .cloned()
            .unwrap_or_else(|| "primary".to_string())
    }

    /// Borrow the root `<data_dir>` path.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Borrow the live POSIX filesystem root (`<data_dir>/live`) exported to plain-IP NFS.
    #[must_use]
    pub fn live_dir(&self) -> &Path {
        &self.live_dir
    }

    /// Borrow the immutable Content-Addressed Storage directory (`<data_dir>/.cas`).
    #[must_use]
    pub fn cas_dir(&self) -> &Path {
        &self.cas_dir
    }

    /// Initialize isolated private folders (`users/<member_id>/{documents,downloads,photos,mail,backups}`)
    /// when a family member is enrolled.
    pub async fn init_member_directories(&self, member_id: &str) -> Result<()> {
        for col in DEFAULT_COLLECTIONS {
            tokio::fs::create_dir_all(self.live_dir.join("users").join(member_id).join(col))
                .await?;
        }
        Ok(())
    }

    /// Write an object/file into `(namespace, collection, key)` after verifying family-member isolation,
    /// persisting it as a real POSIX file on disk and updating the 100% local full-text search index.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_object(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        namespace: StorageNamespace,
        collection: &str,
        key: &str,
        bytes: &[u8],
        content_type_hint: Option<&str>,
    ) -> Result<StoredObjectMeta> {
        namespace
            .check_member_access(caller_member_id, caller_role, collection, true)
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;
        self.put_object_unchecked(namespace, collection, key, bytes, content_type_hint)
            .await
    }

    /// Internal write used after external capability verification (e.g. `ShareCapabilityGrant`).
    /// Automatically places data onto an attached `StorageExtension` USB drive when `collection` is
    /// pinned to USB or when the primary internal drive exceeds `primary_drive_max_bytes`!
    pub async fn put_object_unchecked(
        &self,
        namespace: StorageNamespace,
        collection: &str,
        key: &str,
        bytes: &[u8],
        content_type_hint: Option<&str>,
    ) -> Result<StoredObjectMeta> {
        validate_safe_rel_segment(collection)?;
        let clean_key = sanitize_relative_key(key)?;
        let rel_id = self.relative_live_key(&namespace, collection, &clean_key);

        let selected_usb = self
            .select_target_usb_extension(collection, bytes.len() as u64)
            .await;

        let disk_path = if let Some((vol_id, usb_live_root)) = selected_usb {
            // Remove any stale copy on primary drive if migrating to USB extension
            let primary_path = self.resolve_disk_path(&namespace, collection, &clean_key);
            if tokio::fs::try_exists(&primary_path).await.unwrap_or(false) {
                let _ = tokio::fs::remove_file(&primary_path).await;
            }
            self.usb_placements
                .write()
                .await
                .insert(rel_id.clone(), vol_id);
            usb_live_root.join(&rel_id)
        } else {
            self.usb_placements.write().await.remove(&rel_id);
            self.resolve_disk_path(&namespace, collection, &clean_key)
        };

        if let Some(parent) = disk_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&disk_path, bytes).await?;

        let blake3_hex = blake3::hash(bytes).to_hex().to_string();
        let content_type = content_type_hint
            .map(ToString::to_string)
            .unwrap_or_else(|| guess_content_type(&clean_key));
        let now = unix_now();

        let meta = StoredObjectMeta {
            namespace: namespace.clone(),
            collection: collection.to_string(),
            key: clean_key.clone(),
            size_bytes: bytes.len() as u64,
            blake3_hex,
            content_type: content_type.clone(),
            modified_unix: now,
        };

        // Update 100% local full-text & metadata search index (never transmitted off-box!)
        let (searchable_text_lower, preview_snippet) =
            extract_local_searchable_text(&clean_key, collection, &content_type, bytes);
        self.search_index.write().await.insert(
            rel_id,
            IndexedDocument {
                meta: meta.clone(),
                searchable_text_lower,
                preview_snippet,
            },
        );

        Ok(meta)
    }

    /// Read an object/file from `(namespace, collection, key)` enforcing strict family-member isolation.
    pub async fn get_object(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        namespace: &StorageNamespace,
        collection: &str,
        key: &str,
    ) -> Result<(StoredObjectMeta, Vec<u8>)> {
        namespace
            .check_member_access(caller_member_id, caller_role, collection, false)
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;
        self.get_object_unchecked(namespace, collection, key).await
    }

    /// Internal read used after external `ShareCapabilityGrant` verification (transparently spanning
    /// both the primary drive and any attached `StorageExtension` USB volumes!).
    pub async fn get_object_unchecked(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        key: &str,
    ) -> Result<(StoredObjectMeta, Vec<u8>)> {
        validate_safe_rel_segment(collection)?;
        let clean_key = sanitize_relative_key(key)?;
        let disk_path = self
            .resolve_actual_existing_path(namespace, collection, &clean_key)
            .await?;
        let bytes = tokio::fs::read(&disk_path).await?;
        let md = tokio::fs::metadata(&disk_path).await?;
        let modified_unix = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or_else(unix_now, |d| d.as_secs());

        let meta = StoredObjectMeta {
            namespace: namespace.clone(),
            collection: collection.to_string(),
            key: clean_key.clone(),
            size_bytes: bytes.len() as u64,
            blake3_hex: blake3::hash(&bytes).to_hex().to_string(),
            content_type: guess_content_type(&clean_key),
            modified_unix,
        };
        Ok((meta, bytes))
    }

    /// Delete an object/file from `(namespace, collection, key)` enforcing family-member isolation.
    pub async fn delete_object(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        namespace: &StorageNamespace,
        collection: &str,
        key: &str,
    ) -> Result<()> {
        namespace
            .check_member_access(caller_member_id, caller_role, collection, true)
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;
        validate_safe_rel_segment(collection)?;
        let clean_key = sanitize_relative_key(key)?;
        let disk_path = self
            .resolve_actual_existing_path(namespace, collection, &clean_key)
            .await?;
        tokio::fs::remove_file(&disk_path).await?;
        let rel_id = self.relative_live_key(namespace, collection, &clean_key);
        self.usb_placements.write().await.remove(&rel_id);
        self.search_index.write().await.remove(&rel_id);
        Ok(())
    }

    /// List objects under `(namespace, collection, prefix)` enforcing family-member isolation.
    pub async fn list_objects(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        namespace: &StorageNamespace,
        collection: &str,
        prefix: &str,
    ) -> Result<Vec<StoredObjectMeta>> {
        namespace
            .check_member_access(caller_member_id, caller_role, collection, false)
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;
        self.list_objects_unchecked(namespace, collection, prefix)
            .await
    }

    /// List objects across BOTH the primary internal drive and all online `StorageExtension` USB drives.
    pub async fn list_objects_unchecked(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        prefix: &str,
    ) -> Result<Vec<StoredObjectMeta>> {
        validate_safe_rel_segment(collection)?;
        let mut candidate_roots = vec![self.collection_dir(namespace, collection)];
        for usb_live in self.online_usb_live_roots().await {
            let usb_col = match namespace {
                StorageNamespace::FamilyGlobal => usb_live.join("family").join(collection),
                StorageNamespace::MemberPrivate(m) => {
                    usb_live.join("users").join(m).join(collection)
                }
            };
            candidate_roots.push(usb_col);
        }

        let mut by_key: BTreeMap<String, StoredObjectMeta> = BTreeMap::new();
        for base_dir in candidate_roots {
            if !tokio::fs::try_exists(&base_dir).await.unwrap_or(false) {
                continue;
            }
            let mut stack = vec![base_dir.clone()];
            while let Some(dir) = stack.pop() {
                let mut rd = tokio::fs::read_dir(&dir).await?;
                while let Some(entry) = rd.next_entry().await? {
                    let p = entry.path();
                    let ft = entry.file_type().await?;
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file()
                        && let Ok(rel) = p.strip_prefix(&base_dir)
                    {
                        let key = rel.to_string_lossy().replace('\\', "/");
                        if key.starts_with(prefix) {
                            let bytes = tokio::fs::read(&p).await?;
                            by_key.insert(
                                key.clone(),
                                StoredObjectMeta {
                                    namespace: namespace.clone(),
                                    collection: collection.to_string(),
                                    key: key.clone(),
                                    size_bytes: bytes.len() as u64,
                                    blake3_hex: blake3::hash(&bytes).to_hex().to_string(),
                                    content_type: guess_content_type(&key),
                                    modified_unix: unix_now(),
                                },
                            );
                        }
                    }
                }
            }
        }
        Ok(by_key.into_values().collect())
    }

    /// Search across `documents`, `downloads`, `photos`, `mail`, and `backups` 100% locally,
    /// **strictly filtering results so a family member ONLY sees their own private files + allowed `family` files!**
    pub async fn search_local(
        &self,
        caller_member_id: &str,
        caller_role: FamilyRole,
        raw_query: &str,
    ) -> Vec<LocalSearchHit> {
        let terms: Vec<String> = raw_query
            .split_whitespace()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if terms.is_empty() {
            return Vec::new();
        }

        let guard = self.search_index.read().await;
        let mut hits = Vec::new();
        for doc in guard.values() {
            // Enforce strict family member isolation on search hits!
            if doc
                .meta
                .namespace
                .check_member_access(caller_member_id, caller_role, &doc.meta.collection, false)
                .is_err()
            {
                continue;
            }
            if terms
                .iter()
                .all(|term| doc.searchable_text_lower.contains(term))
            {
                hits.push(LocalSearchHit {
                    namespace: doc.meta.namespace.clone(),
                    collection: doc.meta.collection.clone(),
                    key: doc.meta.key.clone(),
                    content_type: doc.meta.content_type.clone(),
                    size_bytes: doc.meta.size_bytes,
                    snippet: doc.preview_snippet.clone(),
                });
            }
        }
        hits
    }

    // ========================================================================
    // Ransomware-Proof `BLAKE3` Copy-on-Write Snapshots
    // ========================================================================

    /// Capture an immutable, content-deduplicated `BLAKE3` Copy-on-Write snapshot spanning BOTH
    /// the primary internal drive and all attached `StorageExtension` USB drives!
    pub async fn create_snapshot(
        &self,
        created_by: &str,
        label: impl Into<String>,
    ) -> Result<SnapshotManifest> {
        let now = unix_now();
        let label = label.into();
        let mut live_roots = vec![self.live_dir.clone()];
        live_roots.extend(self.online_usb_live_roots().await);

        let mut by_rel_path: BTreeMap<String, SnapshotFileRecord> = BTreeMap::new();
        for root in live_roots {
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if !tokio::fs::try_exists(&dir).await.unwrap_or(false) {
                    continue;
                }
                let mut rd = tokio::fs::read_dir(&dir).await?;
                while let Some(entry) = rd.next_entry().await? {
                    let p = entry.path();
                    let ft = entry.file_type().await?;
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file()
                        && let Ok(rel) = p.strip_prefix(&root)
                    {
                        let rel_str = rel.to_string_lossy().replace('\\', "/");
                        let bytes = tokio::fs::read(&p).await?;
                        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();

                        let cas_blob_path = self.cas_dir.join(&blake3_hex);
                        if !tokio::fs::try_exists(&cas_blob_path).await.unwrap_or(false) {
                            tokio::fs::write(&cas_blob_path, &bytes).await?;
                        }

                        by_rel_path.insert(
                            rel_str.clone(),
                            SnapshotFileRecord {
                                relative_live_path: rel_str.clone(),
                                size_bytes: bytes.len() as u64,
                                blake3_hex,
                                content_type: guess_content_type(&rel_str),
                                modified_unix: now,
                            },
                        );
                    }
                }
            }
        }
        let files: Vec<SnapshotFileRecord> = by_rel_path.into_values().collect();

        let mut merkle_hasher = blake3::Hasher::new_derive_key("H2C-v1-SNAPSHOT-MERKLE-ROOT");
        for f in &files {
            merkle_hasher.update(f.relative_live_path.as_bytes());
            merkle_hasher.update(f.blake3_hex.as_bytes());
        }
        let merkle_root_hex = merkle_hasher.finalize().to_hex().to_string();
        let snapshot_id = format!("snap-{now}-{}", &merkle_root_hex[..12]);

        let manifest = SnapshotManifest {
            snapshot_id: snapshot_id.clone(),
            label,
            created_by: created_by.to_string(),
            created_at_unix: now,
            merkle_root_hex,
            files,
        };
        self.snapshots
            .write()
            .await
            .insert(snapshot_id, manifest.clone());
        Ok(manifest)
    }

    /// List all immutable snapshots.
    pub async fn list_snapshots(&self) -> Vec<SnapshotManifest> {
        self.snapshots.read().await.values().cloned().collect()
    }

    /// Fetch a specific [`SnapshotManifest`] and all its deduplicated CAS blobs (used by Buddy Backup).
    pub async fn export_snapshot_with_blobs(
        &self,
        snapshot_id: &str,
    ) -> Result<(SnapshotManifest, BTreeMap<String, Vec<u8>>)> {
        let manifest = self
            .snapshots
            .read()
            .await
            .get(snapshot_id)
            .cloned()
            .ok_or_else(|| HomeError::NotFound(format!("snapshot `{snapshot_id}`")))?;

        let mut unique_hashes = BTreeSet::new();
        for f in &manifest.files {
            unique_hashes.insert(f.blake3_hex.clone());
        }

        let mut blobs = BTreeMap::new();
        for h in unique_hashes {
            let p = self.cas_dir.join(&h);
            let bytes = tokio::fs::read(&p).await?;
            if blake3::hash(&bytes).to_hex().as_str() != h {
                return Err(HomeError::Io(format!("CAS blob corruption detected for {h}")));
            }
            blobs.insert(h, bytes);
        }
        Ok((manifest, blobs))
    }

    /// Restore live files from a ransomware-proof snapshot — **requires a post-quantum `RootIdentity`-signed
    /// [`RootSignedSnapshotCommand`]** so ordinary/compromised user sessions cannot tamper with snapshot state.
    pub async fn restore_snapshot_root_verified(
        &self,
        home_root_pk: &HybridRootPublicKey,
        cmd: &RootSignedSnapshotCommand,
    ) -> Result<usize> {
        if cmd.action != "restore" {
            return Err(HomeError::BadRequest(
                "expected snapshot action `restore`".to_string(),
            ));
        }
        cmd.verify(home_root_pk)?;
        let (manifest, blobs) = self.export_snapshot_with_blobs(&cmd.snapshot_id).await?;
        self.restore_manifest_and_blobs(manifest, blobs).await
    }

    /// Import and restore a verified [`SnapshotManifest`] + CAS blobs (also used after Buddy Backup decryption).
    pub async fn restore_manifest_and_blobs(
        &self,
        manifest: SnapshotManifest,
        blobs: BTreeMap<String, Vec<u8>>,
    ) -> Result<usize> {
        for (hash_hex, data) in &blobs {
            if blake3::hash(data).to_hex().as_str() != hash_hex {
                return Err(HomeError::BadRequest(format!(
                    "BLAKE3 integrity mismatch on restored blob {hash_hex}"
                )));
            }
            let cas_path = self.cas_dir.join(hash_hex);
            if !tokio::fs::try_exists(&cas_path).await.unwrap_or(false) {
                tokio::fs::write(&cas_path, data).await?;
            }
        }

        // Rebuild live POSIX tree from immutable CAS blobs
        let mut restored_count = 0usize;
        for f in &manifest.files {
            let clean_rel = sanitize_relative_key(&f.relative_live_path)?;
            let target = self.live_dir.join(&clean_rel);
            if let Some(parent) = target.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let data = blobs
                .get(&f.blake3_hex)
                .ok_or_else(|| HomeError::NotFound(format!("missing CAS blob {}", f.blake3_hex)))?;
            tokio::fs::write(&target, data).await?;
            restored_count += 1;

            if let Some((ns, col, key)) = parse_live_relative_path(&clean_rel) {
                let meta = StoredObjectMeta {
                    namespace: ns.clone(),
                    collection: col.clone(),
                    key: key.clone(),
                    size_bytes: data.len() as u64,
                    blake3_hex: f.blake3_hex.clone(),
                    content_type: f.content_type.clone(),
                    modified_unix: f.modified_unix,
                };
                let (searchable_text_lower, preview_snippet) =
                    extract_local_searchable_text(&key, &col, &f.content_type, data);
                self.search_index.write().await.insert(
                    clean_rel,
                    IndexedDocument {
                        meta,
                        searchable_text_lower,
                        preview_snippet,
                    },
                );
            }
        }

        self.snapshots
            .write()
            .await
            .insert(manifest.snapshot_id.clone(), manifest);
        Ok(restored_count)
    }

    /// Delete an old snapshot — **strictly requires a `RootIdentity`-signed [`RootSignedSnapshotCommand`]**
    /// so ransomware or compromised laptop mounts can NEVER purge historical snapshots!
    pub async fn delete_snapshot_root_verified(
        &self,
        home_root_pk: &HybridRootPublicKey,
        cmd: &RootSignedSnapshotCommand,
    ) -> Result<()> {
        if cmd.action != "delete" {
            return Err(HomeError::BadRequest(
                "expected snapshot action `delete`".to_string(),
            ));
        }
        cmd.verify(home_root_pk)?;
        let removed = self.snapshots.write().await.remove(&cmd.snapshot_id);
        if removed.is_none() {
            return Err(HomeError::NotFound(format!(
                "snapshot `{}`",
                cmd.snapshot_id
            )));
        }
        Ok(())
    }

    fn collection_dir(&self, namespace: &StorageNamespace, collection: &str) -> PathBuf {
        match namespace {
            StorageNamespace::FamilyGlobal => self.live_dir.join("family").join(collection),
            StorageNamespace::MemberPrivate(member_id) => {
                self.live_dir.join("users").join(member_id).join(collection)
            }
        }
    }

    fn resolve_disk_path(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        clean_key: &str,
    ) -> PathBuf {
        self.collection_dir(namespace, collection).join(clean_key)
    }

    fn relative_live_key(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        clean_key: &str,
    ) -> String {
        match namespace {
            StorageNamespace::FamilyGlobal => format!("family/{collection}/{clean_key}"),
            StorageNamespace::MemberPrivate(m) => format!("users/{m}/{collection}/{clean_key}"),
        }
    }

    /// Return all online `StorageExtension` USB live root directories (`<mount>/h2c-pool/live`)
    /// so plain-IP NFS and multi-volume directory listings unify primary + USB storage seamlessly.
    pub async fn online_usb_live_roots(&self) -> Vec<PathBuf> {
        let guard = self.usb_volumes.read().await;
        guard
            .values()
            .filter(|v| v.online && v.role.extends_live_storage())
            .map(|v| v.mount_path.join("h2c-pool").join("live"))
            .collect()
    }

    async fn resolve_actual_existing_path(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        clean_key: &str,
    ) -> Result<PathBuf> {
        let rel_id = self.relative_live_key(namespace, collection, clean_key);
        if let Some(vol_id) = self.usb_placements.read().await.get(&rel_id).cloned() {
            let guard = self.usb_volumes.read().await;
            if let Some(vol) = guard.get(&vol_id) {
                if !vol.online {
                    return Err(HomeError::Conflict(format!(
                        "file `{collection}/{clean_key}` lives on detached USB volume `{}` ({}) — reconnect USB drive",
                        vol.label, vol.volume_id
                    )));
                }
                let usb_path = vol.mount_path.join("h2c-pool").join("live").join(&rel_id);
                if tokio::fs::try_exists(&usb_path).await.unwrap_or(false) {
                    return Ok(usb_path);
                }
            }
        }
        for usb_live in self.online_usb_live_roots().await {
            let candidate = usb_live.join(&rel_id);
            if tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
                return Ok(candidate);
            }
        }
        let primary = self.resolve_disk_path(namespace, collection, clean_key);
        if tokio::fs::try_exists(&primary).await.unwrap_or(false) {
            return Ok(primary);
        }
        Err(HomeError::NotFound(format!("{collection}/{clean_key}")))
    }

    async fn select_target_usb_extension(
        &self,
        collection: &str,
        incoming_bytes: u64,
    ) -> Option<(String, PathBuf)> {
        let guard = self.usb_volumes.read().await;
        // 1. Prefer an online StorageExtension USB drive explicitly pinned to `collection`
        for vol in guard.values() {
            if vol.online
                && vol.role.extends_live_storage()
                && vol.pinned_collections.iter().any(|c| c == collection || c == "*")
            {
                return Some((
                    vol.volume_id.clone(),
                    vol.mount_path.join("h2c-pool").join("live"),
                ));
            }
        }
        // 2. Otherwise check if the primary internal drive exceeds `primary_drive_max_bytes`
        let max_primary = *self.primary_drive_max_bytes.read().await;
        if let Some(limit) = max_primary {
            let primary_used = self.compute_primary_usage_bytes().await;
            if primary_used.saturating_add(incoming_bytes) > limit
                && let Some(vol) = guard
                    .values()
                    .find(|v| v.online && v.role.extends_live_storage())
            {
                return Some((
                    vol.volume_id.clone(),
                    vol.mount_path.join("h2c-pool").join("live"),
                ));
            }
        }
        None
    }

    async fn compute_primary_usage_bytes(&self) -> u64 {
        let placements = self.usb_placements.read().await;
        let idx = self.search_index.read().await;
        idx.iter()
            .filter(|(rel_id, _)| !placements.contains_key(*rel_id))
            .map(|(_, doc)| doc.meta.size_bytes)
            .sum()
    }
}

fn parse_live_relative_path(rel: &str) -> Option<(StorageNamespace, String, String)> {
    if let Some(rest) = rel.strip_prefix("family/") {
        let (col, key) = rest.split_once('/')?;
        return Some((
            StorageNamespace::FamilyGlobal,
            col.to_string(),
            key.to_string(),
        ));
    }
    if let Some(rest) = rel.strip_prefix("users/") {
        let (member_id, after_member) = rest.split_once('/')?;
        let (col, key) = after_member.split_once('/')?;
        return Some((
            StorageNamespace::MemberPrivate(member_id.to_string()),
            col.to_string(),
            key.to_string(),
        ));
    }
    None
}

fn validate_safe_rel_segment(seg: &str) -> Result<()> {
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains("..")
        || seg.starts_with('.')
    {
        return Err(HomeError::BadRequest(format!(
            "invalid collection segment `{seg}`"
        )));
    }
    Ok(())
}

/// Sanitize a relative key (`"2026/vacation/photo.jpg"`), rejecting `..` or root traversal.
pub fn sanitize_relative_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(HomeError::BadRequest("object key cannot be empty".to_string()));
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    HomeError::BadRequest("non-UTF8 path segment".to_string())
                })?;
                if s.is_empty() {
                    continue;
                }
                parts.push(s);
            }
            _ => {
                return Err(HomeError::BadRequest(format!(
                    "disallowed path traversal component in `{raw}`"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(HomeError::BadRequest("empty sanitized key".to_string()));
    }
    Ok(parts.join("/"))
}

fn guess_content_type(key: &str) -> String {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_string()
    } else if lower.ends_with(".heic") {
        "image/heic".to_string()
    } else if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".pdf") {
        "application/pdf".to_string()
    } else if lower.ends_with(".eml") {
        "message/rfc822".to_string()
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain; charset=utf-8".to_string()
    } else if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".csv") {
        "text/csv".to_string()
    } else {
        let _ = domain_hash; // ensure crypto import used
        "application/octet-stream".to_string()
    }
}

fn extract_local_searchable_text(
    key: &str,
    collection: &str,
    content_type: &str,
    bytes: &[u8],
) -> (String, String) {
    let mut combined = format!("{collection} {key} {content_type} ");
    let mut snippet = format!("{collection}/{key}");
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        let capped: String = utf8.chars().take(4096).collect();
        combined.push_str(&capped);
        let first_line: String = capped
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect();
        if !first_line.is_empty() {
            snippet = first_line;
        }
    }
    (combined.to_ascii_lowercase(), snippet)
}
