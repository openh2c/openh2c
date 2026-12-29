//! USB Add-On Storage Expansion & Local USB Backup Drive Manager (`usb.rs`).
//!
//! Enables 24/7 home PCs and flash-constrained H2C routers to attach external USB SSDs/HDDs in two roles:
//! 1. **[`UsbVolumeRole::StorageExtension`]:** Extends the main drive's unified POSIX + S3 + WebDAV + NFS
//!    capacity transparently (via collection routing such as `photos`/`downloads` AND automatic
//!    capacity-threshold overflow when the internal boot drive fills up).
//! 2. **[`UsbVolumeRole::BackupTarget`]:** Writes self-contained, `BLAKE3`-verified Copy-on-Write
//!    snapshots + isolated SQLite database backups onto removable USB drives for offline/air-gapped
//!    recovery and safe hardware migration.
//! 3. **[`UsbVolumeRole::ExtensionAndBackup`]:** Serves both roles simultaneously.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use h2c_advd::unix_now;
use h2c_core::cbor::{from_cbor_bytes, to_canonical_cbor};
use serde::{Deserialize, Serialize};

use crate::{
    error::{HomeError, Result},
    storage::{SnapshotManifest, UnifiedHomeStorage},
};

/// Operational role assigned to an attached USB drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsbVolumeRole {
    /// Seamlessly extends the main drive's live capacity across unified `family/` and `users/<member>/` trees.
    StorageExtension,
    /// Dedicated target for `BLAKE3`-verified snapshot & SQLite database backups.
    BackupTarget,
    /// Performs both live main-drive storage extension and local USB snapshot backups.
    ExtensionAndBackup,
}

impl UsbVolumeRole {
    /// Whether this USB drive participates in live main-drive storage extension.
    #[must_use]
    pub const fn extends_live_storage(self) -> bool {
        matches!(self, Self::StorageExtension | Self::ExtensionAndBackup)
    }

    /// Whether this USB drive accepts snapshot & database backups.
    #[must_use]
    pub const fn accepts_backups(self) -> bool {
        matches!(self, Self::BackupTarget | Self::ExtensionAndBackup)
    }
}

/// Configuration & live status of an attached USB storage volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedUsbVolume {
    pub volume_id: String,
    pub label: String,
    pub mount_path: PathBuf,
    pub role: UsbVolumeRole,
    /// Optional collections pinned directly to this USB drive (e.g. `["photos", "downloads"]`).
    /// When empty on a `StorageExtension` volume, receives automatic overflow whenever the primary
    /// internal drive hits `primary_quota_bytes`.
    pub pinned_collections: Vec<String>,
    /// Optional maximum byte quota to allocate on this USB volume (`None` = use available disk).
    pub quota_bytes: Option<u64>,
    pub online: bool,
    pub attached_at_unix: u64,
}

/// Request payload to attach a mounted USB drive to `h2c-homed`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachUsbVolumeRequest {
    pub volume_id: String,
    pub label: String,
    pub mount_path: PathBuf,
    pub role: UsbVolumeRole,
    #[serde(default)]
    pub pinned_collections: Vec<String>,
    pub quota_bytes: Option<u64>,
}

/// Candidate removable/USB mount discovered on a Linux PC or OpenWrt H2C router.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedUsbMountCandidate {
    pub device_node: String,
    pub mount_path: PathBuf,
    pub fs_type: String,
    pub removable_block: bool,
}

/// Summary returned after syncing a ransomware-proof snapshot + isolated SQLite DBs to a USB backup drive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBackupSyncReport {
    pub volume_id: String,
    pub snapshot_id: String,
    pub backup_dir: PathBuf,
    pub files_copied: usize,
    pub cas_blobs_verified: usize,
    pub sqlite_databases_copied: usize,
    pub merkle_root_hex: String,
}

/// Scan Linux `/proc/mounts` and `/sys/block/*/removable` to discover mounted external USB drives
/// (`/mnt/*`, `/media/*`, `/run/media/*`, or removable `/dev/sd*` block devices).
#[must_use]
pub fn detect_linux_usb_mount_candidates() -> Vec<DetectedUsbMountCandidate> {
    let Ok(mounts_text) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in mounts_text.lines() {
        let mut cols = line.split_whitespace();
        let Some(dev) = cols.next() else { continue };
        let Some(mnt) = cols.next() else { continue };
        let Some(fstype) = cols.next() else { continue };
        if !dev.starts_with("/dev/") {
            continue;
        }
        let dev_name = dev.trim_start_matches("/dev/");
        let base_block = dev_name.trim_end_matches(|c: char| c.is_ascii_digit());
        let sys_rem = format!("/sys/block/{base_block}/removable");
        let removable = std::fs::read_to_string(sys_rem)
            .ok()
            .is_some_and(|v| v.trim() == "1");
        let is_usb_mount_dir = mnt.starts_with("/media/")
            || mnt.starts_with("/run/media/")
            || mnt.starts_with("/mnt/");

        if removable || is_usb_mount_dir {
            out.push(DetectedUsbMountCandidate {
                device_node: dev.to_string(),
                mount_path: PathBuf::from(mnt),
                fs_type: fstype.to_string(),
                removable_block: removable,
            });
        }
    }
    out
}

/// Export a verified `BLAKE3` snapshot + all isolated SQLite databases onto an attached USB `BackupTarget` drive.
pub async fn sync_snapshot_and_dbs_to_usb(
    storage: &UnifiedHomeStorage,
    volume_id: &str,
    snapshot_id: &str,
) -> Result<UsbBackupSyncReport> {
    let usb_vol = storage
        .get_usb_volume(volume_id)
        .await
        .ok_or_else(|| HomeError::NotFound(format!("USB volume `{volume_id}`")))?;
    if !usb_vol.online {
        return Err(HomeError::Conflict(format!(
            "USB volume `{volume_id}` is currently detached/offline"
        )));
    }
    if !usb_vol.role.accepts_backups() {
        return Err(HomeError::BadRequest(format!(
            "USB volume `{volume_id}` has role {:?} and is not configured as a BackupTarget",
            usb_vol.role
        )));
    }

    let (manifest, blobs) = storage.export_snapshot_with_blobs(snapshot_id).await?;
    let snap_dir = usb_vol
        .mount_path
        .join("h2c-usb-backups")
        .join("snapshots")
        .join(&manifest.snapshot_id);
    let blobs_dir = snap_dir.join("cas");
    tokio::fs::create_dir_all(&blobs_dir).await?;

    // Write and verify every deduplicated CAS blob on the USB drive
    let mut cas_blobs_verified = 0usize;
    for (hash_hex, bytes) in &blobs {
        let blob_path = blobs_dir.join(hash_hex);
        tokio::fs::write(&blob_path, bytes).await?;
        let read_back = tokio::fs::read(&blob_path).await?;
        if blake3::hash(&read_back).to_hex().as_str() != hash_hex {
            return Err(HomeError::Io(format!(
                "USB write verification failed on CAS blob {hash_hex}"
            )));
        }
        cas_blobs_verified += 1;
    }

    // Write canonical CBOR + human-inspectable JSON manifest on the USB drive
    let manifest_cbor = to_canonical_cbor(&manifest)?;
    tokio::fs::write(snap_dir.join("manifest.cbor"), &manifest_cbor).await?;
    let manifest_json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| HomeError::Io(format!("serialize USB manifest JSON: {e}")))?;
    tokio::fs::write(snap_dir.join("manifest.json"), &manifest_json).await?;

    // Also mirror isolated SQLite databases (`<data_dir>/databases/**/*.sqlite`) onto the USB backup!
    let db_src_root = storage.data_dir().join("databases");
    let db_dst_root = snap_dir.join("databases");
    let sqlite_databases_copied = copy_sqlite_tree_to_usb(&db_src_root, &db_dst_root).await?;

    Ok(UsbBackupSyncReport {
        volume_id: usb_vol.volume_id,
        snapshot_id: manifest.snapshot_id.clone(),
        backup_dir: snap_dir,
        files_copied: manifest.files.len(),
        cas_blobs_verified,
        sqlite_databases_copied,
        merkle_root_hex: manifest.merkle_root_hex,
    })
}

/// Restore a `BLAKE3`-verified snapshot + isolated SQLite databases directly from a mounted USB backup drive
/// (e.g. after migrating the USB drive to a brand-new home PC or replacement H2C router!).
pub async fn restore_from_usb_backup_mount(
    usb_mount_path: &Path,
    snapshot_id: &str,
    target_storage: &UnifiedHomeStorage,
) -> Result<usize> {
    let snap_dir = usb_mount_path
        .join("h2c-usb-backups")
        .join("snapshots")
        .join(snapshot_id);
    let manifest_path = snap_dir.join("manifest.cbor");
    if !tokio::fs::try_exists(&manifest_path).await.unwrap_or(false) {
        return Err(HomeError::NotFound(format!(
            "USB snapshot backup `{snapshot_id}` not found at {}",
            snap_dir.display()
        )));
    }

    let manifest_bytes = tokio::fs::read(&manifest_path).await?;
    let manifest: SnapshotManifest = from_cbor_bytes(&manifest_bytes)?;

    let blobs_dir = snap_dir.join("cas");
    let mut blobs = BTreeMap::new();
    let mut rd = tokio::fs::read_dir(&blobs_dir).await?;
    while let Some(entry) = rd.next_entry().await? {
        if entry.file_type().await?.is_file() {
            let fname = entry.file_name().to_string_lossy().to_string();
            let raw = tokio::fs::read(entry.path()).await?;
            if blake3::hash(&raw).to_hex().as_str() != fname {
                return Err(HomeError::Io(format!(
                    "USB backup CAS blob integrity failure on {fname}"
                )));
            }
            blobs.insert(fname, raw);
        }
    }

    let restored_files = target_storage
        .restore_manifest_and_blobs(manifest, blobs)
        .await?;

    // Restore isolated SQLite databases if present in the USB backup
    let usb_db_root = snap_dir.join("databases");
    if tokio::fs::try_exists(&usb_db_root).await.unwrap_or(false) {
        let target_db_root = target_storage.data_dir().join("databases");
        let _ = copy_sqlite_tree_to_usb(&usb_db_root, &target_db_root).await?;
    }

    let _ = unix_now();
    Ok(restored_files)
}

async fn copy_sqlite_tree_to_usb(src_root: &Path, dst_root: &Path) -> Result<usize> {
    if !tokio::fs::try_exists(src_root).await.unwrap_or(false) {
        return Ok(0);
    }
    let mut copied = 0usize;
    let mut stack = vec![src_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut rd = tokio::fs::read_dir(&dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let p = entry.path();
            let ft = entry.file_type().await?;
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && p.extension().is_some_and(|ext| ext == "sqlite")
                && let Ok(rel) = p.strip_prefix(src_root)
            {
                let dst = dst_root.join(rel);
                if let Some(parent) = dst.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::copy(&p, &dst).await?;
                copied += 1;
            }
        }
    }
    Ok(copied)
}
