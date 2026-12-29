//! Zero-Knowledge "Buddy Backup" (`buddy.home.arpa`) — Encrypted Home-to-Home Disaster Recovery.
//!
//! Allows `#my-home` to replicate content-addressed snapshots to a trusted relative's or friend's
//! H2C box (`#parents-home`) encrypted client-side with `XChaCha20-Poly1305` under a key derived
//! strictly from `#my-home`'s offline/admin `RootIdentity`.
//!
//! The remote buddy server stores **only opaque ciphertext** — it can never read a single filename,
//! family photo, `.eml` email, document, or SQLite database row — yet `#my-home` can recover 100%
//! of its household files and vaults on new hardware after a drive failure or house fire.

use std::collections::{BTreeMap, HashMap};

use h2c_core::{
    RootIdentity, VlanId,
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        aead::{XCHACHA_NONCE_LEN, open, seal_random_nonce},
        hash::domain_hash,
    },
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::{
    error::{HomeError, Result},
    storage::{SnapshotManifest, UnifiedHomeStorage},
};

/// Single `XChaCha20-Poly1305` encrypted CAS chunk inside an [`EncryptedBuddyBundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBuddyChunk {
    /// Blinded chunk identifier (`BLAKE3(buddy_key, original_blake3_hex)`) so even chunk hashes are blinded!
    pub blinded_chunk_id: String,
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Complete zero-knowledge encrypted disaster-recovery bundle stored on a paired Buddy H2C server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBuddyBundle {
    pub owner_vlan_id: VlanId,
    pub bundle_id: String,
    pub created_at_unix: u64,
    pub manifest_nonce: [u8; XCHACHA_NONCE_LEN],
    /// `XChaCha20-Poly1305` encrypted CBOR [`SnapshotManifest`] (hides all filenames, member IDs, & timestamps!).
    pub encrypted_manifest: Vec<u8>,
    pub encrypted_chunks: Vec<EncryptedBuddyChunk>,
}

#[derive(Serialize, Deserialize)]
struct ChunkEnvelopePlaintext {
    original_blake3_hex: String,
    raw_bytes: Vec<u8>,
}

/// Derive `#my-home`'s 256-bit `XChaCha20-Poly1305` Buddy Backup master encryption key from `RootIdentity`.
pub fn derive_buddy_backup_key(home_root: &RootIdentity) -> Result<[u8; 32]> {
    let secret = home_root.to_secret_cbor()?;
    Ok(domain_hash("H2C-v1-BUDDY-BACKUP-MASTER-KEY", &[&secret]))
}

/// Encrypt a local snapshot + all its deduplicated CAS blobs into an opaque [`EncryptedBuddyBundle`].
pub async fn seal_snapshot_for_buddy(
    home_root: &RootIdentity,
    storage: &UnifiedHomeStorage,
    snapshot_id: &str,
) -> Result<EncryptedBuddyBundle> {
    let key = derive_buddy_backup_key(home_root)?;
    let (manifest, blobs) = storage.export_snapshot_with_blobs(snapshot_id).await?;
    let owner_vlan_id = *home_root.vlan_id();

    let blinded_bundle_id = hex::encode(domain_hash(
        "H2C-v1-BUDDY-BUNDLE-ID",
        &[&key, snapshot_id.as_bytes()],
    ));
    let manifest_aad = domain_hash(
        "H2C-v1-BUDDY-MANIFEST-AAD",
        &[owner_vlan_id.as_bytes(), blinded_bundle_id.as_bytes()],
    );
    let manifest_cbor = to_canonical_cbor(&manifest)?;
    let (manifest_nonce, encrypted_manifest) =
        seal_random_nonce(&key, &manifest_aad, &manifest_cbor)?;

    let mut encrypted_chunks = Vec::with_capacity(blobs.len());
    for (orig_hash, raw_bytes) in blobs {
        let blinded_chunk_id = hex::encode(domain_hash(
            "H2C-v1-BUDDY-BLIND-CHUNK-ID",
            &[&key, orig_hash.as_bytes()],
        ));
        let chunk_aad = domain_hash(
            "H2C-v1-BUDDY-CHUNK-AAD",
            &[owner_vlan_id.as_bytes(), blinded_chunk_id.as_bytes()],
        );
        let env_cbor = to_canonical_cbor(&ChunkEnvelopePlaintext {
            original_blake3_hex: orig_hash,
            raw_bytes,
        })?;
        let (nonce, ciphertext) = seal_random_nonce(&key, &chunk_aad, &env_cbor)?;
        encrypted_chunks.push(EncryptedBuddyChunk {
            blinded_chunk_id,
            nonce,
            ciphertext,
        });
    }

    Ok(EncryptedBuddyBundle {
        owner_vlan_id,
        bundle_id: blinded_bundle_id,
        created_at_unix: manifest.created_at_unix,
        manifest_nonce,
        encrypted_manifest,
        encrypted_chunks,
    })
}

/// Decrypt an [`EncryptedBuddyBundle`] retrieved from a buddy's H2C box using `#my-home`'s `RootIdentity`
/// and restore all files into `target_storage`.
pub async fn restore_from_buddy_bundle(
    home_root: &RootIdentity,
    bundle: &EncryptedBuddyBundle,
    target_storage: &UnifiedHomeStorage,
) -> Result<usize> {
    if &bundle.owner_vlan_id != home_root.vlan_id() {
        return Err(HomeError::Forbidden(
            "EncryptedBuddyBundle owner_vlan_id does not match provided RootIdentity".to_string(),
        ));
    }
    let key = derive_buddy_backup_key(home_root)?;
    let manifest_aad = domain_hash(
        "H2C-v1-BUDDY-MANIFEST-AAD",
        &[bundle.owner_vlan_id.as_bytes(), bundle.bundle_id.as_bytes()],
    );
    let manifest_cbor = open(
        &key,
        &bundle.manifest_nonce,
        &manifest_aad,
        &bundle.encrypted_manifest,
    )?;
    let manifest: SnapshotManifest = from_cbor_bytes(&manifest_cbor)?;

    let mut blobs = BTreeMap::new();
    for enc_chunk in &bundle.encrypted_chunks {
        let chunk_aad = domain_hash(
            "H2C-v1-BUDDY-CHUNK-AAD",
            &[
                bundle.owner_vlan_id.as_bytes(),
                enc_chunk.blinded_chunk_id.as_bytes(),
            ],
        );
        let plain_cbor = open(&key, &enc_chunk.nonce, &chunk_aad, &enc_chunk.ciphertext)?;
        let env: ChunkEnvelopePlaintext = from_cbor_bytes(&plain_cbor)?;
        blobs.insert(env.original_blake3_hex, env.raw_bytes);
    }

    target_storage
        .restore_manifest_and_blobs(manifest, blobs)
        .await
}

/// Opaque ciphertext vault hosted on a Buddy H2C server (`buddy.home.arpa`) holding encrypted
/// disaster-recovery bundles for paired friends/relatives.
#[derive(Default)]
pub struct HostedBuddyVaultStore {
    bundles: RwLock<HashMap<(VlanId, String), EncryptedBuddyBundle>>,
}

impl HostedBuddyVaultStore {
    /// Store an opaque [`EncryptedBuddyBundle`] for a paired buddy household.
    pub async fn store_bundle(&self, bundle: EncryptedBuddyBundle) {
        self.bundles
            .write()
            .await
            .insert((bundle.owner_vlan_id, bundle.bundle_id.clone()), bundle);
    }

    /// Retrieve an opaque [`EncryptedBuddyBundle`] by `(owner_vlan_id, bundle_id)`.
    pub async fn fetch_bundle(
        &self,
        owner_vlan_id: &VlanId,
        bundle_id: &str,
    ) -> Option<EncryptedBuddyBundle> {
        self.bundles
            .read()
            .await
            .get(&(*owner_vlan_id, bundle_id.to_string()))
            .cloned()
    }
}
