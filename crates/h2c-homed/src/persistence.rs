//! Encrypted Control-Plane Reboot Persistence (`persistence.rs`).
//!
//! Seals all `h2c-homed` control-plane state into `<data_dir>/control-plane.sealed.cbor` using
//! **`XChaCha20-Poly1305`** under a key derived from `#my-home`'s [`RootIdentity`] with
//! `AAD = VlanId`:
//! - Per-Home Local CA (`X509CaAuthority`), TLS leaf keypair, Corporate TLS DANE record, and `ca.openh2c.org` cert
//! - Enrolled family member accounts, post-quantum operational keypairs, S3/WebDAV/IMAP credentials, and `BLAKE3` audit ledger
//! - Default-deny `HomeFeatureFirewall` `OptInGrant` tokens and active service states
//! - Registered compact `ShareCapabilityGrant` links and `DbSchemaCapabilityToken` handles/revocations
//! - Attached USB volumes, overflow placements, and ransomware-proof `SnapshotManifest` index
//! - Inbound Cloud VLAN MX relay authentication secret & outbound SMTP smart-host settings

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use h2c_core::{
    CorporateTlsDaneRecord, IssuedX509Cert, RootIdentity, ShareCapabilityGrant, TlsLeafKeyMaterial,
    cbor::{MAX_STATE_SNAPSHOT_CBOR_SIZE, from_cbor_bytes_with_limit, to_canonical_cbor},
    crypto::{
        aead::{XCHACHA_NONCE_LEN, open, seal_random_nonce},
        hash::domain_hash,
    },
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    accounts::PersistedHouseholdState,
    commercial::PersistedCommercialState,
    db::PersistedDbControlState,
    error::{HomeError, Result},
    firewall::PersistedFirewallState,
    mail::MailRelayConfig,
    storage::PersistedStorageState,
};

/// Filename inside `<data_dir>` storing the `XChaCha20-Poly1305`-sealed control-plane snapshot.
pub const SEALED_CONTROL_PLANE_FILENAME: &str = "control-plane.sealed.cbor";
const SEALED_CP_MAGIC: &str = "H2C-SEALED-CONTROL-PLANE-V1";

#[derive(Serialize, Deserialize)]
struct SealedControlPlaneEnvelope {
    magic: String,
    nonce: [u8; XCHACHA_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// Complete serializable `h2c-homed` control-plane state encrypted inside `control-plane.sealed.cbor`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedHomeControlPlane {
    #[serde(with = "serde_bytes")]
    pub local_ca_cbor: Vec<u8>,
    pub tls_leaf_key: TlsLeafKeyMaterial,
    pub local_tls_cert: IssuedX509Cert,
    pub global_ca_cert: Option<(IssuedX509Cert, Vec<u8>, String)>,
    pub corporate_dane_record: CorporateTlsDaneRecord,
    pub household: PersistedHouseholdState,
    pub firewall: PersistedFirewallState,
    pub db_control: PersistedDbControlState,
    pub storage_meta: PersistedStorageState,
    pub share_grants: BTreeMap<String, ShareCapabilityGrant>,
    #[serde(default)]
    pub mail_relay: MailRelayConfig,
    #[serde(default)]
    pub commercial: PersistedCommercialState,
}

fn derive_control_plane_key(home_root: &RootIdentity) -> Result<[u8; 32]> {
    let mut root_secret = home_root.to_secret_cbor()?;
    let key = domain_hash("H2C-v1-HOME-CONTROL-PLANE-AEAD-KEY", &[&root_secret]);
    root_secret.zeroize();
    Ok(key)
}

/// Return the canonical path `<data_dir>/control-plane.sealed.cbor`.
#[must_use]
pub fn control_plane_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SEALED_CONTROL_PLANE_FILENAME)
}

/// Atomically encrypt and save [`PersistedHomeControlPlane`] to `<data_dir>/control-plane.sealed.cbor`.
pub async fn save_sealed_control_plane(
    data_dir: &Path,
    home_root: &RootIdentity,
    state: &PersistedHomeControlPlane,
) -> Result<()> {
    let mut key = derive_control_plane_key(home_root)?;
    let mut plain_cbor = to_canonical_cbor(state)?;
    let aad = home_root.vlan_id().as_bytes();
    let seal_res = seal_random_nonce(&key, aad, &plain_cbor);
    key.zeroize();
    plain_cbor.zeroize();
    let (nonce, ciphertext) = seal_res?;

    let env = SealedControlPlaneEnvelope {
        magic: SEALED_CP_MAGIC.to_string(),
        nonce,
        ciphertext,
    };
    let encoded = to_canonical_cbor(&env)?;

    tokio::fs::create_dir_all(data_dir).await?;
    let final_path = control_plane_file_path(data_dir);
    let tmp_path = data_dir.join(format!("{SEALED_CONTROL_PLANE_FILENAME}.tmp"));
    tokio::fs::write(&tmp_path, &encoded).await?;
    tokio::fs::rename(&tmp_path, &final_path).await?;
    Ok(())
}

/// Load and decrypt [`PersistedHomeControlPlane`] from `<data_dir>/control-plane.sealed.cbor` if it exists.
pub async fn load_sealed_control_plane(
    data_dir: &Path,
    home_root: &RootIdentity,
) -> Result<Option<PersistedHomeControlPlane>> {
    let path = control_plane_file_path(data_dir);
    if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
        return Ok(None);
    }
    let raw = tokio::fs::read(&path).await?;
    let env: SealedControlPlaneEnvelope =
        from_cbor_bytes_with_limit(&raw, MAX_STATE_SNAPSHOT_CBOR_SIZE)?;
    if env.magic != SEALED_CP_MAGIC {
        return Err(HomeError::BadRequest(format!(
            "unrecognized sealed control-plane magic `{}`",
            env.magic
        )));
    }
    let mut key = derive_control_plane_key(home_root)?;
    let aad = home_root.vlan_id().as_bytes();
    let open_res = open(&key, &env.nonce, aad, &env.ciphertext);
    key.zeroize();
    let mut plain = open_res?;
    let parsed: PersistedHomeControlPlane =
        from_cbor_bytes_with_limit(&plain, MAX_STATE_SNAPSHOT_CBOR_SIZE)?;
    plain.zeroize();
    Ok(Some(parsed))
}
