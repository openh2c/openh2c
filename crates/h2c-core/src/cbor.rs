//! Deterministic (Canonical) CBOR encoding and bounded decoding (RFC 8949 §4.2).
//!
//! All signed transcripts, `HomeId` derivations, credentials, and route announcements
//! pass through [`to_canonical_cbor`] so serialized bytes are identical across platforms.

use ciborium::Value;
use serde::{Serialize, de::DeserializeOwned};

use crate::error::{H2cError, Result};

/// Maximum permitted wire payload size for CBOR decoding (256 KiB, comfortably accommodating
/// SLH-DSA root signatures of ~49.8 KiB while preventing memory-exhaustion DoS).
pub const MAX_CBOR_SIZE: usize = 256 * 1024;

/// Serialize `value` into deterministic RFC 8949 canonical CBOR bytes.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let cbor_val =
        Value::serialized(value).map_err(|e| H2cError::Serialization(e.to_string()))?;
    let canonical = canonicalize_value(cbor_val)?;
    let mut out = Vec::new();
    ciborium::into_writer(&canonical, &mut out)
        .map_err(|e| H2cError::Serialization(e.to_string()))?;
    Ok(out)
}

/// Maximum permitted local disk state CBOR snapshot size (64 MiB).
pub const MAX_STATE_SNAPSHOT_CBOR_SIZE: usize = 64 * 1024 * 1024;

/// Deserialize a value from CBOR bytes, enforcing exact trailing-byte consumption and wire size bounds (`256 KiB`).
pub fn from_cbor_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    from_cbor_bytes_with_limit(bytes, MAX_CBOR_SIZE)
}

/// Deserialize a value from CBOR bytes with an explicit maximum byte limit (e.g. [`MAX_STATE_SNAPSHOT_CBOR_SIZE`]
/// for authenticated local state files holding multiple post-quantum certificates and snapshots).
pub fn from_cbor_bytes_with_limit<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T> {
    if bytes.len() > max_bytes {
        return Err(H2cError::Serialization(format!(
            "CBOR input {} bytes exceeds max allowed {} bytes",
            bytes.len(),
            max_bytes
        )));
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let val: T =
        ciborium::from_reader(&mut cursor).map_err(|e| H2cError::Serialization(e.to_string()))?;
    if (cursor.position() as usize) != bytes.len() {
        return Err(H2cError::Serialization(
            "trailing bytes after CBOR document".to_string(),
        ));
    }
    Ok(val)
}

fn canonicalize_value(val: Value) -> Result<Value> {
    match val {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut keyed: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(v)?;
                let mut key_bytes = Vec::new();
                ciborium::into_writer(&ck, &mut key_bytes)
                    .map_err(|e| H2cError::Serialization(e.to_string()))?;
                keyed.push((key_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1 core deterministic encoding sorts map keys lexicographically
            // by their deterministic CBOR byte representation (or length-first per CDE; RFC 8949
            // §4.2.1 specifies bytewise lexicographic order of encoded keys).
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner)?))),
        other => Ok(other),
    }
}
