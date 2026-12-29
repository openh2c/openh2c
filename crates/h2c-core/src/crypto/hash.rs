//! Domain-separated `BLAKE3` hashing, keyed PRF/KDF, and OS CSPRNG utilities.

use crate::error::{H2cError, Result};

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn csprng_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| H2cError::Rng(e.to_string()))
}

/// Draw a fixed-size random byte array from the OS CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    csprng_fill(&mut out)?;
    Ok(out)
}

/// Unambiguously hash multiple byte slices with explicit length framing under a `BLAKE3`
/// key-derivation context string.
///
/// Using length-prefixed framing (`u64` big-endian) prevents tuple-concatenation collisions.
#[must_use]
pub fn domain_hash(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(&(parts.len() as u64).to_be_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Keyed `BLAKE3` PRF / KDF over a domain label and length-framed input slices.
#[must_use]
pub fn keyed_prf(key: &[u8; 32], domain_label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    let label_bytes = domain_label.as_bytes();
    hasher.update(&(label_bytes.len() as u64).to_be_bytes());
    hasher.update(label_bytes);
    hasher.update(&(parts.len() as u64).to_be_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Build an unambiguous signing transcript binding a protocol domain tag to a message payload.
#[must_use]
pub fn signing_transcript(domain_ctx: &[u8], message: &[u8]) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new_derive_key("H2C-v1-SIGNING-TRANSCRIPT");
    hasher.update(&(domain_ctx.len() as u64).to_be_bytes());
    hasher.update(domain_ctx);
    hasher.update(&(message.len() as u64).to_be_bytes());
    hasher.update(message);
    let mut out = [0u8; 64];
    hasher.finalize_xof().fill(&mut out);
    out
}
