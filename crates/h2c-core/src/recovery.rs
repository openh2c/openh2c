//! Zero-Knowledge Home Key Recovery (`recovery.rs`):
//! - **[`RecoveryMnemonic`]:** 24-word checksummed human-writable recovery phrase encoding a
//!   256-bit master entropy seed (+ 8-bit `BLAKE3` checksum = 264 bits = `24 × 11-bit` words)
//!   that deterministically reconstructs `#my-home`'s `Ed448 + SLH-DSA-SHAKE-256f` [`crate::RootIdentity`]
//!   and `VlanId` with zero reliance on `openh2c.org`.
//! - **[`ShamirRecoveryShare`]:** `K-of-N` Shamir Secret Sharing over `GF(2^8)` (irreducible
//!   polynomial $x^8 + x^4 + x^3 + x + 1$, constant-time tableless arithmetic) with `BLAKE3`
//!   integrity commitments, allowing homeowners to split their existing `RootIdentity` or master
//!   seed across family members and trusted Buddy-Backup households (e.g. `2-of-3` or `3-of-5`).

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::hash::{csprng_fill, domain_hash, random_array},
    error::{H2cError, Result},
};

/// Prefix for compact ASCII-armored Shamir recovery share strings.
pub const SHAMIR_SHARE_PREFIX: &str = "h2c-share1-";

// Bijective 2048-word (64 CV onsets × 32 consonant codas) 1-syllable phonetic dictionary.
const ONSETS_64: [&str; 64] = [
    "ba", "be", "bi", "bo", "ca", "ce", "ci", "co", "da", "de", "di", "do", "fa", "fe", "fi", "fo",
    "ga", "ge", "gi", "go", "ha", "he", "hi", "ho", "ja", "je", "ji", "jo", "ka", "ke", "ki", "ko",
    "la", "le", "li", "lo", "ma", "me", "mi", "mo", "na", "ne", "ni", "no", "pa", "pe", "pi", "po",
    "ra", "re", "ri", "ro", "sa", "se", "si", "so", "ta", "te", "ti", "to", "va", "ve", "vi", "vo",
];

const CODAS_32: [&str; 32] = [
    "ck", "ct", "d", "ft", "g", "k", "l", "ld", "lk", "lm", "ln", "lp", "lt", "m", "mp", "n",
    "nd", "nk", "nt", "p", "pt", "r", "rd", "rk", "rm", "rn", "rp", "rt", "s", "sk", "sp", "st",
];

fn index_to_word(idx: u16) -> String {
    debug_assert!(idx < 2048);
    let onset = ONSETS_64[((idx >> 5) & 0x3f) as usize];
    let coda = CODAS_32[(idx & 0x1f) as usize];
    format!("{onset}{coda}")
}

fn word_to_index(word: &str) -> Result<u16> {
    if word.len() < 3 || word.len() > 4 {
        return Err(H2cError::Crypto(format!(
            "unrecognized recovery mnemonic word `{word}`"
        )));
    }
    let (onset_str, coda_str) = word.split_at(2);
    let onset_idx = ONSETS_64
        .iter()
        .position(|&o| o == onset_str)
        .ok_or_else(|| {
            H2cError::Crypto(format!("unrecognized recovery mnemonic word `{word}`"))
        })?;
    let coda_idx = CODAS_32
        .iter()
        .position(|&c| c == coda_str)
        .ok_or_else(|| {
            H2cError::Crypto(format!("unrecognized recovery mnemonic word `{word}`"))
        })?;
    Ok(((onset_idx as u16) << 5) | (coda_idx as u16))
}

fn seed_checksum_byte(seed: &[u8; 32]) -> u8 {
    domain_hash("H2C-v1-RECOVERY-MNEMONIC-CHECKSUM", &[seed])[0]
}

/// 24-word checksummed recovery phrase representing a 256-bit master recovery seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryMnemonic {
    phrase: String,
}

impl RecoveryMnemonic {
    /// Generate a fresh 256-bit CSPRNG master seed and its 24-word [`RecoveryMnemonic`].
    pub fn generate() -> Result<(Self, [u8; 32])> {
        let seed = random_array::<32>()?;
        let mnemonic = Self::from_seed(&seed);
        Ok((mnemonic, seed))
    }

    /// Encode a 32-byte master seed into a 24-word checksummed recovery phrase.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut buf = [0u8; 33];
        buf[..32].copy_from_slice(seed);
        buf[32] = seed_checksum_byte(seed);

        // Extract 24 × 11-bit indices (264 bits total, MSB-first).
        let mut words = Vec::with_capacity(24);
        for word_pos in 0..24 {
            let bit_offset = word_pos * 11;
            let mut acc: u16 = 0;
            for b in 0..11 {
                let bit_idx = bit_offset + b;
                let byte = buf[bit_idx / 8];
                let bit = (byte >> (7 - (bit_idx % 8))) & 1;
                acc = (acc << 1) | u16::from(bit);
            }
            words.push(index_to_word(acc));
        }
        buf.zeroize();

        Self {
            phrase: words.join(" "),
        }
    }

    /// Parse and validate a 24-word recovery phrase, verifying its 8-bit `BLAKE3` checksum.
    pub fn parse_phrase(phrase: &str) -> Result<[u8; 32]> {
        let tokens: Vec<String> = phrase
            .split_whitespace()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| !w.is_empty())
            .collect();
        if tokens.len() != 24 {
            return Err(H2cError::Crypto(format!(
                "recovery phrase must contain exactly 24 words (got {})",
                tokens.len()
            )));
        }

        let mut buf = [0u8; 33];
        for (word_pos, token) in tokens.iter().enumerate() {
            let idx = word_to_index(token)?;
            let bit_offset = word_pos * 11;
            for b in 0..11 {
                let bit = (idx >> (10 - b)) & 1;
                if bit == 1 {
                    let bit_idx = bit_offset + b;
                    buf[bit_idx / 8] |= 1u8 << (7 - (bit_idx % 8));
                }
            }
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&buf[..32]);
        let actual_chk = buf[32];
        buf.zeroize();

        let expected_chk = seed_checksum_byte(&seed);
        if actual_chk.ct_eq(&expected_chk).unwrap_u8() != 1 {
            seed.zeroize();
            return Err(H2cError::Crypto(
                "recovery phrase checksum mismatch (typo or wrong word order)".to_string(),
            ));
        }
        Ok(seed)
    }

    /// Borrow the space-separated 24-word phrase.
    #[must_use]
    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    /// Split into individual word slices (`24` words).
    #[must_use]
    pub fn words(&self) -> Vec<&str> {
        self.phrase.split(' ').collect()
    }
}

// ============================================================================
// K-of-N Shamir Secret Sharing over GF(2^8) (x^8 + x^4 + x^3 + x + 1)
// ============================================================================

/// Constant-time addition/subtraction in `GF(2^8)`.
#[inline]
const fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Constant-time tableless Russian-peasant multiplication in `GF(2^8)` (`0x11b`).
#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = a >> 7;
        let red_mask = 0u8.wrapping_sub(hi);
        a = (a << 1) ^ (0x1bu8 & red_mask);
        b >>= 1;
        i += 1;
    }
    p
}

/// Multiplicative inverse $a^{254}$ in `GF(2^8)` via Fermat's Little Theorem (tableless).
#[inline]
const fn gf256_inv(a: u8) -> u8 {
    // 254 = 128 + 64 + 32 + 16 + 8 + 4 + 2
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);

    let r = gf256_mul(a128, a64);
    let r = gf256_mul(r, a32);
    let r = gf256_mul(r, a16);
    let r = gf256_mul(r, a8);
    let r = gf256_mul(r, a4);
    gf256_mul(r, a2)
}

fn compute_shamir_commitment(set_id_hex: &str, secret: &[u8]) -> [u8; 32] {
    domain_hash(
        "H2C-v1-SHAMIR-RECOVERY-COMMITMENT",
        &[set_id_hex.as_bytes(), secret],
    )
}

/// Single `K-of-N` Shamir Secret Recovery Share with integrity verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ShamirRecoveryShare {
    pub version: u8,
    /// 1-based $x$-coordinate (`1..=total_shares`).
    pub share_index: u8,
    /// Minimum shares $K$ required to reconstruct the secret (`2..=total_shares`).
    pub threshold: u8,
    /// Total shares $N$ minted in this split (`threshold..=255`).
    pub total_shares: u8,
    /// Human-readable label (e.g. `"#my-home RootIdentity"`).
    pub label: String,
    /// Random 16-hex split identifier preventing cross-split share mixing.
    pub set_id_hex: String,
    /// `BLAKE3` commitment verifying exact secret reconstruction without revealing the secret.
    pub secret_commitment: [u8; 32],
    /// Polynomial evaluations $f_i(x)$ for each byte of the secret.
    #[serde(with = "serde_bytes")]
    pub y_bytes: Vec<u8>,
}

impl ShamirRecoveryShare {
    /// Serialize this share as a compact copy-pasteable `"h2c-share1-<base64url>"` string.
    pub fn encode_compact(&self) -> Result<String> {
        let cbor = to_canonical_cbor(self)?;
        Ok(format!(
            "{SHAMIR_SHARE_PREFIX}{}",
            BASE64_URL_SAFE_NO_PAD.encode(&cbor)
        ))
    }

    /// Decode a share from its `"h2c-share1-<base64url>"` compact string.
    pub fn decode_compact(encoded: &str) -> Result<Self> {
        let trimmed = encoded.trim();
        let b64 = trimmed.strip_prefix(SHAMIR_SHARE_PREFIX).ok_or_else(|| {
            H2cError::Serialization(format!(
                "Shamir share must start with `{SHAMIR_SHARE_PREFIX}`"
            ))
        })?;
        let raw = BASE64_URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| H2cError::Serialization(format!("invalid Shamir share base64: {e}")))?;
        let share: Self = from_cbor_bytes(&raw)?;
        if share.version != 1 || share.share_index == 0 || share.threshold < 2 {
            return Err(H2cError::Serialization(
                "invalid Shamir share header parameters".to_string(),
            ));
        }
        Ok(share)
    }
}

/// Split an arbitrary `secret` byte slice into `total_shares` Shamir shares requiring `threshold` to reconstruct.
pub fn split_secret_shamir(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    label: impl Into<String>,
) -> Result<Vec<ShamirRecoveryShare>> {
    if secret.is_empty() {
        return Err(H2cError::Crypto(
            "cannot Shamir-split an empty secret".to_string(),
        ));
    }
    if threshold < 2 {
        return Err(H2cError::Crypto(
            "Shamir threshold K must be at least 2".to_string(),
        ));
    }
    if total_shares < threshold {
        return Err(H2cError::Crypto(format!(
            "Shamir total_shares ({total_shares}) must be >= threshold ({threshold})"
        )));
    }

    let label = label.into();
    let set_id_hex = hex::encode(random_array::<8>()?);
    let secret_commitment = compute_shamir_commitment(&set_id_hex, secret);

    let deg = usize::from(threshold - 1);
    // coeffs[byte_idx * deg + k] = random coefficient a_{k+1} for secret[byte_idx]
    let mut coeffs = vec![0u8; secret.len() * deg];
    csprng_fill(&mut coeffs)?;

    let mut out = Vec::with_capacity(usize::from(total_shares));
    for idx in 1..=total_shares {
        let x = idx;
        let mut y_bytes = Vec::with_capacity(secret.len());
        for (byte_pos, &s0) in secret.iter().enumerate() {
            let poly_coeffs = &coeffs[byte_pos * deg..(byte_pos + 1) * deg];
            // Horner's method from highest degree down to constant term s0
            let mut acc = 0u8;
            for &c in poly_coeffs.iter().rev() {
                acc = gf256_add(gf256_mul(acc, x), c);
            }
            acc = gf256_add(gf256_mul(acc, x), s0);
            y_bytes.push(acc);
        }

        out.push(ShamirRecoveryShare {
            version: 1,
            share_index: idx,
            threshold,
            total_shares,
            label: label.clone(),
            set_id_hex: set_id_hex.clone(),
            secret_commitment,
            y_bytes,
        });
    }
    coeffs.zeroize();
    Ok(out)
}

/// Reconstruct and verify `secret` from at least `threshold` [`ShamirRecoveryShare`]s via Lagrange interpolation at $x = 0$.
pub fn combine_secret_shamir(shares: &[ShamirRecoveryShare]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        return Err(H2cError::Crypto(
            "at least 2 Shamir shares are required for reconstruction".to_string(),
        ));
    }
    let first = &shares[0];
    let k = usize::from(first.threshold);
    if shares.len() < k {
        return Err(H2cError::Crypto(format!(
            "insufficient Shamir shares: got {}, need threshold {}",
            shares.len(),
            first.threshold
        )));
    }
    let secret_len = first.y_bytes.len();
    if secret_len == 0 {
        return Err(H2cError::Crypto("empty Shamir share payload".to_string()));
    }

    let used = &shares[..k];
    for (i, s) in used.iter().enumerate() {
        if s.version != 1
            || s.share_index == 0
            || s.threshold != first.threshold
            || s.set_id_hex != first.set_id_hex
            || s.secret_commitment != first.secret_commitment
            || s.y_bytes.len() != secret_len
        {
            return Err(H2cError::Crypto(
                "mismatched Shamir share set metadata or dimensions".to_string(),
            ));
        }
        for prev in &used[..i] {
            if prev.share_index == s.share_index {
                return Err(H2cError::Crypto(format!(
                    "duplicate Shamir share index {}",
                    s.share_index
                )));
            }
        }
    }

    // Precompute Lagrange basis weights L_i(0) = \prod_{j != i} x_j / (x_j + x_i) in GF(2^8)
    let mut basis = vec![0u8; k];
    for i in 0..k {
        let xi = used[i].share_index;
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = sj.share_index;
            num = gf256_mul(num, xj);
            den = gf256_mul(den, gf256_add(xj, xi));
        }
        basis[i] = gf256_mul(num, gf256_inv(den));
    }

    let mut secret = vec![0u8; secret_len];
    for (byte_pos, out_b) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for i in 0..k {
            acc = gf256_add(acc, gf256_mul(used[i].y_bytes[byte_pos], basis[i]));
        }
        *out_b = acc;
    }

    let actual_comm = compute_shamir_commitment(&first.set_id_hex, &secret);
    if actual_comm.ct_eq(&first.secret_commitment).unwrap_u8() != 1 {
        secret.zeroize();
        return Err(H2cError::Crypto(
            "Shamir secret commitment verification failed (corrupted share)".to_string(),
        ));
    }

    Ok(secret)
}
