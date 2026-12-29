//! `XChaCha20-Poly1305` (256-bit key, 192-bit nonce) Authenticated Encryption with Associated Data.

use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

use crate::{
    crypto::hash::random_array,
    error::{H2cError, Result},
};

/// Size in bytes of an `XChaCha20-Poly1305` key (256 bits).
pub const AEAD_KEY_LEN: usize = 32;
/// Size in bytes of an `XChaCha20-Poly1305` extended nonce (192 bits).
pub const XCHACHA_NONCE_LEN: usize = 24;
/// Size in bytes of the `Poly1305` authentication tag (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Encrypt and authenticate `plaintext` with `aad` using an explicit 24-byte `nonce`.
pub fn seal(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher_key = Key::from(*key);
    let cipher = XChaCha20Poly1305::new(&cipher_key);
    let xnonce = XNonce::from(*nonce);
    cipher
        .encrypt(&xnonce, Payload { msg: plaintext, aad })
        .map_err(|_| H2cError::Crypto("XChaCha20-Poly1305 encryption failed".to_string()))
}

/// Encrypt and authenticate `plaintext` with `aad` using a freshly generated 24-byte CSPRNG nonce.
pub fn seal_random_nonce(
    key: &[u8; AEAD_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; XCHACHA_NONCE_LEN], Vec<u8>)> {
    let nonce = random_array::<XCHACHA_NONCE_LEN>()?;
    let ct = seal(key, &nonce, aad, plaintext)?;
    Ok((nonce, ct))
}

/// Verify and decrypt `ciphertext` with `aad` under `key` and `nonce`.
pub fn open(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher_key = Key::from(*key);
    let cipher = XChaCha20Poly1305::new(&cipher_key);
    let xnonce = XNonce::from(*nonce);
    cipher
        .decrypt(&xnonce, Payload { msg: ciphertext, aad })
        .map_err(|_| H2cError::AeadDecryptionFailed)
}
