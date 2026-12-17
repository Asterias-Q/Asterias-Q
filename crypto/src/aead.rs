use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub struct AeadKey(pub [u8; KEY_LEN]);

#[derive(Debug)]
pub enum AeadError {
    Encryption,
    Decryption,
}

impl std::fmt::Display for AeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AeadError::Encryption => write!(f, "AEAD encryption failed"),
            AeadError::Decryption => write!(f, "AEAD decryption failed"),
        }
    }
}

impl std::error::Error for AeadError {}

/// AES-256-GCM encrypt. `aad` must include the note commitment and recipient
/// public key to prevent ciphertext malleability (§3).
pub fn encrypt(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let k = Key::<Aes256Gcm>::from_slice(&key.0);
    let cipher = Aes256Gcm::new(k);
    let n = Nonce::from_slice(nonce);
    cipher
        .encrypt(n, Payload { msg: plaintext, aad })
        .map_err(|_| AeadError::Encryption)
}

/// AES-256-GCM decrypt and verify. Returns plaintext on success.
pub fn decrypt(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let k = Key::<Aes256Gcm>::from_slice(&key.0);
    let cipher = Aes256Gcm::new(k);
    let n = Nonce::from_slice(nonce);
    cipher
        .decrypt(n, Payload { msg: ciphertext, aad })
        .map_err(|_| AeadError::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AeadKey {
        AeadKey([0x42u8; KEY_LEN])
    }

    fn nonce() -> [u8; NONCE_LEN] {
        [0x01u8; NONCE_LEN]
    }

    #[test]
    fn roundtrip() {
        let k = key();
        let n = nonce();
        let pt = b"shielded note payload";
        let aad = b"commitment||pubkey";
        let ct = encrypt(&k, &n, pt, aad).unwrap();
        let recovered = decrypt(&k, &n, &ct, aad).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn wrong_key_fails() {
        let ct = encrypt(&key(), &nonce(), b"data", b"aad").unwrap();
        let bad_key = AeadKey([0xFFu8; KEY_LEN]);
        assert!(decrypt(&bad_key, &nonce(), &ct, b"aad").is_err());
    }

    #[test]
    fn wrong_aad_fails() {
        let ct = encrypt(&key(), &nonce(), b"data", b"aad").unwrap();
        assert!(decrypt(&key(), &nonce(), &ct, b"wrong-aad").is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut ct = encrypt(&key(), &nonce(), b"data", b"aad").unwrap();
        ct[0] ^= 0xFF;
        assert!(decrypt(&key(), &nonce(), &ct, b"aad").is_err());
    }

    #[test]
    fn wrong_nonce_fails() {
        let ct = encrypt(&key(), &nonce(), b"data", b"aad").unwrap();
        let bad_nonce = [0x00u8; NONCE_LEN];
        assert!(decrypt(&key(), &bad_nonce, &ct, b"aad").is_err());
    }
}
