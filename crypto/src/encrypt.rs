// KEM-then-Encrypt note payload delivery.
//
// Each note encryption generates a fresh ML-KEM-1024 shared secret, so the
// AES-256-GCM key is never reused. This makes nonce = 0 safe: same-nonce reuse
// is only catastrophic when the same key is reused, which cannot happen here.
//
// AAD must include the output note commitment and the recipient encapsulation
// key to prevent ciphertext malleability and re-binding attacks (§3).
//
// Note spend-key derivation (§3.4):
//   note_spend_key = SHAKE256("asterias-q:note-spend-key:v0" || K || rho)
// where K is the KEM shared secret. The sender encapsulates first (step 1),
// derives the note_spend_key, builds the note (which fixes the commitment),
// then AEAD-encrypts the note body (step 2). The recipient decapsulates to
// recover K and re-derives note_spend_key, enabling second-hop spending.

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{
    aead::{self, AeadKey, NONCE_LEN},
    kem::{self, Ek},
};

pub const AEAD_NONCE: [u8; NONCE_LEN] = [0u8; NONCE_LEN];

/// Encrypted note payload for a single recipient.
pub struct EncryptedNote {
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// AES-256-GCM ciphertext + 16-byte authentication tag.
    pub aead_ciphertext: Vec<u8>,
}

/// Encrypt `plaintext` for `recipient_ek`.
///
/// `aad` must include the output note commitment (64 bytes) and the
/// serialized recipient encapsulation key to bind ciphertext to this note.
pub fn encrypt_for_recipient(
    recipient_ek: &Ek,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedNote, aead::AeadError> {
    let (kem_ct, shared_secret) = kem::encapsulate(recipient_ek);
    let key = AeadKey(shared_secret.0);
    let aead_ct = aead::encrypt(&key, &AEAD_NONCE, plaintext, aad)?;
    // Serialize KEM ciphertext as bytes
    let kem_bytes: Vec<u8> = kem_ct.as_slice().to_vec();
    Ok(EncryptedNote {
        kem_ciphertext: kem_bytes,
        aead_ciphertext: aead_ct,
    })
}

/// Decrypt a note payload using the recipient's decapsulation key.
pub fn decrypt_for_recipient(
    dk: &kem::Dk,
    note: &EncryptedNote,
    aad: &[u8],
) -> Result<Vec<u8>, DecryptError> {
    let ct = kem::Ct::try_from(note.kem_ciphertext.as_slice())
        .map_err(|_| DecryptError::InvalidKemCiphertext)?;
    let shared_secret = kem::decapsulate(dk, &ct);
    let key = AeadKey(shared_secret.0);
    aead::decrypt(&key, &AEAD_NONCE, &note.aead_ciphertext, aad)
        .map_err(|_| DecryptError::AeadFailure)
}

// ── 2-step note encryption API ────────────────────────────────────────────────

/// Step 1: KEM-encapsulate to `recipient_ek`.  Returns the raw KEM ciphertext
/// bytes and the shared key.  Call `derive_note_spend_key` with the shared key
/// and the note's `rho` to get the note-specific spend key, build the note, then
/// call `encrypt_note_body` to complete the encryption.
pub fn encapsulate_for_note(recipient_ek: &Ek) -> (Vec<u8>, kem::SharedKey) {
    let (kem_ct, shared_secret) = kem::encapsulate(recipient_ek);
    (kem_ct.as_slice().to_vec(), shared_secret)
}

/// Derive the note-specific spend key from the KEM shared secret and rho.
/// The sender uses this to compute `owner_commitment(note_spend_key, rho)`.
/// The recipient re-derives it after decapsulation to recover spend authorization.
pub fn derive_note_spend_key(shared_secret: &kem::SharedKey, rho: &[u8; 32]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"asterias-q:note-spend-key:v0");
    h.update(&shared_secret.0);
    h.update(rho);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Step 2: AEAD-encrypt the note body after the note and its commitment are
/// fully determined.  `aad` = output_commitment (64 bytes) || ek_bytes.
pub fn encrypt_note_body(
    shared_secret: &kem::SharedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, aead::AeadError> {
    let key = AeadKey(shared_secret.0);
    aead::encrypt(&key, &AEAD_NONCE, plaintext, aad)
}

/// Decrypt a note and return the KEM shared secret so the recipient can
/// re-derive `note_spend_key` via `derive_note_spend_key`.
pub fn decrypt_note_for_recipient(
    dk: &kem::Dk,
    kem_ciphertext: &[u8],
    aead_ciphertext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, kem::SharedKey), DecryptError> {
    let ct = kem::Ct::try_from(kem_ciphertext)
        .map_err(|_| DecryptError::InvalidKemCiphertext)?;
    let shared_secret = kem::decapsulate(dk, &ct);
    let key = AeadKey(shared_secret.0);
    let pt = aead::decrypt(&key, &AEAD_NONCE, aead_ciphertext, aad)
        .map_err(|_| DecryptError::AeadFailure)?;
    Ok((pt, shared_secret))
}

#[derive(Debug)]
pub enum DecryptError {
    InvalidKemCiphertext,
    AeadFailure,
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecryptError::InvalidKemCiphertext => write!(f, "invalid KEM ciphertext length"),
            DecryptError::AeadFailure => write!(f, "AEAD decryption failed"),
        }
    }
}

impl std::error::Error for DecryptError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::generate_keypair;

    fn alice() -> (kem::Dk, kem::Ek) {
        generate_keypair(&[0xAA_u8; 32])
    }

    fn bob() -> (kem::Dk, kem::Ek) {
        generate_keypair(&[0xBB_u8; 32])
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let (dk, ek) = alice();
        let plaintext = b"value=1000000,rho=...,randomness=...";
        let aad = b"commitment||pubkey";
        let note = encrypt_for_recipient(&ek, plaintext, aad).unwrap();
        let recovered = decrypt_for_recipient(&dk, &note, aad).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn wrong_recipient_key_fails() {
        let (_, ek_alice) = alice();
        let (dk_bob, _) = bob();
        let note = encrypt_for_recipient(&ek_alice, b"secret", b"aad").unwrap();
        // Bob's dk decapsulates to a random-looking shared secret → AEAD tag mismatch
        assert!(decrypt_for_recipient(&dk_bob, &note, b"aad").is_err());
    }

    #[test]
    fn wrong_aad_fails() {
        let (dk, ek) = alice();
        let note = encrypt_for_recipient(&ek, b"secret", b"real-aad").unwrap();
        assert!(decrypt_for_recipient(&dk, &note, b"wrong-aad").is_err());
    }

    #[test]
    fn tampered_kem_ciphertext_causes_wrong_key() {
        let (dk, ek) = alice();
        let mut note = encrypt_for_recipient(&ek, b"secret", b"aad").unwrap();
        note.kem_ciphertext[0] ^= 0xFF;
        // ML-KEM implicit rejection: tampered ciphertext decapsulates to random secret
        assert!(decrypt_for_recipient(&dk, &note, b"aad").is_err());
    }

    #[test]
    fn fresh_encapsulations_produce_different_ciphertexts() {
        let (_, ek) = alice();
        let n1 = encrypt_for_recipient(&ek, b"data", b"aad").unwrap();
        let n2 = encrypt_for_recipient(&ek, b"data", b"aad").unwrap();
        // Each encapsulation is randomized → different KEM ciphertexts
        assert_ne!(n1.kem_ciphertext, n2.kem_ciphertext);
    }
}
