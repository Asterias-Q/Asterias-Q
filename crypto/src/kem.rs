use ml_kem::{Ciphertext, Decapsulate, Encapsulate, Kem, KeyExport, MlKem1024, Seed};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

pub type Dk = <MlKem1024 as Kem>::DecapsulationKey;
pub type Ek = <MlKem1024 as Kem>::EncapsulationKey;
pub type Ct = Ciphertext<MlKem1024>;

pub const SHARED_KEY_LEN: usize = 32;

#[derive(Clone)]
pub struct SharedKey(pub [u8; SHARED_KEY_LEN]);

/// Deterministic keypair from a 32-byte `kem_seed` (§3 key hierarchy).
/// Derives a 64-byte ML-KEM seed via domain-separated SHAKE256 then calls
/// `DecapsulationKey::from_seed` per FIPS 203 §6.1.
pub fn generate_keypair(kem_seed: &[u8; 32]) -> (Dk, Ek) {
    let seed = derive_seed(kem_seed);
    let dk = Dk::from_seed(seed);
    let ek = dk.encapsulation_key().clone();
    (dk, ek)
}

/// Serialize an encapsulation key to bytes (1568 bytes for ML-KEM-1024).
pub fn ek_to_bytes(ek: &Ek) -> Vec<u8> {
    ek.to_bytes().as_slice().to_vec()
}

/// Deserialize an encapsulation key from bytes.  Returns `None` if the bytes
/// are not a valid ML-KEM-1024 encapsulation key.
pub fn ek_from_bytes(bytes: &[u8]) -> Option<Ek> {
    if bytes.len() != 1568 {
        return None;
    }
    // Build a fixed-size array from the slice.
    let arr: [u8; 1568] = bytes.try_into().ok()?;
    // ml_kem::EncapsulationKey::new takes a reference to a fixed-size array type.
    Ek::new(&ml_kem::array::Array::from(arr)).ok()
}

/// Returns `(ciphertext, shared_key)`. Ciphertext is 1568 bytes for ML-KEM-1024.
pub fn encapsulate(ek: &Ek) -> (Ct, SharedKey) {
    let (ct, sk_array) = ek.encapsulate();
    let mut sk = [0u8; SHARED_KEY_LEN];
    sk.copy_from_slice(sk_array.as_slice());
    (ct, SharedKey(sk))
}

/// Recovers the shared key from a ciphertext using the decapsulation key.
pub fn decapsulate(dk: &Dk, ct: &Ct) -> SharedKey {
    let sk_array = dk.decapsulate(ct);
    let mut sk = [0u8; SHARED_KEY_LEN];
    sk.copy_from_slice(sk_array.as_slice());
    SharedKey(sk)
}

fn derive_seed(kem_seed: &[u8; 32]) -> Seed {
    let mut h = Shake256::default();
    h.update(b"asterias-q:kem:seed");
    h.update(kem_seed.as_ref());
    let mut reader = h.finalize_xof();
    let mut bytes = [0u8; 64];
    reader.read(&mut bytes);
    // Seed = Array<u8, U64> which is repr(transparent) over [u8; 64].
    // SAFETY: identical layout guaranteed by repr(transparent).
    unsafe { std::mem::transmute(bytes) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_keypair() {
        let seed = [0x42u8; 32];
        let (dk1, ek1) = generate_keypair(&seed);
        let (dk2, ek2) = generate_keypair(&seed);
        assert_eq!(ek1, ek2);
        assert_eq!(dk1.to_seed(), dk2.to_seed());
    }

    #[test]
    fn different_seeds_different_keys() {
        let (_, ek1) = generate_keypair(&[0x01u8; 32]);
        let (_, ek2) = generate_keypair(&[0x02u8; 32]);
        assert_ne!(ek1, ek2);
    }

    #[test]
    fn encapsulate_decapsulate_roundtrip() {
        let (dk, ek) = generate_keypair(&[0x11u8; 32]);
        let (ct, sk_enc) = encapsulate(&ek);
        let sk_dec = decapsulate(&dk, &ct);
        assert_eq!(sk_enc.0, sk_dec.0);
    }

    #[test]
    fn wrong_dk_produces_different_key() {
        let (dk1, ek1) = generate_keypair(&[0x01u8; 32]);
        let (dk2, _) = generate_keypair(&[0x02u8; 32]);
        let (ct, sk_enc) = encapsulate(&ek1);
        let sk_wrong = decapsulate(&dk2, &ct);
        // ML-KEM implicit rejection: different dk decapsulates to a random-looking value
        assert_ne!(sk_enc.0, sk_wrong.0);
        // But dk1 should still recover correctly
        let sk_correct = decapsulate(&dk1, &ct);
        assert_eq!(sk_enc.0, sk_correct.0);
    }
}
