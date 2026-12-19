use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

/// Domain separator for per-note nullifier key derivation.
///
/// nk = Poseidon2BabyBear<16>(note_spend_key_bb || D_NK_bb)[0..8] as bytes.
/// All bytes are ASCII (<0x80) so each 4-byte LE chunk is a valid BabyBear element.
pub const D_NK: [u8; 32] = *b"asterias-q:nk-domain\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

/// Derive the per-note nullifier key from a note-spend key using Poseidon2.
///
/// nk = Poseidon2BabyBear<16>(nsk_bb || D_NK_bb)[0..8] encoded as 8 × u32-LE bytes.
/// This binds nk to the note-specific spend key so that ownership and nullifier
/// derivation can be linked in a combined STARK proof.
pub fn nk_from_note_spend_key(nsk: &[u8; 32]) -> [u8; 32] {
    let nsk_e: [BabyBear; 8] = bb8(nsk);
    let dnk_e: [BabyBear; 8] = bb8(&D_NK);
    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(&nsk_e);
    state[8..].copy_from_slice(&dnk_e);
    default_babybear_poseidon2_16().permute_mut(&mut state);
    let mut out = [0u8; 32];
    for (i, e) in state[..8].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    out
}

fn bb8(b: &[u8; 32]) -> [BabyBear; 8] {
    core::array::from_fn(|i| {
        let chunk: [u8; 4] = b[4 * i..4 * i + 4].try_into().unwrap();
        BabyBear::from_u64(u32::from_le_bytes(chunk) as u64)
    })
}

#[derive(Clone, Zeroize)]
pub struct MasterSeed([u8; 32]);

#[derive(Clone, Zeroize)]
pub struct SpendKey(pub [u8; 32]);

#[derive(Clone, Zeroize)]
pub struct NullifierKey(pub [u8; 32]);

#[derive(Clone, Zeroize)]
pub struct ViewingKey(pub [u8; 32]);

#[derive(Clone, Zeroize)]
pub struct KemSeed(pub [u8; 32]);

impl MasterSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn spend_key(&self) -> SpendKey {
        SpendKey(derive(&self.0, b"asterias-q:spend"))
    }

    pub fn nullifier_key(&self) -> NullifierKey {
        NullifierKey(derive(&self.0, b"asterias-q:nullifier"))
    }

    pub fn viewing_key(&self) -> ViewingKey {
        ViewingKey(derive(&self.0, b"asterias-q:viewing"))
    }

    pub fn kem_seed(&self) -> KemSeed {
        KemSeed(derive(&self.0, b"asterias-q:kem"))
    }
}

fn derive(seed: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(domain);
    h.update(seed.as_ref());
    let mut reader = h.finalize_xof();
    let mut out = [0u8; 32];
    reader.read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_subkeys_distinct() {
        let seed = MasterSeed::from_bytes([0x42u8; 32]);
        let sk = seed.spend_key().0;
        let nk = seed.nullifier_key().0;
        let vk = seed.viewing_key().0;
        let ks = seed.kem_seed().0;
        assert_ne!(sk, nk);
        assert_ne!(sk, vk);
        assert_ne!(sk, ks);
        assert_ne!(nk, vk);
        assert_ne!(nk, ks);
        assert_ne!(vk, ks);
    }

    #[test]
    fn deterministic() {
        let seed = MasterSeed::from_bytes([0x01u8; 32]);
        assert_eq!(seed.spend_key().0, seed.spend_key().0);
    }

    #[test]
    fn different_seeds_different_keys() {
        let a = MasterSeed::from_bytes([0x01u8; 32]);
        let b = MasterSeed::from_bytes([0x02u8; 32]);
        assert_ne!(a.spend_key().0, b.spend_key().0);
    }
}
