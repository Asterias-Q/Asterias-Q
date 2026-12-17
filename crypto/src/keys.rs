use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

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
