use asterias_crypto::commitment::{self, Commitment, DOMAIN_NOTE};

/// Wire version tag. Incremented on incompatible serialization changes.
pub const VERSION: u8 = 0;

/// A shielded note (§4). These fields are the prover's private witnesses.
/// Only the commitment `C` and encrypted payload are published on-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub version: u8,
    /// Base-unit coin amount; range [0, 2^64). Range proof required in circuit.
    pub value: u64,
    /// H("asterias-q:owner" || spend_key || rho) — binds ownership to this note.
    pub owner_commitment: [u8; 32],
    /// Fresh 256-bit random value sampled at note creation.
    pub rho: [u8; 32],
    /// Additional blinding randomness for the commitment.
    pub randomness: [u8; 32],
}

impl Note {
    pub fn new(
        value: u64,
        owner_commitment: [u8; 32],
        rho: [u8; 32],
        randomness: [u8; 32],
    ) -> Self {
        Self {
            version: VERSION,
            value,
            owner_commitment,
            rho,
            randomness,
        }
    }

    /// C = SHAKE256(DOMAIN_NOTE || canonical_encode(self))
    pub fn commitment(&self) -> Commitment {
        commitment::commit(DOMAIN_NOTE, &self.canonical_encode())
    }

    /// Value-binding Merkle leaf for this note.
    ///
    /// = Poseidon2_16([v_lo, v_hi, 0,0,0,0,0,0, cmt_e[0..8]])[0..8]
    pub fn leaf_hash(&self) -> [u8; 32] {
        crate::tree::note_value_leaf(self.value, &self.commitment().0)
    }

    /// Inverse of `canonical_encode`. Returns `None` if `bytes` is the wrong
    /// length or carries an unrecognised version tag.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const LEN: usize = 1 + 8 + 32 + 32 + 32;
        if bytes.len() != LEN {
            return None;
        }
        let version = bytes[0];
        if version != VERSION {
            return None;
        }
        let value = u64::from_le_bytes(bytes[1..9].try_into().ok()?);
        let mut owner_commitment = [0u8; 32];
        let mut rho              = [0u8; 32];
        let mut randomness       = [0u8; 32];
        owner_commitment.copy_from_slice(&bytes[9..41]);
        rho.copy_from_slice(&bytes[41..73]);
        randomness.copy_from_slice(&bytes[73..105]);
        Some(Self { version, value, owner_commitment, rho, randomness })
    }

    /// Deterministic, length-prefixed encoding. Field order is fixed by the
    /// version byte at the front; changing it is a breaking protocol change.
    pub fn canonical_encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + 8 + 32 + 32 + 32);
        buf.push(self.version);
        buf.extend_from_slice(&self.value.to_le_bytes());
        buf.extend_from_slice(&self.owner_commitment);
        buf.extend_from_slice(&self.rho);
        buf.extend_from_slice(&self.randomness);
        buf
    }
}

/// Derives the owner_commitment field for a note.
///
/// Poseidon2BabyBear<16>(spend_key_elements || rho_elements)[0..8] encoded as
/// 8 × u32-LE bytes.  Using Poseidon2 (not SHAKE256) makes the commitment
/// verifiable inside the ownership circuit without a SHAKE256 gadget.
pub fn owner_commitment(spend_key: &[u8; 32], rho: &[u8; 32]) -> [u8; 32] {
    use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    use p3_symmetric::Permutation;

    let perm = default_babybear_poseidon2_16();
    let mut state: [BabyBear; 16] = core::array::from_fn(|i| {
        let src = if i < 8 { spend_key } else { rho };
        let j = i % 8;
        let chunk: [u8; 4] = src[4 * j..4 * j + 4].try_into().unwrap();
        // from_u64 reduces mod BabyBear::ORDER; arbitrary bytes are safe.
        BabyBear::from_u64(u32::from_le_bytes(chunk) as u64)
    });
    perm.permute_mut(&mut state);
    let mut out = [0u8; 32];
    for (i, e) in state[..8].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_note() -> Note {
        Note::new(
            1_000_000,
            [0x01u8; 32],
            [0x02u8; 32],
            [0x03u8; 32],
        )
    }

    #[test]
    fn commitment_is_deterministic() {
        let n = dummy_note();
        assert_eq!(n.commitment(), n.commitment());
    }

    #[test]
    fn different_values_different_commitments() {
        let a = dummy_note();
        let mut b = dummy_note();
        b.value = a.value + 1;
        assert_ne!(a.commitment(), b.commitment());
    }

    #[test]
    fn different_rho_different_commitments() {
        let a = dummy_note();
        let mut b = dummy_note();
        b.rho = [0xFFu8; 32];
        assert_ne!(a.commitment(), b.commitment());
    }

    #[test]
    fn canonical_encode_length() {
        let n = dummy_note();
        assert_eq!(n.canonical_encode().len(), 1 + 8 + 32 + 32 + 32);
    }

    #[test]
    fn owner_commitment_deterministic() {
        let sk = [0x42u8; 32];
        let rho = [0x11u8; 32];
        assert_eq!(owner_commitment(&sk, &rho), owner_commitment(&sk, &rho));
    }

    #[test]
    fn owner_commitment_binds_to_rho() {
        let sk = [0x42u8; 32];
        let oc1 = owner_commitment(&sk, &[0x01u8; 32]);
        let oc2 = owner_commitment(&sk, &[0x02u8; 32]);
        assert_ne!(oc1, oc2);
    }

    #[test]
    fn from_bytes_roundtrip() {
        let n = dummy_note();
        let bytes = n.canonical_encode();
        let recovered = Note::from_bytes(&bytes).expect("from_bytes failed");
        assert_eq!(recovered, n);
    }

    #[test]
    fn from_bytes_rejects_wrong_length() {
        assert!(Note::from_bytes(&[0u8; 104]).is_none());
        assert!(Note::from_bytes(&[0u8; 106]).is_none());
    }
}
