// Nullifier derivation via Poseidon2.
//
// A nullifier is the publicly-revealed "tag" that marks a note as spent on the
// ledger.  To be STARK-provable, it must be computable inside a BabyBear
// circuit — so we use the same Poseidon2 permutation used throughout
// Asterias-Q's proof system rather than SHAKE256.
//
// ── Derivation ────────────────────────────────────────────────────────────────
//
//   nullifier = Poseidon2BabyBear<16>(nk_elems || leaf_elems)[0..8]
//
// where:
//   nk_elems   = bytes_to_elems(nullifier_key)   — 8 BabyBear elements
//   leaf_elems = bytes_to_elems(leaf_hash)        — 8 BabyBear elements
//   leaf_hash  = commitment_to_leaf(note_commitment)  — Poseidon2 of commitment halves
//
// The result is encoded as 8 × u32-LE bytes = 32 bytes.
//
// ── Why leaf_hash and not commitment ─────────────────────────────────────────
//
// The note commitment is 64 bytes (SHAKE256), which does not fit directly into
// the 16-element Poseidon2 input.  The leaf hash is 32 bytes (8 BabyBear
// elements) and is the SAME value that appears in the Merkle tree and in the
// MembershipAir's public values, enabling the NullifierAir to link the
// nullifier proof to a specific leaf without revealing which one.

use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

pub const OUTPUT_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nullifier(pub [u8; OUTPUT_LEN]);

/// Derive a nullifier from a nullifier key and a Merkle leaf hash.
///
/// `leaf_hash` must be the Poseidon2 leaf hash of the note's commitment —
/// the same value returned by `ledger::tree::commitment_to_leaf` and stored
/// in `MerkleProof::leaf`.
///
/// The derivation is:
///   `Poseidon2BabyBear<16>(nk_elems || leaf_elems)[0..8]`  encoded as bytes.
pub fn derive(nullifier_key: &[u8; 32], leaf_hash: &[u8; 32]) -> Nullifier {
    let nk_e:   [BabyBear; 8] = bytes_to_elems(nullifier_key);
    let leaf_e: [BabyBear; 8] = bytes_to_elems(leaf_hash);

    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(&nk_e);
    state[8..].copy_from_slice(&leaf_e);

    let perm = default_babybear_poseidon2_16();
    perm.permute_mut(&mut state);

    let mut out = [0u8; OUTPUT_LEN];
    for (i, e) in state[..8].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    Nullifier(out)
}

fn bytes_to_elems(b: &[u8; 32]) -> [BabyBear; 8] {
    core::array::from_fn(|i| {
        let chunk: [u8; 4] = b[4 * i..4 * i + 4].try_into().unwrap();
        BabyBear::from_u64(u32::from_le_bytes(chunk) as u64)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let nk   = [0u8; 32];
        let leaf = [1u8; 32];
        assert_eq!(derive(&nk, &leaf), derive(&nk, &leaf));
    }

    #[test]
    fn different_key_different_nullifier() {
        let leaf = [0u8; 32];
        let n1 = derive(&[1u8; 32], &leaf);
        let n2 = derive(&[2u8; 32], &leaf);
        assert_ne!(n1, n2);
    }

    #[test]
    fn different_leaf_different_nullifier() {
        let nk = [0u8; 32];
        let n1 = derive(&nk, &[1u8; 32]);
        let n2 = derive(&nk, &[2u8; 32]);
        assert_ne!(n1, n2);
    }
}
