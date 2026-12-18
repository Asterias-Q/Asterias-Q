// Append-only binary Merkle tree using Poseidon2BabyBear<16> as the combine
// function.  This keeps the external Merkle root STARK-provable: the same
// Poseidon2 permutation used here can be verified in-circuit without
// SHAKE256 gadgets.
//
// SHAKE256 boundary: note commitments (leaves) are still SHAKE256 hashes
// (64 bytes) produced by `crypto::commitment`. They are compressed to 32-byte
// Poseidon2 leaf hashes by `commitment_to_leaf` before insertion.
//
// Node hash size: 8 BabyBear elements = 32 bytes (little-endian u32 each).

use std::collections::HashMap;

use p3_baby_bear::{BabyBear, Poseidon2BabyBear, default_babybear_poseidon2_16};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::{PseudoCompressionFunction, TruncatedPermutation};

pub const DEPTH:    usize = 32;
pub const NODE_LEN: usize = 32; // 8 × u32le = 32 bytes
pub type  NodeHash        = [u8; NODE_LEN];

type Perm     = Poseidon2BabyBear<16>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;

// ── byte / field-element conversion ─────────────────────────────────────────

pub(crate) fn bytes_to_elems(b: &[u8; 32]) -> [BabyBear; 8] {
    core::array::from_fn(|i| {
        let chunk: [u8; 4] = b[4 * i..4 * i + 4].try_into().unwrap();
        // from_u64 reduces mod BabyBear::ORDER, so arbitrary bytes are safe.
        BabyBear::from_u64(u32::from_le_bytes(chunk) as u64)
    })
}

fn elems_to_bytes(elems: [BabyBear; 8]) -> NodeHash {
    let mut out = [0u8; 32];
    for (i, e) in elems.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    out
}

// ── Standalone commitment-to-leaf conversion ──────────────────────────────────

/// Convert a 64-byte SHAKE256 note commitment to a 32-byte Poseidon2 leaf hash.
///
/// Splits the commitment into two 32-byte halves and compresses them with
/// Poseidon2.  This is the same operation performed by `MerkleTree::insert`
/// internally and is exposed here for callers (e.g. nullifier derivation, proof
/// generation) that need the leaf hash without constructing a full tree.
pub fn commitment_to_leaf(c: &[u8; 64]) -> NodeHash {
    let perm     = default_babybear_poseidon2_16();
    let compress = TruncatedPermutation::new(perm);
    let left:  NodeHash = c[..32].try_into().unwrap();
    let right: NodeHash = c[32..].try_into().unwrap();
    combine(&compress, &left, &right)
}

/// Compute the new value-binding leaf for a note.
///
/// leaf = Poseidon2_16([v0, v1, v2, v3, 0,0,0,0, cmt_e[0..8]])[0..8]
///
/// where the 64-bit value is split into four 16-bit limbs:
///   v0 = bits  0-15, v1 = bits 16-31, v2 = bits 32-47, v3 = bits 48-63
///   cmt_e = first 8 BabyBear elements of commitment[0..32]
///
/// 16-bit limbs are always < BabyBear's prime (≈2^30.9), so no field reduction
/// occurs and the mapping value → (v0,v1,v2,v3) is injective over u64.
pub fn note_value_leaf(value: u64, commitment: &[u8; 64]) -> NodeHash {
    use p3_symmetric::Permutation;
    let perm = default_babybear_poseidon2_16();
    let cmt_half: [u8; 32] = commitment[..32].try_into().unwrap();
    let cmt_e = bytes_to_elems(&cmt_half);
    let v0 = BabyBear::from_u64( value        & 0xFFFF);
    let v1 = BabyBear::from_u64((value >> 16) & 0xFFFF);
    let v2 = BabyBear::from_u64((value >> 32) & 0xFFFF);
    let v3 = BabyBear::from_u64((value >> 48) & 0xFFFF);
    let mut state = [BabyBear::ZERO; 16];
    state[0] = v0;
    state[1] = v1;
    state[2] = v2;
    state[3] = v3;
    // state[4..8] = ZERO
    state[8..16].copy_from_slice(&cmt_e);
    perm.permute_mut(&mut state);
    elems_to_bytes(state[..8].try_into().unwrap())
}

// ── hash combine / empty precomputation ─────────────────────────────────────

fn combine(compress: &Compress, left: &NodeHash, right: &NodeHash) -> NodeHash {
    let l = bytes_to_elems(left);
    let r = bytes_to_elems(right);
    elems_to_bytes(compress.compress([l, r]))
}

fn precompute_empty(compress: &Compress, depth: usize) -> Vec<NodeHash> {
    let mut empty = vec![[0u8; NODE_LEN]; depth + 1];
    // empty[0] = H(zero, zero) — the canonical empty leaf
    empty[0] = combine(compress, &[0u8; NODE_LEN], &[0u8; NODE_LEN]);
    for i in 1..=depth {
        empty[i] = combine(compress, &empty[i - 1], &empty[i - 1]);
    }
    empty
}

// ── MerkleTree ───────────────────────────────────────────────────────────────

/// Append-only incremental binary Merkle tree over note commitments.
/// Internal nodes and leaves use Poseidon2BabyBear<16> (STARK-provable).
pub struct MerkleTree {
    nodes:         HashMap<(usize, u64), NodeHash>,
    pub next_leaf: u64,
    empty:         Vec<NodeHash>,
    compress:      Compress,
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree {
    pub fn new() -> Self {
        let perm     = default_babybear_poseidon2_16();
        let compress = TruncatedPermutation::new(perm);
        let empty    = precompute_empty(&compress, DEPTH);
        Self { nodes: HashMap::new(), next_leaf: 0, empty, compress }
    }

    pub fn root(&self) -> NodeHash {
        self.get(DEPTH, 0)
    }

    /// Convert a 64-byte SHAKE256 note commitment to a 32-byte Poseidon2 leaf hash.
    /// Split the commitment into two 32-byte halves and compress.
    pub fn commitment_to_leaf(&self, c: &[u8; 64]) -> NodeHash {
        let left:  [u8; 32] = c[..32].try_into().unwrap();
        let right: [u8; 32] = c[32..].try_into().unwrap();
        combine(&self.compress, &left, &right)
    }

    /// Insert a 64-byte SHAKE256 note commitment; returns its leaf index.
    /// The commitment is first compressed to a 32-byte Poseidon2 leaf hash.
    pub fn insert(&mut self, commitment: &[u8; 64]) -> u64 {
        let leaf = self.commitment_to_leaf(commitment);
        self.insert_leaf(&leaf)
    }

    /// Insert a note by value + commitment using the value-binding leaf formula.
    /// Returns the leaf index.
    pub fn insert_note(&mut self, value: u64, commitment: &[u8; 64]) -> u64 {
        let leaf = note_value_leaf(value, commitment);
        self.insert_leaf(&leaf)
    }

    /// Insert a pre-computed 32-byte leaf hash directly (used by the proofs module).
    pub fn insert_leaf(&mut self, leaf: &NodeHash) -> u64 {
        let idx = self.next_leaf;
        self.next_leaf += 1;
        self.nodes.insert((0, idx), *leaf);
        let mut i = idx;
        for level in 1..=DEPTH {
            i /= 2;
            let left  = self.get(level - 1, i * 2);
            let right = self.get(level - 1, i * 2 + 1);
            self.nodes.insert((level, i), combine(&self.compress, &left, &right));
        }
        idx
    }

    /// Return all level-0 node hashes (Poseidon2 leaf hashes) in insertion order.
    /// These can be used to rebuild the tree via repeated `insert_leaf` calls.
    pub fn leaf_hashes(&self) -> Vec<NodeHash> {
        (0..self.next_leaf).map(|i| self.get(0, i)).collect()
    }

    /// Generate a Merkle proof for the leaf at `leaf_index`.
    pub fn prove(&self, leaf_index: u64) -> Option<MerkleProof> {
        if leaf_index >= self.next_leaf {
            return None;
        }
        let leaf     = self.get(0, leaf_index);
        let mut siblings = Vec::with_capacity(DEPTH);
        let mut i    = leaf_index;
        for level in 0..DEPTH {
            let sib = if i % 2 == 0 { i + 1 } else { i - 1 };
            siblings.push(self.get(level, sib));
            i /= 2;
        }
        Some(MerkleProof { leaf_index, leaf, siblings, compress: self.compress.clone() })
    }

    fn get(&self, level: usize, index: u64) -> NodeHash {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or(self.empty[level])
    }
}

// ── MerkleProof ──────────────────────────────────────────────────────────────

/// Authentication path proving a leaf is in the tree at a given root.
#[derive(Clone)]
pub struct MerkleProof {
    pub leaf_index: u64,
    /// 32-byte Poseidon2 leaf hash (not the original 64-byte SHAKE256 commitment).
    pub leaf:       NodeHash,
    /// siblings[i] is the sibling node at tree level i (0 = leaf level).
    pub siblings:   Vec<NodeHash>,
    // carried so root()/verify() need no external state
    compress:       Compress,
}

impl MerkleProof {
    /// Reconstruct a proof from its serializable components.
    ///
    /// Uses the default Poseidon2BabyBear-16 compress function; the proof is
    /// immediately usable for `root()` and `verify()`.
    pub fn from_parts(leaf_index: u64, leaf: NodeHash, siblings: Vec<NodeHash>) -> Self {
        let perm     = default_babybear_poseidon2_16();
        let compress = TruncatedPermutation::new(perm);
        Self { leaf_index, leaf, siblings, compress }
    }

    /// Recomputes the root by walking from leaf to root.
    pub fn root(&self) -> NodeHash {
        let mut current = self.leaf;
        let mut i       = self.leaf_index;
        for sib in &self.siblings {
            current = if i % 2 == 0 {
                combine(&self.compress, &current, sib)
            } else {
                combine(&self.compress, sib, &current)
            };
            i /= 2;
        }
        current
    }

    pub fn verify(&self, root: &NodeHash) -> bool {
        &self.root() == root
    }
}

// ── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // A "leaf" here is a 64-byte SHAKE256 commitment placeholder.
    fn commitment(v: u8) -> [u8; 64] {
        [v; 64]
    }

    #[test]
    fn empty_tree_root_is_deterministic() {
        let t1 = MerkleTree::new();
        let t2 = MerkleTree::new();
        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn empty_root_differs_across_depths() {
        let perm     = default_babybear_poseidon2_16();
        let compress = TruncatedPermutation::new(perm);
        let empty    = precompute_empty(&compress, DEPTH);
        assert_ne!(empty[0], empty[1]);
        assert_ne!(empty[1], empty[2]);
    }

    #[test]
    fn insert_changes_root() {
        let mut t  = MerkleTree::new();
        let r0     = t.root();
        t.insert(&commitment(0xAA));
        assert_ne!(t.root(), r0);
    }

    #[test]
    fn proof_verifies() {
        let mut t = MerkleTree::new();
        t.insert(&commitment(0x01));
        t.insert(&commitment(0x02));
        t.insert(&commitment(0x03));
        let root = t.root();
        for idx in 0..3 {
            let proof = t.prove(idx).unwrap();
            assert!(proof.verify(&root), "proof failed for leaf {idx}");
        }
    }

    #[test]
    fn tampered_leaf_fails_verification() {
        let mut t = MerkleTree::new();
        t.insert(&commitment(0x01));
        let root      = t.root();
        let mut proof = t.prove(0).unwrap();
        proof.leaf[0] ^= 0xFF;
        assert!(!proof.verify(&root));
    }

    #[test]
    fn wrong_root_fails_verification() {
        let mut t = MerkleTree::new();
        t.insert(&commitment(0x01));
        let proof    = t.prove(0).unwrap();
        let bad_root = [0u8; NODE_LEN];
        assert!(!proof.verify(&bad_root));
    }

    #[test]
    fn proof_out_of_bounds_returns_none() {
        let t = MerkleTree::new();
        assert!(t.prove(0).is_none());
    }

    #[test]
    fn many_inserts_all_proofs_valid() {
        let mut t = MerkleTree::new();
        for i in 0u8..16 {
            t.insert(&commitment(i));
        }
        let root = t.root();
        for idx in 0..16 {
            assert!(t.prove(idx).unwrap().verify(&root));
        }
    }

    #[test]
    fn commitment_to_leaf_is_deterministic() {
        let t  = MerkleTree::new();
        let c  = commitment(0x42);
        assert_eq!(t.commitment_to_leaf(&c), t.commitment_to_leaf(&c));
    }

    #[test]
    fn different_commitments_different_leaves() {
        let t = MerkleTree::new();
        assert_ne!(t.commitment_to_leaf(&commitment(0x01)),
                   t.commitment_to_leaf(&commitment(0x02)));
    }
}
