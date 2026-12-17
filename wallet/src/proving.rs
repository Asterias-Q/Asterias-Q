// Transaction proof generation.
//
// Wires the three Asterias-Q AIRs (membership, ownership, conservation) into a
// single call that takes the wallet's private data and returns a bundle of STARK
// proofs that can be attached to a `Transaction`.
//
// ── What each sub-proof proves ────────────────────────────────────────────────
//   membership  — each input note's leaf is on the authenticated path to `root`
//   ownership   — the wallet knows the spend_key s.t. owner_commitment = H(sk, rho)
//   conservation — Σ(input values) − Σ(output values) == fee
//
// ── Caller responsibilities ───────────────────────────────────────────────────
//   • `SpendInfo.merkle_proof` must have been generated from the same `root`
//     the transaction will reference (call `tree.prove(leaf_index)`).
//   • `SpendInfo.note.rho` must equal the rho used to derive `owner_commitment`
//     (i.e. what was passed to `ledger::note::owner_commitment`).
//   • `input_values[i] == inputs[i].note.value` — the caller owns both.
//
// ── Direction bits ────────────────────────────────────────────────────────────
// `MerkleProof.leaf_index` encodes the direction at level l:
//   dir[l] = (leaf_index >> l) & 1 == 1   (true = current is right child)
// This matches `ledger::tree::MerkleProof::root()` and the membership AIR.

use serde::{Deserialize, Serialize};

use asterias_ledger::note::{self as ledger_note, Note};
use asterias_ledger::transaction::{EncryptedNote, Transaction};
use asterias_ledger::tree::MerkleProof;
use asterias_crypto::nullifier as crypto_nullifier;
use asterias_proofs::{
    AsteriasProof, VerificationError,
    membership::{MembershipWitness, prove_membership, verify_membership},
    nullifier::{prove_nullifier, verify_nullifier},
    ownership::{prove_ownership, verify_ownership, verify_ownership_public},
    batch_membership::{prove_batch_membership, verify_batch_membership},
    batch_ownership::{
        prove_batch_ownership, verify_batch_ownership, verify_batch_ownership_public,
    },
    conservation::{prove_conservation, verify_conservation},
};

/// Error returned by [`verify_transaction`].
#[derive(Debug, thiserror::Error)]
pub enum TransactionVerifyError {
    #[error("expected {expected} membership proofs, got {got}")]
    MembershipCount { expected: usize, got: usize },
    #[error("expected {expected} ownership proofs, got {got}")]
    OwnershipCount { expected: usize, got: usize },
    #[error("expected {expected} nullifier proofs, got {got}")]
    NullifierCount { expected: usize, got: usize },
    #[error("expected {expected} owner-commitment entries, got {got}")]
    OwnershipDataCount { expected: usize, got: usize },
    #[error("membership proof {index} invalid: {inner:?}")]
    Membership { index: usize, inner: VerificationError },
    #[error("ownership proof {index} invalid: {inner:?}")]
    Ownership { index: usize, inner: VerificationError },
    #[error("nullifier proof {index} invalid: {inner:?}")]
    Nullifier { index: usize, inner: VerificationError },
    #[error("ownership proof {index} invalid (public verify): {inner:?}")]
    OwnershipPublic { index: usize, inner: VerificationError },
    #[error("conservation proof invalid: {inner:?}")]
    Conservation { inner: VerificationError },
}

/// Private data the wallet holds for a note it intends to spend.
#[derive(Clone)]
pub struct SpendInfo {
    /// The input note being spent.
    pub note:          Note,
    /// The spend key (private; proves ownership of `note.owner_commitment`).
    pub spend_key:     [u8; 32],
    /// The nullifier key (private; derives the note's nullifier for the ledger).
    pub nullifier_key: [u8; 32],
    /// Merkle authentication path for `note`'s leaf.
    pub merkle_proof:  MerkleProof,
}

/// Bundle of STARK proofs for one transaction.
///
/// For k=2 batch transactions, `membership_proofs` and `ownership_proofs`
/// contain one entry each (the batched proof); `nullifier_proofs` always
/// contains one entry per input regardless of batching.
///
/// `input_leaf_hashes[i]` is the Merkle leaf hash for input `i`.  It links
/// the membership proof (which uses the leaf as a public value) to the
/// nullifier proof (which proves `Poseidon2(nk || leaf) == nullifier`).
/// These values are public in the AIR but are stored here for the chain
/// verifier, which does not have access to the wallet's private data.
#[derive(Serialize, Deserialize)]
pub struct TransactionProof {
    /// One membership proof per input note (or one batch proof for k=2).
    pub membership_proofs:    Vec<AsteriasProof>,
    /// One ownership proof per input note (or one batch proof for k=2).
    pub ownership_proofs:     Vec<AsteriasProof>,
    /// Depth of the Merkle tree used for all membership proofs in this bundle.
    /// All inputs must reference the same tree snapshot, so depth is uniform.
    pub membership_tree_depth: usize,
    /// One nullifier proof per input note (never batched).
    pub nullifier_proofs:      Vec<AsteriasProof>,
    /// Merkle leaf hash for each input note, in input order.
    pub input_leaf_hashes:     Vec<[u8; 32]>,
    /// Owner commitment (`Poseidon2(sk || rho)[0..8]`) for each input, in input order.
    /// Public in the ownership AIR; stored here so the chain verifier can call
    /// `verify_ownership_public` without the private spend key.
    pub input_owner_commitments: Vec<[u8; 32]>,
    /// `rho` randomness for each input note, in input order.
    /// Public in the ownership AIR (second half of the Poseidon2 input).
    pub input_rhos:            Vec<[u8; 32]>,
    /// Single conservation proof for the whole transaction.
    pub conservation_proof: AsteriasProof,
}

/// Error returned when decoding a [`TransactionProof`] from bytes fails.
#[derive(Debug, thiserror::Error)]
#[error("proof decode error: {0}")]
pub struct ProofDecodeError(#[from] postcard::Error);

impl TransactionProof {
    /// Encode to compact binary bytes (postcard format).
    ///
    /// The result can be stored in `Transaction.proof` and transmitted over
    /// the network.  Use [`TransactionProof::decode`] to reconstruct.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("TransactionProof serialization")
    }

    /// Decode from bytes previously produced by [`TransactionProof::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofDecodeError> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

/// Prove a transaction.
///
/// `inputs` is the list of notes being spent (with spend keys and Merkle paths).
/// `output_values` are the values of the new output notes.
/// `fee` is the miner fee; must equal Σ(inputs) − Σ(outputs).
///
/// Each proof is generated with the BabyBear-based Asterias STARK config.
/// Panics if any witness is invalid (indicates a wallet bug, not a user error).
///
/// When `inputs.len() == 2`, the prover automatically uses `BatchMembershipAir`
/// and `BatchOwnershipAir`, yielding one proof each (instead of two) and saving
/// roughly 50% of the FRI commitment overhead.  `membership_proofs.len()` and
/// `ownership_proofs.len()` will both be 1 in this case.  For any other input
/// count, one proof per input is generated as normal.
pub fn prove_transaction(
    inputs:        &[SpendInfo],
    output_values: &[u64],
    fee:           u64,
) -> TransactionProof {
    let input_values: Vec<u64> = inputs.iter().map(|s| s.note.value).collect();

    let membership_proofs;
    let ownership_proofs;
    let membership_tree_depth;

    if inputs.len() == 2 {
        // ── Batched path: k=2 ────────────────────────────────────────────────
        let s0 = &inputs[0];
        let s1 = &inputs[1];

        let depth = s0.merkle_proof.siblings.len();
        membership_tree_depth = depth;
        let w0 = MembershipWitness {
            leaf:     s0.merkle_proof.leaf,
            siblings: s0.merkle_proof.siblings.clone(),
            dirs:     (0..depth).map(|l| (s0.merkle_proof.leaf_index >> l) & 1 == 1).collect(),
        };
        let w1 = MembershipWitness {
            leaf:     s1.merkle_proof.leaf,
            siblings: s1.merkle_proof.siblings.clone(),
            dirs:     (0..depth).map(|l| (s1.merkle_proof.leaf_index >> l) & 1 == 1).collect(),
        };
        // Both proofs were generated from the same tree snapshot → same root.
        let root = s0.merkle_proof.root();
        membership_proofs = vec![prove_batch_membership(&w0, &w1, &root)];
        ownership_proofs  = vec![prove_batch_ownership(
            &s0.spend_key, &s0.note.rho,
            &s1.spend_key, &s1.note.rho,
        )];
    } else {
        // ── Per-input path ────────────────────────────────────────────────────
        let mut mem_v = Vec::with_capacity(inputs.len());
        let mut own_v = Vec::with_capacity(inputs.len());

        membership_tree_depth = inputs[0].merkle_proof.siblings.len();
        for spend in inputs {
            let leaf_index = spend.merkle_proof.leaf_index;
            let depth      = spend.merkle_proof.siblings.len();
            let witness = MembershipWitness {
                leaf:     spend.merkle_proof.leaf,
                siblings: spend.merkle_proof.siblings.clone(),
                dirs:     (0..depth).map(|l| (leaf_index >> l) & 1 == 1).collect(),
            };
            let root = spend.merkle_proof.root();
            mem_v.push(prove_membership(witness, &root));

            let (ownership_proof, _) = prove_ownership(&spend.spend_key, &spend.note.rho);
            own_v.push(ownership_proof);
        }

        membership_proofs = mem_v;
        ownership_proofs  = own_v;
    }

    // ── Nullifier proofs (always one per input) ───────────────────────────────
    let nullifier_proofs: Vec<AsteriasProof> = inputs
        .iter()
        .map(|s| prove_nullifier(&s.nullifier_key, &s.merkle_proof.leaf))
        .collect();
    let input_leaf_hashes: Vec<[u8; 32]> = inputs
        .iter()
        .map(|s| s.merkle_proof.leaf)
        .collect();

    // ── Ownership public data ─────────────────────────────────────────────────
    // owner_commitment and rho are both public values in the ownership AIR.
    // The chain verifier needs them to call verify_ownership_public without sk.
    let input_owner_commitments: Vec<[u8; 32]> = inputs
        .iter()
        .map(|s| ledger_note::owner_commitment(&s.spend_key, &s.note.rho))
        .collect();
    let input_rhos: Vec<[u8; 32]> = inputs
        .iter()
        .map(|s| s.note.rho)
        .collect();

    // ── Conservation proof ────────────────────────────────────────────────────
    let conservation_proof = prove_conservation(&input_values, output_values, fee);

    TransactionProof {
        membership_proofs,
        ownership_proofs,
        membership_tree_depth,
        nullifier_proofs,
        input_leaf_hashes,
        input_owner_commitments,
        input_rhos,
        conservation_proof,
    }
}

/// Verify all proofs in a [`TransactionProof`] bundle against the given inputs.
///
/// Automatically dispatches to batch verifiers when the bundle was produced for
/// k=2 inputs (`membership_proofs.len() == 1` with two inputs).  For all other
/// counts, verifies per-input as before.
pub fn verify_transaction(
    inputs: &[SpendInfo],
    fee:    u64,
    bundle: &TransactionProof,
) -> Result<(), TransactionVerifyError> {
    let n = inputs.len();
    let m = bundle.membership_proofs.len();

    if n == 2 && m == 1 {
        // ── Batch verify path ─────────────────────────────────────────────────
        if bundle.ownership_proofs.len() != 1 {
            return Err(TransactionVerifyError::OwnershipCount {
                expected: 1,
                got:      bundle.ownership_proofs.len(),
            });
        }

        let s0 = &inputs[0];
        let s1 = &inputs[1];
        let root  = s0.merkle_proof.root();
        let depth = s0.merkle_proof.siblings.len();

        verify_batch_membership(
            &bundle.membership_proofs[0],
            &root,
            &s0.merkle_proof.leaf,
            &s1.merkle_proof.leaf,
            depth,
        ).map_err(|inner| TransactionVerifyError::Membership { index: 0, inner })?;

        verify_batch_ownership(
            &bundle.ownership_proofs[0],
            &s0.spend_key, &s0.note.rho,
            &s1.spend_key, &s1.note.rho,
        ).map_err(|inner| TransactionVerifyError::Ownership { index: 0, inner })?;

    } else {
        // ── Per-input verify path ─────────────────────────────────────────────
        if m != n {
            return Err(TransactionVerifyError::MembershipCount {
                expected: n,
                got:      m,
            });
        }
        if bundle.ownership_proofs.len() != n {
            return Err(TransactionVerifyError::OwnershipCount {
                expected: n,
                got:      bundle.ownership_proofs.len(),
            });
        }

        for (i, spend) in inputs.iter().enumerate() {
            let depth = spend.merkle_proof.siblings.len();
            let root  = spend.merkle_proof.root();
            let leaf  = spend.merkle_proof.leaf;

            verify_membership(&bundle.membership_proofs[i], &leaf, &root, depth)
                .map_err(|inner| TransactionVerifyError::Membership { index: i, inner })?;

            verify_ownership(&bundle.ownership_proofs[i], &spend.spend_key, &spend.note.rho)
                .map_err(|inner| TransactionVerifyError::Ownership { index: i, inner })?;
        }
    }

    // ── Nullifier proofs (always one per input) ───────────────────────────────
    if bundle.nullifier_proofs.len() != n {
        return Err(TransactionVerifyError::NullifierCount {
            expected: n,
            got:      bundle.nullifier_proofs.len(),
        });
    }
    for (i, spend) in inputs.iter().enumerate() {
        // Use the leaf hash stored in the bundle (what the chain verifier will
        // also use) rather than re-reading from the merkle_proof directly.
        let leaf     = bundle.input_leaf_hashes[i];
        let nf_bytes = crypto_nullifier::derive(&spend.nullifier_key, &leaf).0;
        verify_nullifier(&bundle.nullifier_proofs[i], &nf_bytes, &leaf)
            .map_err(|inner| TransactionVerifyError::Nullifier { index: i, inner })?;
    }

    // ── Ownership proofs (verify against bundle's public oc + rho) ───────────
    if bundle.input_owner_commitments.len() != n || bundle.input_rhos.len() != n {
        return Err(TransactionVerifyError::OwnershipDataCount {
            expected: n,
            got: bundle.input_owner_commitments.len().min(bundle.input_rhos.len()),
        });
    }
    if n == 2 && m == 1 {
        verify_batch_ownership_public(
            &bundle.ownership_proofs[0],
            &bundle.input_owner_commitments[0], &bundle.input_rhos[0],
            &bundle.input_owner_commitments[1], &bundle.input_rhos[1],
        ).map_err(|inner| TransactionVerifyError::OwnershipPublic { index: 0, inner })?;
    } else {
        for i in 0..n {
            verify_ownership_public(
                &bundle.ownership_proofs[i],
                &bundle.input_owner_commitments[i],
                &bundle.input_rhos[i],
            ).map_err(|inner| TransactionVerifyError::OwnershipPublic { index: i, inner })?;
        }
    }

    verify_conservation(&bundle.conservation_proof, fee)
        .map_err(|inner| TransactionVerifyError::Conservation { inner })?;

    Ok(())
}

/// Assemble a [`Transaction`] from all the wallet-side data.
///
/// This is the final step after `prove_transaction`: it encodes the proof
/// bundle and stores it in `Transaction.proof` so the full transaction can be
/// broadcast to the network.
///
/// `accepted_root` must be the Merkle root that was current when the
/// `SpendInfo.merkle_proof` values were created.
pub fn build_transaction(
    inputs:            &[SpendInfo],
    output_commitments: Vec<[u8; 64]>,
    encrypted_notes:   Vec<EncryptedNote>,
    bundle:            TransactionProof,
    fee:               u64,
) -> Transaction {
    // The root is the same for all inputs (checked by the membership proofs).
    let accepted_root = inputs[0].merkle_proof.root();

    let nullifiers: Vec<[u8; 32]> = inputs
        .iter()
        .map(|s| {
            // nullifier derives from (nk, leaf_hash) — leaf_hash is in merkle_proof.leaf
            asterias_crypto::nullifier::derive(&s.nullifier_key, &s.merkle_proof.leaf).0
        })
        .collect();

    Transaction::new(
        accepted_root,
        nullifiers,
        output_commitments,
        encrypted_notes,
        bundle.encode(),
        fee,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_ledger::{
        note::{self, Note},
        tree::MerkleTree,
    };

    fn make_spend(spend_key: [u8; 32], rho: [u8; 32], value: u64, rand: [u8; 32])
        -> (Note, SpendInfo, MerkleTree)
    {
        let nk     = [spend_key[0] ^ 0xFF; 32]; // deterministic nullifier key from spend key
        let owner  = note::owner_commitment(&spend_key, &rho);
        let note   = Note::new(value, owner, rho, rand);
        let mut tree = MerkleTree::new();
        let idx    = tree.insert(&note.commitment().0);
        let mp     = tree.prove(idx).unwrap();
        let info   = SpendInfo { note: note.clone(), spend_key, nullifier_key: nk, merkle_proof: mp };
        (note, info, tree)
    }

    #[test]
    fn prove_single_input_output() {
        let (_, info, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let txp = prove_transaction(&[info], &[999], 1);
        assert_eq!(txp.membership_proofs.len(), 1);
        assert_eq!(txp.ownership_proofs.len(), 1);
    }

    #[test]
    fn prove_two_inputs_two_outputs() {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];
        let note_a = Note::new(600, note::owner_commitment(&sk_a, &rho_a), rho_a, [0u8; 32]);
        let note_b = Note::new(400, note::owner_commitment(&sk_b, &rho_b), rho_b, [1u8; 32]);
        let nk_a = [0xA0u8; 32]; let nk_b = [0xB0u8; 32];

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert(&note_a.commitment().0);
        let idx_b = tree.insert(&note_b.commitment().0);
        let mp_a = tree.prove(idx_a).unwrap();
        let mp_b = tree.prove(idx_b).unwrap();

        let inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, nullifier_key: nk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, nullifier_key: nk_b, merkle_proof: mp_b },
        ];
        // 600 + 400 − 500 − 450 = 50 fee
        let txp = prove_transaction(&inputs, &[500, 450], 50);
        // k=2 uses batch proofs: one batch membership + one batch ownership.
        assert_eq!(txp.membership_proofs.len(), 1);
        assert_eq!(txp.ownership_proofs.len(), 1);
    }

    #[test]
    fn verify_single_input_output() {
        let (_, info,  _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let (_, info2, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let bundle = prove_transaction(&[info], &[999], 1);
        verify_transaction(&[info2], 1, &bundle).expect("verification should pass");
    }

    #[test]
    fn encode_decode_roundtrip() {
        let (_, info, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let (_, info2, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);

        let bundle = prove_transaction(&[info], &[999], 1);

        let bytes = bundle.encode();
        assert!(!bytes.is_empty());

        let decoded = TransactionProof::decode(&bytes).expect("decode should succeed");
        verify_transaction(&[info2], 1, &decoded).expect("decoded proof should verify");
    }

    // Build two SpendInfos from the same tree so both proofs share a root.
    fn two_spends_shared_tree() -> ([SpendInfo; 2], [SpendInfo; 2]) {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];
        let nk_a = [0xA0u8; 32]; let nk_b = [0xB0u8; 32];

        let note_a = Note::new(600, note::owner_commitment(&sk_a, &rho_a), rho_a, [0u8; 32]);
        let note_b = Note::new(400, note::owner_commitment(&sk_b, &rho_b), rho_b, [1u8; 32]);

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert(&note_a.commitment().0);
        let idx_b = tree.insert(&note_b.commitment().0);
        let mp_a  = tree.prove(idx_a).unwrap();
        let mp_b  = tree.prove(idx_b).unwrap();

        let prove_inputs = [
            SpendInfo { note: note_a.clone(), spend_key: sk_a, nullifier_key: nk_a, merkle_proof: mp_a.clone() },
            SpendInfo { note: note_b.clone(), spend_key: sk_b, nullifier_key: nk_b, merkle_proof: mp_b.clone() },
        ];
        let verify_inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, nullifier_key: nk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, nullifier_key: nk_b, merkle_proof: mp_b },
        ];
        (prove_inputs, verify_inputs)
    }

    #[test]
    fn batch_two_inputs_verify_roundtrip() {
        let (pi, vi) = two_spends_shared_tree();
        let bundle = prove_transaction(&pi, &[500, 450], 50);
        assert_eq!(bundle.membership_proofs.len(), 1, "k=2 should produce 1 batch membership");
        assert_eq!(bundle.ownership_proofs.len(), 1, "k=2 should produce 1 batch ownership");
        verify_transaction(&vi, 50, &bundle).expect("batch k=2 verify should pass");
    }

    #[test]
    fn batch_two_inputs_encode_decode_verify() {
        let (pi, vi) = two_spends_shared_tree();
        let bundle = prove_transaction(&pi, &[500, 450], 50);
        let bytes  = bundle.encode();
        let decoded = TransactionProof::decode(&bytes).expect("decode");
        verify_transaction(&vi, 50, &decoded).expect("decoded batch proof should verify");
    }

    // A k=2 batched transaction must be smaller than two separate k=1 transactions.
    #[test]
    fn batch_tx_proof_smaller_than_two_singles() {
        let (pi, _) = two_spends_shared_tree();
        let (_, s0, _) = make_spend(pi[0].spend_key, pi[0].note.rho, pi[0].note.value, [0u8; 32]);
        let (_, s1, _) = make_spend(pi[1].spend_key, pi[1].note.rho, pi[1].note.value, [1u8; 32]);

        let batch_len = prove_transaction(&pi, &[500, 450], 50).encode().len();
        // Two separate single-input transactions (self-balancing, 1 coin fee each).
        let single0_len = prove_transaction(&[s0], &[599], 1).encode().len();
        let single1_len = prove_transaction(&[s1], &[399], 1).encode().len();

        println!(
            "2 × single tx proofs = {} bytes,  1 × batch tx proof = {} bytes  ({:.0}%)",
            single0_len + single1_len, batch_len,
            100.0 * batch_len as f64 / (single0_len + single1_len) as f64,
        );
        assert!(
            batch_len < single0_len + single1_len,
            "batch tx proof ({} bytes) should be < two singles ({} bytes)",
            batch_len, single0_len + single1_len,
        );
    }
}
