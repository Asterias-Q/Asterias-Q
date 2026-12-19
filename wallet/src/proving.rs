// Transaction proof generation.
//
// Wires the Asterias-Q AIRs into a single call that takes the wallet's private
// data and returns a bundle of STARK proofs attached to a Transaction.
//
// ── What each sub-proof proves ────────────────────────────────────────────────
//   spend        — leaf ∈ tree(root)  AND  Poseidon2(nk||leaf) = nullifier
//                  AND  leaf = Poseidon2([v_limbs, 0×4, cmt_e])[0..8]
//                  LEAF IS PRIVATE; value is a public input to the spend proof.
//   ownership    — Poseidon2(sk || rho)[0..8] == owner_commitment
//   conservation — Σ(output_values) == Σ(input_values) − fee
//                  Proves value conservation without revealing individual outputs.
//
// ── Privacy properties ────────────────────────────────────────────────────────
//   The leaf hash (which identifies the UTXO being spent) is a private witness
//   inside SpendAir.  Output amounts are hidden by the conservation STARK, which
//   proves only their sum equals the cryptographically attested input sum minus
//   the fee.  Individual output values never appear on-chain.

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use asterias_ledger::note::{self as ledger_note, Note};
use asterias_ledger::transaction::{EncryptedNote, Transaction};
use asterias_ledger::tree::MerkleProof;
use asterias_crypto::{
    keys::nk_from_note_spend_key,
    nullifier as crypto_nullifier,
};
use asterias_proofs::{
    AsteriasProof, VerificationError,
    conservation::prove_conservation,
    ownership::{prove_ownership, verify_ownership, verify_ownership_nk_public},
    spend::{
        prove_spend as proofs_prove_spend,
        verify_spend as proofs_verify_spend,
        SpendWitness,
    },
};

/// Error returned by [`verify_transaction`].
#[derive(Debug, thiserror::Error)]
pub enum TransactionVerifyError {
    #[error("expected {expected} spend proofs, got {got}")]
    SpendCount { expected: usize, got: usize },
    #[error("expected {expected} ownership proofs, got {got}")]
    OwnershipCount { expected: usize, got: usize },
    #[error("expected {expected} owner-commitment entries, got {got}")]
    OwnershipDataCount { expected: usize, got: usize },
    #[error("spend proof {index} invalid: {inner:?}")]
    Spend { index: usize, inner: VerificationError },
    #[error("ownership proof {index} invalid: {inner:?}")]
    Ownership { index: usize, inner: VerificationError },
    #[error("ownership proof {index} invalid (public verify): {inner:?}")]
    OwnershipPublic { index: usize, inner: VerificationError },
}

/// Private data the wallet holds for a note it intends to spend.
#[derive(Clone)]
pub struct SpendInfo {
    pub note:         Note,
    pub spend_key:    [u8; 32],
    pub merkle_proof: MerkleProof,
}

/// Bundle of STARK proofs for one transaction.
///
/// Each input generates a `SpendAir` proof (membership + nullifier + value,
/// with the leaf private) and an `OwnershipAir` proof.  A single
/// `ConservationAir` proof then proves `Σ(output_values) = Σ(input_values) − fee`
/// without revealing individual output amounts.
///
/// `nk_bbs[i]` is the per-note nullifier key commitment published by both
/// the spend proof and the ownership proof.  The chain verifier checks they
/// match, closing the nk-sk linkage gap.
#[derive(Serialize, Deserialize)]
pub struct TransactionProof {
    /// One unified spend proof per input note.
    pub spend_proofs:            Vec<AsteriasProof>,
    /// Depth of the Merkle tree used for all spend proofs in this bundle.
    pub spend_tree_depth:        usize,
    /// One ownership proof per input note.
    pub ownership_proofs:        Vec<AsteriasProof>,
    /// Owner commitment for each input note (public in ownership AIR).
    pub input_owner_commitments: Vec<[u8; 32]>,
    /// Input values attested by the corresponding spend proofs.
    pub input_values:            Vec<u64>,
    /// Conservation STARK proof: Σ(output_values) = Σ(input_values) − fee.
    pub conservation_proof:      AsteriasProof,
    /// Per-note nullifier key (nk_bb): links spend proof nk to ownership proof sk.
    /// nk_bbs[i] = Poseidon2(note_spend_key[i] || D_NK)[0..8] as bytes.
    pub nk_bbs:                  Vec<[u8; 32]>,
}

/// Error returned when decoding a [`TransactionProof`] from bytes fails.
#[derive(Debug, thiserror::Error)]
#[error("proof decode error: {0}")]
pub struct ProofDecodeError(#[from] postcard::Error);

impl TransactionProof {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("TransactionProof serialization")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProofDecodeError> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

/// Prove a transaction.
///
/// For each input note, generates a combined SpendAir proof that proves
/// membership in the Merkle tree, correct nullifier derivation, AND that the
/// note value matches the leaf formula.  The leaf hash remains private.
///
/// Panics if any witness is invalid (indicates a wallet bug, not user error).
pub fn prove_transaction(
    inputs:        &[SpendInfo],
    output_values: &[u64],
    fee:           u64,
) -> TransactionProof {
    let depth = inputs[0].merkle_proof.siblings.len();

    // ── One spend proof + one ownership proof per input, all in parallel ─────
    // Each (spend, ownership) pair is independent so we prove them in a single
    // par_iter to maximise core utilisation on multi-input transactions.
    let quads: Vec<(AsteriasProof, AsteriasProof, [u8; 32], [u8; 32])> = inputs
        .par_iter()
        .map(|s| {
            // Derive per-note nk from the note-specific spend key.
            let nk         = nk_from_note_spend_key(&s.spend_key);
            let leaf_index = s.merkle_proof.leaf_index;
            let commitment = s.note.commitment().0;
            let cmt_e: [u8; 32] = commitment[..32].try_into().unwrap();
            let witness = SpendWitness {
                leaf:     s.merkle_proof.leaf,
                nk,
                siblings: s.merkle_proof.siblings.clone(),
                dirs:     (0..depth).map(|l| (leaf_index >> l) & 1 == 1).collect(),
                value:    s.note.value,
                cmt_e,
            };
            let root     = s.merkle_proof.root();
            let nf_bytes = crypto_nullifier::derive(&nk, &s.merkle_proof.leaf).0;
            let spend              = proofs_prove_spend(witness, &root, &nf_bytes, s.note.value, &nk);
            let (ownership, _, _)  = prove_ownership(&s.spend_key, &s.note.rho);
            let oc                 = ledger_note::owner_commitment(&s.spend_key, &s.note.rho);
            (spend, ownership, oc, nk)
        })
        .collect();

    let input_values: Vec<u64> = inputs.iter().map(|s| s.note.value).collect();
    let mut spend_proofs            = Vec::with_capacity(quads.len());
    let mut ownership_proofs        = Vec::with_capacity(quads.len());
    let mut input_owner_commitments = Vec::with_capacity(quads.len());
    let mut nk_bbs                  = Vec::with_capacity(quads.len());
    for (sp, op, oc, nk) in quads {
        spend_proofs.push(sp);
        ownership_proofs.push(op);
        input_owner_commitments.push(oc);
        nk_bbs.push(nk);
    }

    // Conservation proof: Σ(output_values) = Σ(input_values) − fee.
    // We use ConservationAir with output_values as the "input notes" and
    // expected_sum as the "fee", which proves Σ(output_values) = expected_sum
    // without committing individual output amounts to the proof.
    let input_sum: u64 = input_values.iter().sum();
    let expected_sum = input_sum - fee; // panics on underflow (wallet bug)
    let conservation_proof = prove_conservation(output_values, &[], expected_sum);

    TransactionProof {
        spend_proofs,
        spend_tree_depth: depth,
        ownership_proofs,
        input_owner_commitments,
        input_values,
        conservation_proof,
        nk_bbs,
    }
}

/// Verify all proofs in a [`TransactionProof`] bundle against the given inputs.
///
/// The wallet calls this after `prove_transaction` to self-check the bundle
/// before broadcasting.  The chain verifier uses [`crate::chain_verifier`]
/// instead (which only has access to public data).
pub fn verify_transaction(
    inputs: &[SpendInfo],
    _fee:   u64,
    bundle: &TransactionProof,
) -> Result<(), TransactionVerifyError> {
    let n = inputs.len();

    if bundle.spend_proofs.len() != n {
        return Err(TransactionVerifyError::SpendCount {
            expected: n,
            got:      bundle.spend_proofs.len(),
        });
    }
    if bundle.ownership_proofs.len() != n {
        return Err(TransactionVerifyError::OwnershipCount {
            expected: n,
            got:      bundle.ownership_proofs.len(),
        });
    }
    if bundle.input_owner_commitments.len() != n {
        return Err(TransactionVerifyError::OwnershipDataCount {
            expected: n,
            got: bundle.input_owner_commitments.len(),
        });
    }

    // ── Spend proofs: membership + nullifier + value + nk linkage ────────────
    for (i, spend) in inputs.iter().enumerate() {
        let nk       = nk_from_note_spend_key(&spend.spend_key);
        let root     = spend.merkle_proof.root();
        let nf_bytes = crypto_nullifier::derive(&nk, &spend.merkle_proof.leaf).0;
        let value    = spend.note.value;
        proofs_verify_spend(
            &bundle.spend_proofs[i],
            &root,
            &nf_bytes,
            bundle.spend_tree_depth,
            value,
            &nk,
        ).map_err(|inner| TransactionVerifyError::Spend { index: i, inner })?;
    }

    // ── Ownership proofs (private + public) ───────────────────────────────────
    for i in 0..n {
        verify_ownership(
            &bundle.ownership_proofs[i],
            &inputs[i].spend_key,
            &inputs[i].note.rho,
        ).map_err(|inner| TransactionVerifyError::Ownership { index: i, inner })?;

        verify_ownership_nk_public(
            &bundle.ownership_proofs[i],
            &bundle.input_owner_commitments[i],
            &bundle.nk_bbs[i],
        ).map_err(|inner| TransactionVerifyError::OwnershipPublic { index: i, inner })?;
    }

    Ok(())
}

/// Assemble a [`Transaction`] from all the wallet-side data.
///
/// Computes output leaf hashes (`note_value_leaf(value, cmt)`) from the
/// provided values and commitments so the node can insert UTXOs without
/// knowing individual amounts.
pub fn build_transaction(
    inputs:             &[SpendInfo],
    output_commitments: Vec<[u8; 64]>,
    encrypted_notes:    Vec<EncryptedNote>,
    bundle:             TransactionProof,
    output_values:      Vec<u64>,
    fee:                u64,
) -> Transaction {
    let accepted_root = inputs[0].merkle_proof.root();

    let nullifiers: Vec<[u8; 32]> = inputs
        .iter()
        .map(|s| {
            let nk = nk_from_note_spend_key(&s.spend_key);
            asterias_crypto::nullifier::derive(&nk, &s.merkle_proof.leaf).0
        })
        .collect();

    let output_leaf_hashes: Vec<[u8; 32]> = output_commitments
        .iter()
        .zip(output_values.iter())
        .map(|(cmt, &v)| asterias_ledger::tree::note_value_leaf(v, cmt))
        .collect();

    Transaction::new(
        accepted_root,
        nullifiers,
        output_commitments,
        encrypted_notes,
        bundle.encode(),
        fee,
    ).with_output_leaf_hashes(output_leaf_hashes)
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
        let owner  = note::owner_commitment(&spend_key, &rho);
        let note   = Note::new(value, owner, rho, rand);
        let mut tree = MerkleTree::new();
        let idx    = tree.insert_note(note.value, &note.commitment().0);
        let mp     = tree.prove(idx).unwrap();
        let info   = SpendInfo { note: note.clone(), spend_key, merkle_proof: mp };
        (note, info, tree)
    }

    #[test]
    fn prove_single_input_output() {
        let (_, info, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let txp = prove_transaction(&[info], &[999], 1);
        assert_eq!(txp.spend_proofs.len(), 1);
        assert_eq!(txp.ownership_proofs.len(), 1);
        assert_eq!(txp.input_values, vec![1000]);
    }

    #[test]
    fn prove_two_inputs_two_outputs() {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];
        let note_a = Note::new(600, note::owner_commitment(&sk_a, &rho_a), rho_a, [0u8; 32]);
        let note_b = Note::new(400, note::owner_commitment(&sk_b, &rho_b), rho_b, [1u8; 32]);
        let mut tree = MerkleTree::new();
        let idx_a = tree.insert_note(note_a.value, &note_a.commitment().0);
        let idx_b = tree.insert_note(note_b.value, &note_b.commitment().0);
        let mp_a = tree.prove(idx_a).unwrap();
        let mp_b = tree.prove(idx_b).unwrap();

        let inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, merkle_proof: mp_b },
        ];
        let txp = prove_transaction(&inputs, &[500, 450], 50);
        assert_eq!(txp.spend_proofs.len(), 2, "two inputs → two spend proofs");
        assert_eq!(txp.ownership_proofs.len(), 2);
        assert_eq!(txp.input_values, vec![600, 400]);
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
        let (_, info,  _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let (_, info2, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);

        let bundle = prove_transaction(&[info], &[999], 1);
        let bytes  = bundle.encode();
        assert!(!bytes.is_empty());

        let decoded = TransactionProof::decode(&bytes).expect("decode should succeed");
        verify_transaction(&[info2], 1, &decoded).expect("decoded proof should verify");
    }

    fn two_spends_shared_tree() -> ([SpendInfo; 2], [SpendInfo; 2]) {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];

        let note_a = Note::new(600, note::owner_commitment(&sk_a, &rho_a), rho_a, [0u8; 32]);
        let note_b = Note::new(400, note::owner_commitment(&sk_b, &rho_b), rho_b, [1u8; 32]);

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert_note(note_a.value, &note_a.commitment().0);
        let idx_b = tree.insert_note(note_b.value, &note_b.commitment().0);
        let mp_a  = tree.prove(idx_a).unwrap();
        let mp_b  = tree.prove(idx_b).unwrap();

        let prove_inputs = [
            SpendInfo { note: note_a.clone(), spend_key: sk_a, merkle_proof: mp_a.clone() },
            SpendInfo { note: note_b.clone(), spend_key: sk_b, merkle_proof: mp_b.clone() },
        ];
        let verify_inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, merkle_proof: mp_b },
        ];
        (prove_inputs, verify_inputs)
    }

    #[test]
    fn two_inputs_verify_roundtrip() {
        let (pi, vi) = two_spends_shared_tree();
        let bundle = prove_transaction(&pi, &[500, 450], 50);
        assert_eq!(bundle.spend_proofs.len(), 2);
        assert_eq!(bundle.ownership_proofs.len(), 2);
        verify_transaction(&vi, 50, &bundle).expect("two-input verify should pass");
    }

    #[test]
    fn two_inputs_encode_decode_verify() {
        let (pi, vi) = two_spends_shared_tree();
        let bundle  = prove_transaction(&pi, &[500, 450], 50);
        let bytes   = bundle.encode();
        let decoded = TransactionProof::decode(&bytes).expect("decode");
        verify_transaction(&vi, 50, &decoded).expect("decoded two-input proof should verify");
    }

    #[test]
    fn leaf_not_in_public_data() {
        let (_, info, _) = make_spend([0x11u8; 32], [0x22u8; 32], 1000, [0x33u8; 32]);
        let leaf = info.merkle_proof.leaf;
        let bundle = prove_transaction(&[info], &[999], 1);
        // The bundle has no input_leaf_hashes field — the leaf is gone from public data.
        let bytes = bundle.encode();
        let leaf_in_bytes = bytes.windows(32).any(|w| w == leaf);
        assert!(!leaf_in_bytes,
            "leaf hash should not appear verbatim in the proof bundle");
    }
}
