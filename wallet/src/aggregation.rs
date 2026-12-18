// Proof aggregation — Milestone 3 experiment.
//
// # Current approach: BlockProof bundle
//
// A `BlockProof` bundles all `TransactionProof`s for one block.  It adds a
// single *block-level* conservation proof that checks the aggregate:
//
//   sum_all_inputs - sum_all_outputs = total_block_fee
//
// This is sound as an *additional* check on top of per-transaction proofs, but
// does NOT replace them — a single aggregate cannot detect per-transaction
// inflation.  The per-tx conservation proofs remain in each `TransactionProof`.
//
// The block-level proof does provide a compact commitment to the aggregate fee
// that ledger nodes can verify without re-checking every transaction.
//
// # Path to full recursive aggregation
//
// True aggregation requires an in-circuit STARK verifier — an AIR whose rows
// encode the FRI query-response protocol of an inner proof.  In Plonky3 this
// would be built on top of `p3_uni_stark::StarkVerifierAir` (not yet stable).
// The rough roadmap:
//
//  1. Implement per-tx ownership/membership proof batching via a shared
//     challenge (Fiat-Shamir over all public inputs at once).
//  2. Add a `BatchMembershipAir` that checks k Merkle paths in one trace
//     (k leaves, one Poseidon2 column per level shared across leaves).
//  3. Build the recursive `VerifierAir` once Plonky3 exposes a stable IVC API.
//
// None of steps 2-3 are implemented here; they are tracked as research items.

use serde::{Deserialize, Serialize};

use asterias_proofs::{
    AsteriasProof, VerificationError,
    conservation::{prove_conservation, verify_conservation},
};
use crate::proving::{TransactionProof, TransactionVerifyError};

/// A bundle of all proofs for a single block.
///
/// Contains:
///   - Per-transaction `TransactionProof`s (membership + ownership + per-tx conservation)
///   - One block-level aggregate conservation proof checking total_fee = Σ fees
#[derive(Serialize, Deserialize)]
pub struct BlockProof {
    /// One `TransactionProof` per transaction in the block.
    pub tx_proofs:          Vec<TransactionProof>,
    /// Aggregate conservation proof: Σinputs - Σoutputs = total_fee.
    pub block_conservation: AsteriasProof,
    /// Total fee committed to by `block_conservation`.
    pub total_fee:          u64,
}

impl BlockProof {
    /// Encode to bytes.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("BlockProof serialization")
    }

    /// Decode from bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    /// Serialized size in bytes.
    pub fn byte_size(&self) -> usize {
        self.encode().len()
    }
}

/// Per-transaction data needed to build a `BlockProof`.
pub struct TxProofInput {
    pub proof:         TransactionProof,
    /// Actual u64 input note values (private — used for the aggregate trace).
    pub input_values:  Vec<u64>,
    /// Actual u64 output note values (private — used for the aggregate trace).
    pub output_values: Vec<u64>,
    /// Transaction fee.
    pub fee:           u64,
}

/// Prove all transactions in a block and produce a `BlockProof`.
///
/// Each `TxProofInput.proof` must already be a valid `TransactionProof`.
/// The aggregate conservation proof is generated fresh from the combined
/// input/output values.
pub fn prove_block(txs: Vec<TxProofInput>) -> BlockProof {
    let mut all_inputs:  Vec<u64> = Vec::new();
    let mut all_outputs: Vec<u64> = Vec::new();
    let mut total_fee:   u64      = 0;

    for t in &txs {
        all_inputs.extend_from_slice(&t.input_values);
        all_outputs.extend_from_slice(&t.output_values);
        total_fee = total_fee.checked_add(t.fee).expect("fee overflow");
    }

    let block_conservation = prove_conservation(&all_inputs, &all_outputs, total_fee);
    let tx_proofs = txs.into_iter().map(|t| t.proof).collect();

    BlockProof { tx_proofs, block_conservation, total_fee }
}

/// Errors that can arise when verifying a `BlockProof`.
#[derive(Debug, thiserror::Error)]
pub enum BlockVerifyError {
    #[error("transaction {index} verification failed: {inner}")]
    Transaction {
        index: usize,
        inner: TransactionVerifyError,
    },
    #[error("block-level aggregate conservation proof invalid: {inner:?}")]
    BlockConservation { inner: VerificationError },
}

/// Verify a `BlockProof`.
///
/// Verifies the block-level aggregate conservation proof; per-transaction
/// membership and ownership verification is the caller's responsibility (it
/// requires the spend inputs which are not stored here).
pub fn verify_block_conservation(proof: &BlockProof) -> Result<(), BlockVerifyError> {
    verify_conservation(&proof.block_conservation, proof.total_fee)
        .map_err(|inner| BlockVerifyError::BlockConservation { inner })
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_ledger::{
        note::{self, Note},
        tree::MerkleTree,
    };
    use asterias_crypto::keys::MasterSeed;
    use crate::proving::{prove_transaction, SpendInfo};

    fn make_spend(seed: u8, value: u64) -> (SpendInfo, u64) {
        let ms  = MasterSeed::from_bytes([seed; 32]);
        let sk  = ms.spend_key().0;
        let nk  = ms.nullifier_key().0;
        let rho = [seed.wrapping_add(1); 32];
        let oc  = note::owner_commitment(&sk, &rho);
        let note = Note::new(value, oc, rho, [seed.wrapping_add(2); 32]);
        let mut tree = MerkleTree::new();
        let idx = tree.insert_note(note.value, &note.commitment().0);
        let mp  = tree.prove(idx).unwrap();
        (SpendInfo { note, spend_key: sk, nullifier_key: nk, merkle_proof: mp }, value)
    }

    #[test]
    fn prove_and_verify_block_conservation() {
        let (si, _) = make_spend(0xAA, 1_000);
        let input_values  = vec![si.note.value];
        let output_values = vec![900u64];
        let fee           = 100u64;

        let tx_proof = prove_transaction(&[si], &output_values, fee);

        let txs = vec![TxProofInput {
            proof:         tx_proof,
            input_values,
            output_values,
            fee,
        }];

        let block_proof = prove_block(txs);
        assert_eq!(block_proof.total_fee, 100);
        verify_block_conservation(&block_proof).expect("block conservation must pass");
    }

    #[test]
    fn two_transaction_block() {
        // Tx 1: 600 → 500, fee 100
        // Tx 2: 400 → 350, fee 50
        // Total: 1000 inputs, 850 outputs, 150 fee
        let (si1, _) = make_spend(0xAA, 600);
        let (si2, _) = make_spend(0xBB, 400);

        let tp1 = prove_transaction(&[si1], &[500], 100);
        let tp2 = prove_transaction(&[si2], &[350], 50);

        let txs = vec![
            TxProofInput { proof: tp1, input_values: vec![600], output_values: vec![500], fee: 100 },
            TxProofInput { proof: tp2, input_values: vec![400], output_values: vec![350], fee: 50  },
        ];

        let bp = prove_block(txs);
        assert_eq!(bp.total_fee, 150);
        verify_block_conservation(&bp).unwrap();
    }

    #[test]
    fn encode_decode_block_proof() {
        let (si, _) = make_spend(0xCC, 500);
        let tp = prove_transaction(&[si], &[490], 10);
        let txs = vec![TxProofInput {
            proof: tp, input_values: vec![500], output_values: vec![490], fee: 10,
        }];
        let bp = prove_block(txs);
        let bytes = bp.encode();
        let decoded = BlockProof::decode(&bytes).unwrap();
        assert_eq!(decoded.total_fee, bp.total_fee);
        verify_block_conservation(&decoded).unwrap();
    }

    #[test]
    fn byte_size_reported() {
        let (si, _) = make_spend(0xDD, 1_000);
        let tp = prove_transaction(&[si], &[999], 1);
        let txs = vec![TxProofInput {
            proof: tp, input_values: vec![1_000], output_values: vec![999], fee: 1,
        }];
        let bp = prove_block(txs);
        // Block proof adds one extra conservation proof on top of the tx proof.
        // Check it's larger than a bare TransactionProof encode.
        let tx_alone = prove_transaction(
            &[make_spend(0xEE, 1_000).0], &[999], 1,
        ).encode().len();
        assert!(
            bp.byte_size() > tx_alone,
            "block proof ({} bytes) should be larger than bare tx proof ({} bytes)",
            bp.byte_size(), tx_alone,
        );
    }
}
