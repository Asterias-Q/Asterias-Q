// Ledger state: the single-authority view of all committed notes and spent nullifiers.
//
// `LedgerState` is append-only: `apply` inserts output commitments into the
// Merkle tree and records nullifiers.  It does not verify ZK proofs — that is
// the consensus layer's responsibility.  Structural checks (`validate_structure`)
// and double-spend detection are the only invariants enforced here.

use crate::{
    nullifier_set::NullifierSet,
    transaction::{Transaction, TransactionError},
    tree::MerkleTree,
};
use asterias_crypto::nullifier::Nullifier;

/// Global ledger state: commitment tree + spent nullifier set.
pub struct LedgerState {
    pub tree:      MerkleTree,
    pub nullifiers: NullifierSet,
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("transaction structure invalid: {0}")]
    Structure(#[from] TransactionError),
    #[error("nullifier already spent")]
    DoubleSpend,
}

impl LedgerState {
    pub fn new() -> Self {
        Self {
            tree:      MerkleTree::new(),
            nullifiers: NullifierSet::new(),
        }
    }

    /// Current Merkle root (reflects all applied transactions).
    pub fn root(&self) -> crate::tree::NodeHash {
        self.tree.root()
    }

    /// Number of note commitments in the tree.
    pub fn note_count(&self) -> u64 {
        self.tree.next_leaf
    }

    /// Apply a transaction to the ledger state.
    ///
    /// Checks:
    /// 1. `validate_structure` (no empty inputs/outputs, count consistency)
    /// 2. No nullifier in this transaction is already spent
    ///
    /// On success all output commitments are appended to the tree and all
    /// nullifiers are recorded.  On error the state is left unchanged.
    pub fn apply(&mut self, tx: &Transaction) -> Result<(), ApplyError> {
        tx.validate_structure()?;

        // Pre-check: all nullifiers must be unspent before mutating state.
        for raw_nf in &tx.nullifiers {
            let nf = Nullifier(*raw_nf);
            if self.nullifiers.contains(&nf) {
                return Err(ApplyError::DoubleSpend);
            }
        }

        // Commit outputs using precomputed value-binding leaf hashes when available.
        for (i, commitment) in tx.output_commitments.iter().enumerate() {
            if i < tx.output_leaf_hashes.len() {
                self.tree.insert_leaf(&tx.output_leaf_hashes[i]);
            } else {
                self.tree.insert(commitment);
            }
        }

        // Record nullifiers.
        for raw_nf in &tx.nullifiers {
            self.nullifiers.insert(&Nullifier(*raw_nf));
        }

        Ok(())
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::EncryptedNote;

    fn dummy_encrypted_note() -> EncryptedNote {
        EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 32],
        }
    }

    fn make_tx(nullifiers: Vec<[u8; 32]>, outputs: Vec<[u8; 64]>) -> Transaction {
        let enc: Vec<EncryptedNote> = outputs.iter().map(|_| dummy_encrypted_note()).collect();
        Transaction::new([0u8; 32], nullifiers, outputs, enc, vec![], 0)
    }

    #[test]
    fn fresh_state_has_empty_tree() {
        let state = LedgerState::new();
        assert_eq!(state.note_count(), 0);
    }

    #[test]
    fn apply_increases_note_count() {
        let mut state = LedgerState::new();
        let tx = make_tx(vec![[0x01u8; 32]], vec![[0xAAu8; 64], [0xBBu8; 64]]);
        state.apply(&tx).unwrap();
        assert_eq!(state.note_count(), 2);
    }

    #[test]
    fn apply_records_nullifiers() {
        let mut state = LedgerState::new();
        let nf = [0x42u8; 32];
        let tx = make_tx(vec![nf], vec![[0xAAu8; 64]]);
        state.apply(&tx).unwrap();
        assert!(state.nullifiers.contains(&Nullifier(nf)));
    }

    #[test]
    fn double_spend_rejected() {
        let mut state = LedgerState::new();
        let nf = [0x42u8; 32];
        state.apply(&make_tx(vec![nf], vec![[0xAAu8; 64]])).unwrap();
        let err = state.apply(&make_tx(vec![nf], vec![[0xBBu8; 64]]));
        assert!(matches!(err, Err(ApplyError::DoubleSpend)));
    }

    #[test]
    fn multiple_transactions_accumulate() {
        let mut state = LedgerState::new();
        for i in 0u8..4 {
            let nf = [i; 32];
            let out = [(i + 10); 64];
            state.apply(&make_tx(vec![nf], vec![out])).unwrap();
        }
        assert_eq!(state.note_count(), 4);
    }

    #[test]
    fn root_changes_after_apply() {
        let mut state = LedgerState::new();
        let root_before = state.root();
        state.apply(&make_tx(vec![[0x01u8; 32]], vec![[0xAAu8; 64]])).unwrap();
        let root_after = state.root();
        assert_ne!(root_before, root_after);
    }
}
