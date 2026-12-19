use crate::tree::NodeHash;

pub const TX_VERSION: u8 = 0;

/// Public transaction data committed to the ledger (§4).
/// Private witnesses (note fields, keys, Merkle paths) are used by the prover
/// only and are not stored here.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Transaction {
    pub version: u8,
    /// Merkle root accepted at proof generation time.
    pub accepted_root: NodeHash,
    /// Nullifiers for each input note (32 bytes each).
    pub nullifiers: Vec<[u8; 32]>,
    /// Commitments for each output note (64 bytes each).
    #[serde(with = "crate::serde_array64")]
    pub output_commitments: Vec<[u8; 64]>,
    /// Encrypted note payloads for recipients (one per output).
    pub encrypted_notes: Vec<EncryptedNote>,
    /// ZK proof bytes. Placeholder until Plonky3 integration.
    pub proof: Vec<u8>,
    /// Miner fee in base units.
    pub fee: u64,
    /// Precomputed value-binding leaf hashes for each output note.
    /// Each entry is `Poseidon2([v_limbs, 0×4, cmt_e[0..8]])[0..8]`, binding
    /// the output value and commitment without revealing the value on-chain.
    /// Empty on stripped transactions; the chain verifier skips the STARK
    /// conservation check when proof bytes are empty.
    #[serde(default)]
    pub output_leaf_hashes: Vec<[u8; 32]>,
}

/// Recipient-encrypted note payload: ML-KEM ciphertext + AES-256-GCM ciphertext.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EncryptedNote {
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// AES-256-GCM nonce (12 bytes).
    pub nonce: [u8; 12],
    /// AES-256-GCM ciphertext + authentication tag.
    pub aead_ciphertext: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum TransactionError {
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("transaction has no outputs")]
    NoOutputs,
    #[error("encrypted_notes count {0} does not match output_commitments count {1}")]
    OutputCountMismatch(usize, usize),
    #[error("duplicate nullifier within transaction")]
    DuplicateNullifier,
}

impl Transaction {
    pub fn new(
        accepted_root: NodeHash,
        nullifiers: Vec<[u8; 32]>,
        output_commitments: Vec<[u8; 64]>,
        encrypted_notes: Vec<EncryptedNote>,
        proof: Vec<u8>,
        fee: u64,
    ) -> Self {
        Self {
            version: TX_VERSION,
            accepted_root,
            nullifiers,
            output_commitments,
            encrypted_notes,
            proof,
            fee,
            output_leaf_hashes: Vec::new(),
        }
    }

    /// Builder-style setter for output leaf hashes (value-binding UTXO insertion).
    pub fn with_output_leaf_hashes(mut self, hashes: Vec<[u8; 32]>) -> Self {
        self.output_leaf_hashes = hashes;
        self
    }

    // ── Data-availability helpers ──────────────────────────────────────────────
    //
    // Privacy coin transactions have three tiers of data with different
    // retention requirements:
    //
    //  Permanent  │ nullifiers, output_commitments, fee
    //             │ → double-spend detection; Merkle tree insertion
    //  Ephemeral  │ proof bytes
    //  (verify)   │ → needed once for ZK verification; prunable afterward
    //  Ephemeral  │ encrypted_notes
    //  (scan)     │ → needed until recipients have scanned; prunable after
    //             │   a confirmed scanning window (e.g., 1000 blocks)
    //
    // Callers strip fields in order: validate_structure → verify proof →
    // strip_proofs → (after scan window) strip_notes.

    /// Remove ZK proof bytes.  Call after successful proof verification.
    /// The transaction is still valid for double-spend detection; only the
    /// cryptographic witness is gone.
    pub fn strip_proofs(&mut self) {
        self.proof.clear();
    }

    /// Remove encrypted note payloads.  Call after the scanning window has
    /// elapsed and recipients are assumed to have recovered their notes.
    /// `accepted_root` and `output_commitments` are preserved for Merkle
    /// membership proofs.
    pub fn strip_notes(&mut self) {
        self.encrypted_notes.clear();
    }

    /// True if the ZK proof bytes have been stripped.
    pub fn is_proof_stripped(&self) -> bool {
        self.proof.is_empty()
    }

    /// True if the encrypted note payloads have been stripped.
    pub fn is_notes_stripped(&self) -> bool {
        self.encrypted_notes.is_empty()
    }

    /// Structural checks that do not require proof verification.
    pub fn validate_structure(&self) -> Result<(), TransactionError> {
        if self.nullifiers.is_empty() {
            return Err(TransactionError::NoInputs);
        }
        if self.output_commitments.is_empty() {
            return Err(TransactionError::NoOutputs);
        }
        if self.encrypted_notes.len() != self.output_commitments.len() {
            return Err(TransactionError::OutputCountMismatch(
                self.encrypted_notes.len(),
                self.output_commitments.len(),
            ));
        }
        // Intra-transaction double-spend check
        let mut seen = std::collections::HashSet::new();
        for n in &self.nullifiers {
            if !seen.insert(n) {
                return Err(TransactionError::DuplicateNullifier);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_tx() -> Transaction {
        Transaction::new(
            [0u8; 32],
            vec![[0x01u8; 32]],
            vec![[0x02u8; 64]],
            vec![EncryptedNote {
                kem_ciphertext: vec![0u8; 1568],
                nonce: [0u8; 12],
                aead_ciphertext: vec![0u8; 32],
            }],
            vec![],
            100,
        )
    }

    #[test]
    fn valid_transaction_passes_structure_check() {
        assert!(dummy_tx().validate_structure().is_ok());
    }

    #[test]
    fn no_inputs_rejected() {
        let mut tx = dummy_tx();
        tx.nullifiers.clear();
        assert!(matches!(
            tx.validate_structure(),
            Err(TransactionError::NoInputs)
        ));
    }

    #[test]
    fn no_outputs_rejected() {
        let mut tx = dummy_tx();
        tx.output_commitments.clear();
        tx.encrypted_notes.clear();
        assert!(matches!(
            tx.validate_structure(),
            Err(TransactionError::NoOutputs)
        ));
    }

    #[test]
    fn mismatched_output_count_rejected() {
        let mut tx = dummy_tx();
        tx.encrypted_notes.clear();
        assert!(matches!(
            tx.validate_structure(),
            Err(TransactionError::OutputCountMismatch(0, 1))
        ));
    }

    #[test]
    fn intra_transaction_duplicate_nullifier_rejected() {
        let mut tx = dummy_tx();
        tx.nullifiers.push(tx.nullifiers[0]);
        assert!(matches!(
            tx.validate_structure(),
            Err(TransactionError::DuplicateNullifier)
        ));
    }

    // ── data-availability tests ───────────────────────────────────────────────

    #[test]
    fn strip_proofs_clears_proof_bytes() {
        let mut tx = Transaction::new(
            [0u8; 32], vec![[0x01u8; 32]], vec![[0x02u8; 64]],
            vec![EncryptedNote { kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12], aead_ciphertext: vec![0u8; 32] }],
            vec![0xFFu8; 256], // non-empty proof bytes
            0,
        );
        assert!(!tx.is_proof_stripped());
        tx.strip_proofs();
        assert!(tx.is_proof_stripped());
        assert!(tx.proof.is_empty());
        // Permanent fields unaffected.
        assert_eq!(tx.nullifiers.len(), 1);
        assert_eq!(tx.output_commitments.len(), 1);
    }

    #[test]
    fn strip_notes_clears_encrypted_notes() {
        let mut tx = dummy_tx();
        assert!(!tx.is_notes_stripped());
        tx.strip_notes();
        assert!(tx.is_notes_stripped());
        assert!(tx.encrypted_notes.is_empty());
        // Permanent fields unaffected.
        assert_eq!(tx.output_commitments.len(), 1);
        assert_eq!(tx.nullifiers.len(), 1);
    }

    #[test]
    fn strip_sequence_preserves_double_spend_data() {
        let mut tx = dummy_tx();
        tx.strip_proofs();
        tx.strip_notes();
        // Double-spend detection only needs nullifiers.
        assert_eq!(tx.nullifiers.len(), 1);
        // Merkle tree insertion only needs output_commitments.
        assert_eq!(tx.output_commitments.len(), 1);
    }
}
