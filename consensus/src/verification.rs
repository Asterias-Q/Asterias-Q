// TransactionVerifier trait for plugging ZK proof verification into Chain.
//
// `consensus` only knows about the public transaction data (`Transaction`).
// Higher-level crates (wallet, node) supply an implementation that decodes
// and verifies the proof bytes.  By keeping the trait here, consensus remains
// dependency-free of the proof system.
//
// When no verifier is registered on a `Chain`, all transactions are accepted
// without proof checks (useful for tests and chain replay).  Production nodes
// set a verifier via `Chain::set_verifier`.

use asterias_ledger::transaction::Transaction;

/// A verifier that the `Chain` calls for every non-coinbase transaction in a
/// block before accepting it.
///
/// Implementations should verify:
///   * The proof bytes decode to a valid `TransactionProof`
///   * The conservation sub-proof checks out against `tx.fee`
///   * Proof counts are consistent with the number of nullifiers
///   * Each nullifier proof: `Poseidon2(nk || leaf) == tx.nullifiers[i]`
///
/// Full membership and ownership proof verification also requires the input
/// leaf hashes (now embedded in `TransactionProof`) and tree depth
/// (not yet stored on-chain); implementations may defer those checks.
pub trait TransactionVerifier: Send + Sync {
    fn verify(&self, tx: &Transaction) -> Result<(), VerifyError>;
}

/// Error returned by a [`TransactionVerifier`] implementation.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("proof bytes could not be decoded")]
    ProofDecode,
    #[error("conservation proof invalid")]
    Conservation,
    #[error("{kind} proof count mismatch: expected {expected}, got {got}")]
    WrongProofCount { kind: &'static str, expected: usize, got: usize },
    #[error("nullifier proof {index} invalid")]
    NullifierProof { index: usize },
    #[error("membership proof {index} invalid")]
    MembershipProof { index: usize },
    #[error("ownership proof {index} invalid")]
    OwnershipProof { index: usize },
}

/// No-op verifier that accepts every transaction.  Used in tests and for
/// chains where proof verification is handled out-of-band.
pub struct NoopVerifier;

impl TransactionVerifier for NoopVerifier {
    fn verify(&self, _tx: &Transaction) -> Result<(), VerifyError> {
        Ok(())
    }
}
