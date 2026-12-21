// Local chain state: an append-only sequence of blocks backed by a LedgerState.
//
// `Chain::apply_block` validates:
//   1. height == previous height + 1
//   2. prev_hash matches the previous block's hash
//   3. tx_root matches compute_tx_root(block.transactions)
//   4. All transactions pass structural + double-spend checks
//   5. (optional) tx.accepted_root is in the chain's historical Merkle roots
//   6. (optional) ZK proofs pass the registered TransactionVerifier
//
// Steps 5–6 are active only when a verifier has been installed via
// `Chain::set_verifier`.  Without a verifier, the chain accepts any
// structurally valid block (useful for tests and chain replay).
//
// Atomicity: we pre-validate before mutating state so any failure leaves the
// chain unchanged.

use std::collections::HashSet;

use asterias_crypto::nullifier::Nullifier;
use asterias_ledger::state::{ApplyError, LedgerState};

use crate::block::{compute_tx_root, genesis_block, is_coinbase, Block};
use crate::difficulty::{
    adjust, is_adjustment_block, INITIAL_DIFFICULTY, ADJUSTMENT_WINDOW,
};
use crate::verification::TransactionVerifier;

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("wrong block height: expected {expected}, got {got}")]
    WrongHeight { expected: u64, got: u64 },
    #[error("wrong prev_hash")]
    WrongPrevHash,
    #[error("tx_root mismatch")]
    TxRootMismatch,
    #[error("block at height {height} is missing a coinbase transaction")]
    MissingCoinbase { height: u64 },
    #[error("first transaction is not a valid coinbase for this height")]
    BadCoinbase,
    #[error("transaction rejected: {0}")]
    BadTransaction(#[from] ApplyError),
    /// tx.accepted_root is not in this chain's history of Merkle roots.
    #[error("transaction references an unknown Merkle root")]
    UnknownAcceptedRoot,
    /// A registered TransactionVerifier rejected the proof.
    #[error("ZK proof verification failed: {0}")]
    ProofVerificationFailed(String),
}

/// An append-only local blockchain with associated ledger state.
pub struct Chain {
    /// All blocks in chain order, including genesis (index 0).
    blocks:     Vec<Block>,
    /// Ledger state reflecting all applied transactions.
    state:      LedgerState,
    /// Current PoW difficulty (leading zero bits required in block hash).
    difficulty: u32,
    /// Height below which transaction bodies have been pruned.
    pruned_below: u64,
    /// Every Merkle root this chain has ever produced.
    ///
    /// A transaction's `accepted_root` must be in this set for the block
    /// to be accepted (when a verifier is installed).  This ensures that
    /// transactions can only spend notes that were visible at some prior
    /// block height on the canonical chain.
    accepted_roots: HashSet<[u8; 32]>,
    /// Optional ZK proof verifier.  When `Some`, every non-coinbase tx in
    /// a new block is passed to the verifier before the block is accepted.
    /// When `None` (the default), proof bytes are ignored.
    verifier: Option<Box<dyn TransactionVerifier + Send + Sync>>,
}

impl Chain {
    /// Create a new chain with a genesis block (height 0, no transactions).
    pub fn new() -> Self {
        let state = LedgerState::new();
        // The empty-tree root is the first accepted root; transactions proving
        // against an empty tree would be valid (though there are no outputs yet).
        let mut accepted_roots = HashSet::new();
        accepted_roots.insert(state.root());
        Self {
            blocks:       vec![genesis_block(0)],
            state,
            difficulty:   INITIAL_DIFFICULTY,
            pruned_below: 0,
            accepted_roots,
            verifier:     None,
        }
    }

    /// Install a ZK proof verifier.
    ///
    /// Once set, every non-coinbase transaction in a new block must pass the
    /// verifier and reference a known `accepted_root`, or the block is rejected.
    ///
    /// `from_blocks` and `from_snapshot` create chains without a verifier —
    /// call this method on the resulting chain to enable verification going
    /// forward.
    pub fn set_verifier(&mut self, v: impl TransactionVerifier + 'static) {
        self.verifier = Some(Box::new(v));
    }

    /// Current PoW difficulty required for the next block.
    pub fn difficulty(&self) -> u32 {
        self.difficulty
    }

    /// Override the chain's starting difficulty.
    ///
    /// Pass 0 to disable PoW entirely (devnet/instant-mining mode); the chain
    /// will then skip automatic difficulty adjustment so the difficulty stays at 0.
    pub fn set_difficulty(&mut self, d: u32) {
        self.difficulty = d;
    }

    /// Height of the tip block.
    pub fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.header.height).unwrap_or(0)
    }

    /// Hash of the tip block.
    pub fn tip_hash(&self) -> [u8; 32] {
        self.blocks.last().map(|b| b.hash()).unwrap_or([0u8; 32])
    }

    /// Reference to the tip block.
    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("chain always has genesis")
    }

    /// Reference to the underlying ledger state.
    pub fn ledger(&self) -> &LedgerState {
        &self.state
    }

    /// Returns true if `root` has ever been the committed Merkle root on this chain.
    ///
    /// Used by the mempool to validate transaction `accepted_root` values before
    /// accepting a transaction for broadcast or block inclusion.
    pub fn is_known_root(&self, root: &[u8; 32]) -> bool {
        self.accepted_roots.contains(root)
    }

    /// All blocks in chain order.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// Fetch a block by absolute chain height.
    ///
    /// Works for both full chains (all blocks since genesis) and pruned chains
    /// loaded from a `StateSnapshot` (only blocks since the snapshot height).
    /// Returns `None` if the block is before the earliest stored block.
    pub fn get_block(&self, height: u64) -> Option<&Block> {
        let base = self.blocks.first().map_or(0, |b| b.header.height);
        if height < base { return None; }
        self.blocks.get((height - base) as usize)
    }

    /// Append `block` to the chain.
    ///
    /// Validates header linkage, tx_root, all transactions, and (when a
    /// verifier is installed) accepted roots and ZK proofs.  On error the
    /// chain is left unchanged.
    pub fn apply_block(&mut self, block: Block) -> Result<(), ChainError> {
        let expected_height = self.height() + 1;

        if block.header.height != expected_height {
            return Err(ChainError::WrongHeight {
                expected: expected_height,
                got:      block.header.height,
            });
        }

        if block.header.prev_hash != self.tip_hash() {
            return Err(ChainError::WrongPrevHash);
        }

        if block.header.tx_root != compute_tx_root(&block.transactions) {
            return Err(ChainError::TxRootMismatch);
        }

        // Pre-validate (structure, coinbase, double-spend).
        self.pre_validate(&block)?;

        // When a verifier is installed: check accepted roots and ZK proofs.
        if let Some(ref v) = self.verifier {
            for tx in &block.transactions {
                if is_coinbase(tx, expected_height) {
                    continue; // coinbase has no meaningful accepted_root or proof
                }
                if !self.accepted_roots.contains(&tx.accepted_root) {
                    return Err(ChainError::UnknownAcceptedRoot);
                }
                v.verify(tx)
                    .map_err(|e| ChainError::ProofVerificationFailed(e.to_string()))?;
            }
        }

        // All checks pass — apply for real.
        for tx in &block.transactions {
            self.state.apply(tx).expect("pre_validate passed but apply failed");
        }
        self.blocks.push(block);

        // Record the new Merkle root so future txs can reference it.
        self.accepted_roots.insert(self.state.root());

        // Adjust difficulty at the end of each window.
        // Skipped when difficulty = 0 (devnet instant-mining mode).
        let new_height = self.height();
        if self.difficulty > 0 && is_adjustment_block(new_height) {
            let window_start = new_height - ADJUSTMENT_WINDOW;
            let window_end   = new_height;
            if let (Some(bs), Some(be)) = (
                self.get_block(window_start),
                self.get_block(window_end),
            ) {
                self.difficulty = adjust(self.difficulty, bs.header.timestamp, be.header.timestamp);
            }
        }

        Ok(())
    }

    /// Drop transaction bodies for all blocks at height < `below_height`.
    ///
    /// Block headers (and their hashes) are preserved, so the hash chain
    /// remains verifiable and difficulty adjustment timestamps are intact.
    /// Pruned blocks have `transactions.is_empty() == true`.
    ///
    /// A snapshot taken before calling `prune` is enough for a new node to
    /// reconstruct the full UTXO state without ever needing the pruned bodies.
    pub fn prune(&mut self, below_height: u64) {
        let base = self.blocks.first().map_or(0, |b| b.header.height);
        for block in self.blocks.iter_mut() {
            if block.header.height < below_height {
                block.transactions.clear();
            }
        }
        if below_height > self.pruned_below {
            self.pruned_below = below_height;
        }
        let _ = base; // suppress unused warning; base is implicitly used above
    }

    /// Height below which transaction bodies have been pruned.
    pub fn pruned_below(&self) -> u64 {
        self.pruned_below
    }

    /// True if the transaction body for the block at `height` is still available.
    pub fn is_body_available(&self, height: u64) -> bool {
        height >= self.pruned_below
    }

    /// Export a snapshot of the current UTXO state.
    pub fn snapshot(&self) -> crate::snapshot::StateSnapshot {
        crate::snapshot::StateSnapshot {
            height:      self.height(),
            tip_header:  self.tip().header.clone(),
            leaf_hashes: self.state.tree.leaf_hashes(),
            nullifiers:  self.state.nullifiers.as_slice().to_vec(),
            difficulty:  self.difficulty,
        }
    }

    /// Reconstruct a pruned chain from a snapshot.
    ///
    /// The returned chain reports the correct height and tip hash and accepts
    /// `apply_block` calls for blocks at `snap.height + 1` and beyond.
    /// Blocks before the snapshot height are not stored.
    ///
    /// The snapshot's Merkle root is added to `accepted_roots` so transactions
    /// proved against it are immediately valid.  No verifier is installed;
    /// call `set_verifier` if needed.
    pub fn from_snapshot(snap: crate::snapshot::StateSnapshot) -> Self {
        let mut state = LedgerState::new();
        for leaf in &snap.leaf_hashes {
            state.tree.insert_leaf(leaf);
        }
        for nf in &snap.nullifiers {
            state.nullifiers.insert(&Nullifier(*nf));
        }
        let mut accepted_roots = HashSet::new();
        accepted_roots.insert(state.root());

        let tip_stub = Block { header: snap.tip_header, transactions: vec![] };
        let pruned_below = snap.height + 1;
        Self {
            blocks: vec![tip_stub],
            state,
            difficulty:     snap.difficulty,
            pruned_below,
            accepted_roots,
            verifier:       None,
        }
    }

    /// Verify a snapshot matches this chain's current state.
    pub fn verify_snapshot(
        &self,
        snap: &crate::snapshot::StateSnapshot,
    ) -> Result<(), crate::snapshot::SnapshotError> {
        use crate::snapshot::SnapshotError;
        if snap.height != self.height() || snap.tip_header != self.tip().header {
            return Err(SnapshotError::TipHashMismatch);
        }
        if snap.leaf_hashes.len() as u64 != self.state.note_count() {
            return Err(SnapshotError::NoteCountMismatch);
        }
        if snap.nullifiers.len() != self.state.nullifiers.len() {
            return Err(SnapshotError::NullifierCountMismatch);
        }
        Ok(())
    }

    /// Replay a slice of blocks from scratch and return the resulting chain.
    ///
    /// `blocks[0]` must be the genesis block (height 0, prev_hash = [0;32]).
    /// Used for reorg: reconstruct chain state from a fork's block history.
    /// No verifier is installed — replay trusts the historical block data.
    pub fn from_blocks(blocks: Vec<Block>) -> Result<Self, ChainError> {
        if blocks.is_empty() {
            return Ok(Self::new());
        }
        let state = LedgerState::new();
        let mut initial_roots = HashSet::new();
        initial_roots.insert(state.root());
        let mut chain = Self {
            blocks:         vec![blocks[0].clone()],
            state,
            difficulty:     INITIAL_DIFFICULTY,
            pruned_below:   0,
            accepted_roots: initial_roots,
            verifier:       None,
        };
        for block in blocks.into_iter().skip(1) {
            chain.apply_block(block)?;
        }
        Ok(chain)
    }

    /// Validate all transactions in `block` against current state without mutating.
    fn pre_validate(&self, block: &Block) -> Result<(), ChainError> {
        let expected_height = self.height() + 1;

        // Every non-genesis block must start with a valid coinbase transaction.
        let first = block.transactions.first()
            .ok_or(ChainError::MissingCoinbase { height: expected_height })?;
        if !is_coinbase(first, expected_height) {
            return Err(ChainError::BadCoinbase);
        }

        let mut new_nullifiers: HashSet<[u8; 32]> = HashSet::new();
        for tx in &block.transactions {
            tx.validate_structure().map_err(ApplyError::Structure)?;
            for &raw_nf in &tx.nullifiers {
                if self.state.nullifiers.contains(&Nullifier(raw_nf)) {
                    return Err(ChainError::BadTransaction(ApplyError::DoubleSpend));
                }
                if !new_nullifiers.insert(raw_nf) {
                    return Err(ChainError::BadTransaction(ApplyError::DoubleSpend));
                }
            }
        }
        Ok(())
    }
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{
        BlockHeader, BLOCK_VERSION, compute_tx_root, Block, coinbase_nullifier, make_coinbase_tx,
    };
    use asterias_ledger::transaction::{EncryptedNote, Transaction};

    fn dummy_enc() -> EncryptedNote {
        EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 32],
        }
    }

    fn make_tx(nf: [u8; 32], oc: [u8; 64]) -> Transaction {
        Transaction::new([0u8; 32], vec![nf], vec![oc], vec![dummy_enc()], vec![], 0)
    }

    /// Build a valid block: coinbase first, then `extra_txs`.
    fn make_block(chain: &Chain, extra_txs: Vec<Transaction>) -> Block {
        let next_height = chain.height() + 1;
        let mut txs = vec![make_coinbase_tx(next_height)];
        txs.extend(extra_txs);
        let tx_root = compute_tx_root(&txs);
        Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    next_height,
                prev_hash: chain.tip_hash(),
                tx_root,
                timestamp: 0,
                nonce:     0,
            },
            transactions: txs,
        }
    }

    /// Build a block from exact transactions, no coinbase prepended (for negative tests).
    fn make_raw_block(chain: &Chain, txs: Vec<Transaction>) -> Block {
        let tx_root = compute_tx_root(&txs);
        Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    chain.height() + 1,
                prev_hash: chain.tip_hash(),
                tx_root,
                timestamp: 0,
                nonce:     0,
            },
            transactions: txs,
        }
    }

    #[test]
    fn new_chain_has_genesis() {
        let chain = Chain::new();
        assert_eq!(chain.height(), 0);
        assert_eq!(chain.blocks().len(), 1);
    }

    #[test]
    fn apply_block_increments_height() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn apply_block_with_transaction() {
        let mut chain = Chain::new();
        let b = make_block(&chain, vec![make_tx([0x01u8; 32], [0xAAu8; 64])]);
        chain.apply_block(b).unwrap();
        // coinbase output + user tx output = 2
        assert_eq!(chain.ledger().note_count(), 2);
    }

    #[test]
    fn wrong_height_rejected() {
        let chain = Chain::new();
        let bad = Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 5,
                prev_hash: chain.tip_hash(), tx_root: compute_tx_root(&[]),
                timestamp: 0, nonce: 0,
            },
            transactions: vec![],
        };
        let mut chain = chain;
        assert!(matches!(
            chain.apply_block(bad),
            Err(ChainError::WrongHeight { expected: 1, got: 5 })
        ));
    }

    #[test]
    fn wrong_prev_hash_rejected() {
        let bad = Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 1,
                prev_hash: [0xFFu8; 32], tx_root: compute_tx_root(&[]),
                timestamp: 0, nonce: 0,
            },
            transactions: vec![],
        };
        assert!(matches!(Chain::new().apply_block(bad), Err(ChainError::WrongPrevHash)));
    }

    #[test]
    fn wrong_tx_root_rejected() {
        let mut chain = Chain::new();
        let tx = make_tx([0x01u8; 32], [0xAAu8; 64]);
        let bad = Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 1,
                prev_hash: chain.tip_hash(), tx_root: [0xFFu8; 32],
                timestamp: 0, nonce: 0,
            },
            transactions: vec![tx],
        };
        assert!(matches!(chain.apply_block(bad), Err(ChainError::TxRootMismatch)));
    }

    #[test]
    fn missing_coinbase_rejected() {
        let mut chain = Chain::new();
        // Block with no transactions at all.
        let bad = make_raw_block(&chain, vec![]);
        assert!(matches!(
            chain.apply_block(bad),
            Err(ChainError::MissingCoinbase { height: 1 })
        ));
    }

    #[test]
    fn wrong_coinbase_nullifier_rejected() {
        let mut chain = Chain::new();
        // A transaction that looks like a coinbase for a different height.
        let wrong_cb_nf = coinbase_nullifier(99);
        let bad = make_raw_block(&chain, vec![
            Transaction::new(
                [0u8; 32], vec![wrong_cb_nf], vec![[0u8; 64]],
                vec![dummy_enc()], vec![], 0,
            ),
        ]);
        assert!(matches!(chain.apply_block(bad), Err(ChainError::BadCoinbase)));
    }

    #[test]
    fn non_coinbase_first_tx_rejected() {
        let mut chain = Chain::new();
        // A regular user transaction in the first position.
        let bad = make_raw_block(&chain, vec![make_tx([0x01u8; 32], [0xAAu8; 64])]);
        assert!(matches!(chain.apply_block(bad), Err(ChainError::BadCoinbase)));
    }

    #[test]
    fn double_spend_across_blocks_rejected() {
        let mut chain = Chain::new();
        let nf = [0x42u8; 32];
        chain.apply_block(make_block(&chain, vec![make_tx(nf, [0xAAu8; 64])])).unwrap();
        let b2 = make_block(&chain, vec![make_tx(nf, [0xBBu8; 64])]);
        assert!(matches!(
            chain.apply_block(b2),
            Err(ChainError::BadTransaction(ApplyError::DoubleSpend))
        ));
    }

    #[test]
    fn double_spend_within_block_rejected() {
        let mut chain = Chain::new();
        let nf = [0x42u8; 32];
        let b = make_block(&chain, vec![
            make_tx(nf, [0xAAu8; 64]),
            make_tx(nf, [0xBBu8; 64]),
        ]);
        assert!(matches!(
            chain.apply_block(b),
            Err(ChainError::BadTransaction(ApplyError::DoubleSpend))
        ));
    }

    #[test]
    fn from_blocks_replay_matches() {
        let mut chain = Chain::new();
        let b = make_block(&chain, vec![make_tx([0x01u8; 32], [0xAAu8; 64])]);
        chain.apply_block(b).unwrap();

        let chain2 = Chain::from_blocks(chain.blocks().to_vec()).unwrap();
        assert_eq!(chain2.height(), chain.height());
        assert_eq!(chain2.tip_hash(), chain.tip_hash());
        assert_eq!(chain2.ledger().note_count(), chain.ledger().note_count());
    }

    #[test]
    fn multiple_blocks_accumulate_state() {
        let mut chain = Chain::new();
        for i in 0u8..4 {
            let b = make_block(&chain, vec![make_tx([i; 32], [(i + 10); 64])]);
            chain.apply_block(b).unwrap();
        }
        assert_eq!(chain.height(), 4);
        // Each block: 1 coinbase output + 1 user tx output = 2 notes per block × 4 blocks.
        assert_eq!(chain.ledger().note_count(), 8);
    }

    #[test]
    fn failed_block_does_not_mutate_state() {
        let mut chain = Chain::new();
        let nf = [0x42u8; 32];
        chain.apply_block(make_block(&chain, vec![make_tx(nf, [0xAAu8; 64])])).unwrap();
        let height_before = chain.height();
        let count_before  = chain.ledger().note_count();

        let bad = make_block(&chain, vec![make_tx(nf, [0xBBu8; 64])]);
        chain.apply_block(bad).unwrap_err();

        assert_eq!(chain.height(), height_before);
        assert_eq!(chain.ledger().note_count(), count_before);
    }

    #[test]
    fn coinbase_nullifier_in_nullifier_set() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        let cb_nf = coinbase_nullifier(1);
        assert!(chain.ledger().nullifiers.contains(&Nullifier(cb_nf)));
    }

    #[test]
    fn coinbase_note_counted_in_ledger() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        // Coinbase has 1 output commitment → 1 note.
        assert_eq!(chain.ledger().note_count(), 1);
    }

    // ── pruning tests ─────────────────────────────────────────────────────────

    #[test]
    fn prune_clears_transaction_bodies() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.apply_block(make_block(&chain, vec![])).unwrap();

        // Prune blocks 1 and 2 (height < 3).
        chain.prune(3);
        assert_eq!(chain.pruned_below(), 3);

        assert!(!chain.is_body_available(1));
        assert!(!chain.is_body_available(2));
        assert!(chain.is_body_available(3));

        // Blocks below the checkpoint have empty transaction vecs.
        assert!(chain.get_block(1).unwrap().transactions.is_empty());
        assert!(chain.get_block(2).unwrap().transactions.is_empty());
        // Block at the tip is untouched.
        assert!(!chain.get_block(3).unwrap().transactions.is_empty());
    }

    #[test]
    fn prune_preserves_headers_and_tip_hash() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.apply_block(make_block(&chain, vec![])).unwrap();

        let tip_before = chain.tip_hash();
        let h1_hash    = chain.get_block(1).unwrap().hash();
        chain.prune(2);

        // Tip hash is derived from the header only — pruning must not change it.
        assert_eq!(chain.tip_hash(), tip_before);
        // Block 1's header (and hash) is still accessible.
        assert_eq!(chain.get_block(1).unwrap().hash(), h1_hash);
        // Block 1's height is still correct.
        assert_eq!(chain.get_block(1).unwrap().header.height, 1);
    }

    #[test]
    fn pruned_chain_still_accepts_new_blocks() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.prune(3);

        // Chain accepts new blocks even after pruning.
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        assert_eq!(chain.height(), 3);
    }

    #[test]
    fn prune_is_idempotent() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![])).unwrap();
        chain.prune(1);
        chain.prune(1); // second call should be a no-op
        assert_eq!(chain.pruned_below(), 1);
    }

    // ── verifier + accepted_root tests ───────────────────────────────────────

    #[test]
    fn unknown_accepted_root_rejected_when_verifier_set() {
        use crate::verification::NoopVerifier;
        let mut chain = Chain::new();
        chain.set_verifier(NoopVerifier);

        // Build a user tx with all-zero accepted_root (not in accepted_roots).
        let bad_tx = make_tx([0x01u8; 32], [0xAAu8; 64]); // accepted_root = [0u8; 32]
        let b = make_block(&chain, vec![bad_tx]);
        assert!(
            matches!(chain.apply_block(b), Err(ChainError::UnknownAcceptedRoot)),
            "tx with unknown accepted_root should be rejected",
        );
    }

    #[test]
    fn correct_accepted_root_accepted_when_verifier_set() {
        use crate::verification::NoopVerifier;
        let mut chain = Chain::new();
        chain.set_verifier(NoopVerifier);

        // Apply a coinbase-only block to advance the chain root.
        chain.apply_block(make_block(&chain, vec![])).unwrap();

        // Build a tx referencing the current (correct) Merkle root.
        let root = chain.ledger().root();
        let good_tx = Transaction::new(
            root,
            vec![[0x42u8; 32]],
            vec![[0x42u8; 64]],
            vec![dummy_enc()],
            vec![],  // empty proof — WalletVerifier would reject, NoopVerifier passes
            0,
        );
        let b = make_block(&chain, vec![good_tx]);
        chain.apply_block(b).expect("tx with correct accepted_root should be accepted");
    }

    #[test]
    fn verifier_error_rejects_block() {
        use crate::verification::{TransactionVerifier, VerifyError};
        use asterias_ledger::transaction::Transaction as Tx;

        struct AlwaysFailVerifier;
        impl TransactionVerifier for AlwaysFailVerifier {
            fn verify(&self, _tx: &Tx) -> Result<(), VerifyError> {
                Err(VerifyError::Conservation)
            }
        }

        let mut chain = Chain::new();
        chain.set_verifier(AlwaysFailVerifier);

        // Even with a correct accepted_root, the verifier can reject any tx.
        chain.apply_block(make_block(&chain, vec![])).unwrap(); // coinbase-only: no user tx
        let root = chain.ledger().root();
        let tx = Transaction::new(root, vec![[0x01u8; 32]], vec![[0x01u8; 64]], vec![dummy_enc()], vec![], 0);
        let b = make_block(&chain, vec![tx]);
        assert!(
            matches!(chain.apply_block(b), Err(ChainError::ProofVerificationFailed(_))),
            "verifier error should propagate",
        );
    }

    #[test]
    fn no_verifier_accepts_any_accepted_root() {
        // Without a verifier, accepted_root is never checked.
        let mut chain = Chain::new();
        let tx = make_tx([0x01u8; 32], [0xAAu8; 64]); // accepted_root = [0u8; 32]
        chain.apply_block(make_block(&chain, vec![tx])).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn snapshot_then_prune_new_node_same_root() {
        let mut chain = Chain::new();
        chain.apply_block(make_block(&chain, vec![make_tx([0x01u8; 32], [0x11u8; 64])])).unwrap();
        chain.apply_block(make_block(&chain, vec![make_tx([0x02u8; 32], [0x22u8; 64])])).unwrap();
        chain.apply_block(make_block(&chain, vec![])).unwrap();

        // Export snapshot at height 3, then prune block bodies.
        let snap = chain.snapshot();
        chain.prune(chain.height());

        // New node bootstraps from snapshot.
        let new_node = Chain::from_snapshot(snap);
        assert_eq!(new_node.height(),         chain.height());
        assert_eq!(new_node.tip_hash(),        chain.tip_hash());
        assert_eq!(new_node.ledger().root(),   chain.ledger().root());
        assert_eq!(new_node.ledger().note_count(), chain.ledger().note_count());
    }
}
