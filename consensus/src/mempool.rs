// Mempool: pending transaction pool.
//
// Accepts transactions that pass a lightweight validity check:
//   1. Structurally valid (counts match, no empty fields).
//   2. `accepted_root` is a known committed Merkle root on the chain.
//   3. No nullifier is already spent on-chain.
//   4. No nullifier conflicts with another pending transaction.
//
// ZK proof verification is NOT performed here — that is enforced by
// `Chain::apply_block` when the block is submitted.  The mempool is a
// best-effort filter, not a security boundary.
//
// `select(max_count)` returns pending transactions sorted by fee descending
// for block building.  Call `remove_confirmed(block)` after a successful
// `Chain::apply_block` to evict transactions whose nullifiers are now spent.

use std::cmp::Reverse;
use std::collections::HashSet;

use asterias_crypto::nullifier::Nullifier;
use asterias_ledger::transaction::Transaction;

use crate::block::{Block, tx_hash};
use crate::chain::Chain;

// ── Error ─────────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum MempoolError {
    #[error("transaction structure invalid")]
    InvalidStructure,
    #[error("transaction references an unknown Merkle root")]
    UnknownRoot,
    #[error("nullifier already spent on-chain")]
    AlreadySpent,
    #[error("nullifier conflicts with a pending transaction")]
    ConflictsPending,
    #[error("transaction has no ZK proof (node requires proofs)")]
    MissingProof,
    #[error("fee {fee} below minimum {min_fee}")]
    FeeTooLow { fee: u64, min_fee: u64 },
}

// ── Mempool ───────────────────────────────────────────────────────────────────

/// A pool of pending transactions waiting to be included in a block.
pub struct Mempool {
    pending:            Vec<Transaction>,
    pending_nullifiers: HashSet<[u8; 32]>,
    require_proofs:     bool,
    min_fee:            u64,
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            pending:            Vec::new(),
            pending_nullifiers: HashSet::new(),
            require_proofs:     false,
            min_fee:            0,
        }
    }

    pub fn with_require_proofs(mut self, require: bool) -> Self {
        self.require_proofs = require;
        self
    }

    pub fn with_min_fee(mut self, min_fee: u64) -> Self {
        self.min_fee = min_fee;
        self
    }

    /// Minimum fee this mempool enforces.
    pub fn min_fee(&self) -> u64 {
        self.min_fee
    }

    /// Suggested fee for new transactions.
    ///
    /// Returns `min_fee` when the pool is empty.  When the pool has pending
    /// transactions, returns the lowest fee currently in the pool + 1 to ensure
    /// the new transaction can displace a tail entry.  Never goes below `min_fee`.
    pub fn suggested_fee(&self) -> u64 {
        if self.pending.is_empty() {
            return self.min_fee;
        }
        let lowest = self.pending.iter().map(|tx| tx.fee).min().unwrap_or(0);
        lowest.saturating_add(1).max(self.min_fee)
    }

    /// Attempt to add `tx` to the pool.
    ///
    /// Validates against the current chain state.  Returns an error without
    /// mutating the pool if any check fails.
    pub fn insert(&mut self, tx: Transaction, chain: &Chain) -> Result<(), MempoolError> {
        // 1. Structure
        tx.validate_structure().map_err(|_| MempoolError::InvalidStructure)?;

        // 1b. Proof presence (when enforcement is enabled).
        if self.require_proofs && tx.proof.is_empty() {
            return Err(MempoolError::MissingProof);
        }

        // 1c. Minimum fee.
        if tx.fee < self.min_fee {
            return Err(MempoolError::FeeTooLow { fee: tx.fee, min_fee: self.min_fee });
        }

        // 2. Known Merkle root
        if !chain.is_known_root(&tx.accepted_root) {
            return Err(MempoolError::UnknownRoot);
        }

        // 3. No nullifier already spent on-chain
        for &nf in &tx.nullifiers {
            if chain.ledger().nullifiers.contains(&Nullifier(nf)) {
                return Err(MempoolError::AlreadySpent);
            }
        }

        // 4. No conflict with other pending transactions
        for &nf in &tx.nullifiers {
            if self.pending_nullifiers.contains(&nf) {
                return Err(MempoolError::ConflictsPending);
            }
        }

        for &nf in &tx.nullifiers {
            self.pending_nullifiers.insert(nf);
        }
        self.pending.push(tx);
        Ok(())
    }

    /// Evict all transactions whose nullifiers appear in `block`.
    ///
    /// Call this immediately after a successful `Chain::apply_block`.
    /// Also removes transactions that now double-spend (their nullifiers are
    /// on-chain via `block`, so they can never be included in a future block).
    pub fn remove_confirmed(&mut self, block: &Block) {
        let confirmed: HashSet<[u8; 32]> = block
            .transactions
            .iter()
            .flat_map(|tx| tx.nullifiers.iter().copied())
            .collect();

        let old = std::mem::take(&mut self.pending);
        for tx in old {
            if tx.nullifiers.iter().any(|nf| confirmed.contains(nf)) {
                for &nf in &tx.nullifiers {
                    self.pending_nullifiers.remove(&nf);
                }
            } else {
                self.pending.push(tx);
            }
        }
    }

    /// Select up to `max_count` transactions for block building, highest fee first.
    ///
    /// Returns clones; the pool is unchanged.  Call `remove_confirmed` after the
    /// built block is accepted to actually evict the selected transactions.
    pub fn select(&self, max_count: usize) -> Vec<Transaction> {
        let mut sorted: Vec<&Transaction> = self.pending.iter().collect();
        sorted.sort_by_key(|tx| Reverse(tx.fee));
        sorted.into_iter().take(max_count).cloned().collect()
    }

    /// Look up a pending transaction by its hash.
    pub fn get_by_hash(&self, hash: &[u8; 32]) -> Option<&Transaction> {
        self.pending.iter().find(|tx| tx_hash(tx) == *hash)
    }

    pub fn len(&self)      -> usize { self.pending.len() }
    pub fn is_empty(&self) -> bool  { self.pending.is_empty() }

    /// Read access to the full pending set (in insertion order).
    pub fn pending(&self)  -> &[Transaction] { &self.pending }
}

impl Default for Mempool {
    fn default() -> Self { Self::new() }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{Block, BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx};

    fn dummy_enc() -> asterias_ledger::transaction::EncryptedNote {
        asterias_ledger::transaction::EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 48],
        }
    }

    fn chain_with_root() -> Chain {
        // Build a 1-block chain so there is a valid non-empty-tree root.
        let mut chain = Chain::new();
        let txs       = vec![make_coinbase_tx(1)];
        let tx_root   = compute_tx_root(&txs);
        let block = Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    1,
                prev_hash: chain.tip_hash(),
                tx_root,
                timestamp: 1,
                nonce:     0,
            },
            transactions: txs,
        };
        chain.apply_block(block).unwrap();
        chain
    }

    fn make_tx(chain: &Chain, nf: [u8; 32], fee: u64) -> Transaction {
        Transaction::new(
            chain.ledger().root(),
            vec![nf],
            vec![[0xCC; 64]],
            vec![dummy_enc()],
            vec![],
            fee,
        )
    }

    #[test]
    fn insert_and_len() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        pool.insert(make_tx(&chain, [0x01; 32], 10), &chain).unwrap();
        pool.insert(make_tx(&chain, [0x02; 32], 20), &chain).unwrap();
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn unknown_root_rejected() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        let tx = Transaction::new([0xFF; 32], vec![[0x01; 32]], vec![[0xCC; 64]], vec![dummy_enc()], vec![], 1);
        assert!(matches!(pool.insert(tx, &chain), Err(MempoolError::UnknownRoot)));
    }

    #[test]
    fn conflict_with_pending_rejected() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        let nf = [0x42; 32];
        pool.insert(make_tx(&chain, nf, 10), &chain).unwrap();
        // Same nullifier, different fee.
        let err = pool.insert(make_tx(&chain, nf, 99), &chain);
        assert!(matches!(err, Err(MempoolError::ConflictsPending)));
    }

    #[test]
    fn already_spent_rejected() {
        let mut chain = chain_with_root();
        let nf = [0x42; 32];

        // Spend nf on-chain.
        let txs = vec![
            make_coinbase_tx(2),
            Transaction::new(chain.ledger().root(), vec![nf], vec![[0xCC; 64]], vec![dummy_enc()], vec![], 0),
        ];
        let tx_root = compute_tx_root(&txs);
        chain.apply_block(Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 2,
                prev_hash: chain.tip_hash(), tx_root, timestamp: 2, nonce: 0,
            },
            transactions: txs,
        }).unwrap();

        let mut pool = Mempool::new();
        let err = pool.insert(make_tx(&chain, nf, 1), &chain);
        assert!(matches!(err, Err(MempoolError::AlreadySpent)));
    }

    #[test]
    fn select_sorted_by_fee_descending() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        pool.insert(make_tx(&chain, [0x01; 32], 10), &chain).unwrap();
        pool.insert(make_tx(&chain, [0x02; 32], 50), &chain).unwrap();
        pool.insert(make_tx(&chain, [0x03; 32], 25), &chain).unwrap();

        let selected = pool.select(10);
        assert_eq!(selected.len(), 3);
        assert_eq!(selected[0].fee, 50);
        assert_eq!(selected[1].fee, 25);
        assert_eq!(selected[2].fee, 10);
    }

    #[test]
    fn select_respects_max_count() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        for i in 0u8..5 {
            pool.insert(make_tx(&chain, [i; 32], i as u64), &chain).unwrap();
        }
        assert_eq!(pool.select(3).len(), 3);
        assert_eq!(pool.select(100).len(), 5);
    }

    #[test]
    fn remove_confirmed_evicts_matching_txs() {
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        let tx_a = make_tx(&chain, [0xA1; 32], 10);
        let tx_b = make_tx(&chain, [0xB1; 32], 20);
        let tx_c = make_tx(&chain, [0xC1; 32], 30);
        pool.insert(tx_a.clone(), &chain).unwrap();
        pool.insert(tx_b.clone(), &chain).unwrap();
        pool.insert(tx_c.clone(), &chain).unwrap();

        // Build a fake block that confirms tx_a and tx_b.
        let txs     = vec![make_coinbase_tx(2), tx_a, tx_b];
        let tx_root = compute_tx_root(&txs);
        let block   = Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 2,
                prev_hash: chain.tip_hash(), tx_root, timestamp: 2, nonce: 0,
            },
            transactions: txs,
        };
        pool.remove_confirmed(&block);

        // Only tx_c should remain.
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.pending()[0].nullifiers[0], [0xC1; 32]);
    }

    #[test]
    fn min_fee_enforced() {
        let chain = chain_with_root();
        let mut pool = Mempool::new().with_min_fee(500);
        // Fee below min — rejected.
        let err = pool.insert(make_tx(&chain, [0x01; 32], 100), &chain);
        assert!(matches!(err, Err(MempoolError::FeeTooLow { fee: 100, min_fee: 500 })));
        // Fee at min — accepted.
        pool.insert(make_tx(&chain, [0x02; 32], 500), &chain).unwrap();
        // Fee above min — accepted.
        pool.insert(make_tx(&chain, [0x03; 32], 1000), &chain).unwrap();
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn suggested_fee_empty_pool() {
        let pool = Mempool::new().with_min_fee(1000);
        assert_eq!(pool.suggested_fee(), 1000);
    }

    #[test]
    fn suggested_fee_nonempty_pool() {
        let chain = chain_with_root();
        let mut pool = Mempool::new().with_min_fee(100);
        pool.insert(make_tx(&chain, [0x01; 32], 300), &chain).unwrap();
        pool.insert(make_tx(&chain, [0x02; 32], 500), &chain).unwrap();
        // Lowest fee is 300; suggested = 301.
        assert_eq!(pool.suggested_fee(), 301);
    }

    #[test]
    fn suggested_fee_never_below_min() {
        let chain = chain_with_root();
        let mut pool = Mempool::new().with_min_fee(1000);
        pool.insert(make_tx(&chain, [0x01; 32], 1000), &chain).unwrap();
        // Lowest fee 1000+1 = 1001 > min_fee 1000.
        assert_eq!(pool.suggested_fee(), 1001);
    }

    #[test]
    fn zero_min_fee_allows_all() {
        let chain = chain_with_root();
        let mut pool = Mempool::new(); // default min_fee = 0
        pool.insert(make_tx(&chain, [0x01; 32], 0), &chain).unwrap();
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn remove_confirmed_allows_reinsertion_after_eviction() {
        // After remove_confirmed, the pending_nullifiers set must be cleaned up
        // so that the same nullifier can be re-inserted (e.g. after a reorg).
        // But here we just confirm the slot is free for a _different_ nullifier.
        let chain = chain_with_root();
        let mut pool = Mempool::new();
        let tx_a = make_tx(&chain, [0xA1; 32], 10);
        pool.insert(tx_a.clone(), &chain).unwrap();

        let txs = vec![make_coinbase_tx(2), tx_a];
        let block = Block {
            header: BlockHeader {
                version: BLOCK_VERSION, height: 2,
                prev_hash: chain.tip_hash(), tx_root: compute_tx_root(&txs),
                timestamp: 2, nonce: 0,
            },
            transactions: txs,
        };
        pool.remove_confirmed(&block);
        assert!(pool.is_empty());

        // A new tx with a fresh nullifier can be inserted.
        pool.insert(make_tx(&chain, [0xDD; 32], 1), &chain).unwrap();
        assert_eq!(pool.len(), 1);
    }
}
