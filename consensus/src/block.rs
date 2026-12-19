// Block structure for Asterias-Q.
//
// A block is a header + ordered list of transactions.  The header commits to:
//   - chain position (height, prev_hash)
//   - transaction set (tx_root — flat SHAKE256 over tx hashes)
//   - wall-clock time (timestamp, seconds since Unix epoch)
//   - proof-of-work witness (nonce)
//
// Block hashes and transaction hashes all use SHAKE256 (§3: no ECC, no SHA-2).

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use asterias_ledger::transaction::{EncryptedNote, Transaction};
use asterias_ledger::tree::note_value_leaf;

pub const BLOCK_VERSION: u8 = 0;

/// Base monetary unit: nAQ (nano-AQ). 1 AQ = 1_000_000_000 nAQ.
pub const INITIAL_REWARD: u64 = 50_000_000_000; // 50 AQ
pub const HALVING_INTERVAL: u64 = 210_000;       // blocks (~4 years at 1 min/block)

/// Block subsidy at `height`. Halves every HALVING_INTERVAL blocks.
/// Minimum 1 nAQ (tail emission prevents the network from going feeless).
pub fn block_reward(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= 64 { return 1; }
    (INITIAL_REWARD >> halvings).max(1)
}

/// Fixed-size block header (committed on-chain).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockHeader {
    pub version:   u8,
    /// Chain height: genesis = 0.
    pub height:    u64,
    /// Hash of the previous block header ([0;32] for genesis).
    pub prev_hash: [u8; 32],
    /// Flat SHAKE256 root over all transaction hashes in this block.
    pub tx_root:   [u8; 32],
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// PoW nonce.
    pub nonce:     u64,
}

/// A complete block: header + transactions.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Block {
    pub header:       BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> [u8; 32] {
        block_hash(&self.header)
    }
}

/// SHAKE256 hash of a block header (canonical 82-byte encoding).
pub fn block_hash(h: &BlockHeader) -> [u8; 32] {
    let mut shake = Shake256::default();
    shake.update(b"asterias-q:block-header:v0");
    shake.update(&[h.version]);
    shake.update(&h.height.to_le_bytes());
    shake.update(&h.prev_hash);
    shake.update(&h.tx_root);
    shake.update(&h.timestamp.to_le_bytes());
    shake.update(&h.nonce.to_le_bytes());
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// SHAKE256 hash of a single transaction (over nullifiers and output commitments).
pub fn tx_hash(tx: &Transaction) -> [u8; 32] {
    let mut shake = Shake256::default();
    shake.update(b"asterias-q:tx:v0");
    for nf in &tx.nullifiers {
        shake.update(nf);
    }
    for oc in &tx.output_commitments {
        shake.update(oc);
    }
    shake.update(&tx.fee.to_le_bytes());
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// Compute the tx_root for a block: SHAKE256 over all transaction hashes.
/// An empty transaction list produces a fixed all-zero root.
pub fn compute_tx_root(txs: &[Transaction]) -> [u8; 32] {
    if txs.is_empty() {
        return [0u8; 32];
    }
    let mut shake = Shake256::default();
    shake.update(b"asterias-q:tx-root:v0");
    for tx in txs {
        shake.update(&tx_hash(tx));
    }
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// Deterministic coinbase nullifier for a block at `height`.
///
/// Each height produces a unique value: `SHAKE256("asterias-q:coinbase:v0" || height_le)`.
/// Recording it in the nullifier set prevents duplicate coinbases across forks at the
/// same height from being replayed into a single chain.
pub fn coinbase_nullifier(height: u64) -> [u8; 32] {
    let mut shake = Shake256::default();
    shake.update(b"asterias-q:coinbase:v0");
    shake.update(&height.to_le_bytes());
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// Return true if `tx` is a structurally valid coinbase for block at `height`.
///
/// A coinbase has exactly one nullifier equal to `coinbase_nullifier(height)`,
/// at least one output commitment, and a first output leaf hash that encodes
/// exactly `block_reward(height)` against the first output commitment.
pub fn is_coinbase(tx: &Transaction, height: u64) -> bool {
    if tx.nullifiers.len() != 1 { return false; }
    if tx.nullifiers[0] != coinbase_nullifier(height) { return false; }
    if tx.output_commitments.is_empty() { return false; }
    let Some(&leaf) = tx.output_leaf_hashes.first() else { return false; };
    leaf == note_value_leaf(block_reward(height), &tx.output_commitments[0])
}

/// Build a minimal coinbase transaction for `height`.
///
/// The output commitment is an all-zero placeholder suitable for the devnet and
/// tests.  A production miner derives a real commitment from their wallet key and
/// the actual reward note.  The leaf hash encodes the block reward so that
/// `is_coinbase` can verify the value without reading a plaintext field.
pub fn make_coinbase_tx(height: u64) -> Transaction {
    let commitment = [0u8; 64];
    let leaf_hash  = note_value_leaf(block_reward(height), &commitment);
    Transaction::new(
        [0u8; 32],
        vec![coinbase_nullifier(height)],
        vec![commitment],
        vec![EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 48],
        }],
        vec![],
        0,
    ).with_output_leaf_hashes(vec![leaf_hash])
}

/// Build a genesis block (height 0, no transactions, prev_hash = [0;32]).
pub fn genesis_block(timestamp: u64) -> Block {
    let header = BlockHeader {
        version:   BLOCK_VERSION,
        height:    0,
        prev_hash: [0u8; 32],
        tx_root:   [0u8; 32],
        timestamp,
        nonce:     0,
    };
    Block { header, transactions: vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_hash_is_deterministic() {
        let b1 = genesis_block(0);
        let b2 = genesis_block(0);
        assert_eq!(b1.hash(), b2.hash());
    }

    #[test]
    fn different_timestamps_different_hashes() {
        let b1 = genesis_block(0);
        let b2 = genesis_block(1);
        assert_ne!(b1.hash(), b2.hash());
    }

    #[test]
    fn tx_root_empty_is_zeros() {
        assert_eq!(compute_tx_root(&[]), [0u8; 32]);
    }

    #[test]
    fn tx_root_changes_with_transactions() {
        use asterias_ledger::transaction::EncryptedNote;
        let tx = Transaction::new(
            [0u8; 32],
            vec![[0x01u8; 32]],
            vec![[0x02u8; 64]],
            vec![EncryptedNote { kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12], aead_ciphertext: vec![0u8; 32] }],
            vec![],
            0,
        );
        let root = compute_tx_root(&[tx]);
        assert_ne!(root, [0u8; 32]);
    }

    #[test]
    fn block_reward_initial() {
        assert_eq!(block_reward(0), INITIAL_REWARD);
        assert_eq!(block_reward(HALVING_INTERVAL - 1), INITIAL_REWARD);
    }

    #[test]
    fn block_reward_first_halving() {
        assert_eq!(block_reward(HALVING_INTERVAL), INITIAL_REWARD / 2);
    }

    #[test]
    fn block_reward_tail_emission() {
        assert_eq!(block_reward(u64::MAX), 1);
    }

    #[test]
    fn coinbase_has_correct_reward() {
        let tx = make_coinbase_tx(0);
        let expected = note_value_leaf(block_reward(0), &tx.output_commitments[0]);
        assert_eq!(tx.output_leaf_hashes[0], expected);
        assert!(is_coinbase(&tx, 0));
    }

    #[test]
    fn coinbase_reward_halves() {
        let tx_after = make_coinbase_tx(HALVING_INTERVAL);
        assert!(is_coinbase(&tx_after, HALVING_INTERVAL));
        // Wrong height → wrong expected leaf → fails is_coinbase.
        assert!(!is_coinbase(&tx_after, 0));
    }

    #[test]
    fn block_hash_changes_with_nonce() {
        let mut h = genesis_block(0).header;
        let hash0 = block_hash(&h);
        h.nonce = 1;
        let hash1 = block_hash(&h);
        assert_ne!(hash0, hash1);
    }
}
