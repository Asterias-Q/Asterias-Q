// Block builder: assembles a candidate block from pending transactions.
//
// Flow:
//   1. Prepend a coinbase transaction for the new block height.
//   2. Append the caller-supplied transactions (from Mempool::select).
//   3. Compute tx_root over all transactions.
//   4. Assemble the BlockHeader (version, height, prev_hash, tx_root, timestamp).
//   5. Run pow::mine to find a nonce satisfying chain.difficulty().
//
// The returned block passes Chain::apply_block validation without further changes.
// With difficulty = 0 (devnet default), mine() returns immediately.

use std::time::{SystemTime, UNIX_EPOCH};

use asterias_ledger::transaction::Transaction;

use crate::block::{Block, BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx};
use crate::chain::Chain;
use crate::pow::mine;

/// Build a candidate block from `transactions` using the current chain tip.
///
/// Prepends a coinbase tx, computes the tx root, then mines to satisfy
/// `chain.difficulty()`.  Pass `timestamp = 0` to use the current wall clock
/// (seconds since Unix epoch); pass any non-zero value to override.
///
/// The returned block is ready for `Chain::apply_block`.  On success, call
/// `Mempool::remove_confirmed(block)` to evict included transactions.
pub fn build_block(
    chain:        &Chain,
    transactions: Vec<Transaction>,
    timestamp:    u64,
) -> Block {
    let next_height = chain.height() + 1;

    let ts = if timestamp == 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    } else {
        timestamp
    };

    let coinbase   = make_coinbase_tx(next_height);
    let mut all_txs = vec![coinbase];
    all_txs.extend(transactions);
    let tx_root = compute_tx_root(&all_txs);

    let mut header = BlockHeader {
        version:   BLOCK_VERSION,
        height:    next_height,
        prev_hash: chain.tip_hash(),
        tx_root,
        timestamp: ts,
        nonce:     0,
    };

    mine(&mut header, chain.difficulty());

    Block { header, transactions: all_txs }
}

/// Build a candidate block using a caller-supplied coinbase transaction.
///
/// Used by the node when a miner key is configured to create a real coinbase note.
/// The `coinbase` transaction must already be a valid coinbase for `chain.height() + 1`.
pub fn build_block_with_coinbase(
    chain:        &Chain,
    coinbase:     Transaction,
    transactions: Vec<Transaction>,
    timestamp:    u64,
) -> Block {
    let next_height = chain.height() + 1;
    let ts = if timestamp == 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    } else {
        timestamp
    };

    let mut all_txs = vec![coinbase];
    all_txs.extend(transactions);
    let tx_root = compute_tx_root(&all_txs);

    let mut header = BlockHeader {
        version:   BLOCK_VERSION,
        height:    next_height,
        prev_hash: chain.tip_hash(),
        tx_root,
        timestamp: ts,
        nonce:     0,
    };
    mine(&mut header, chain.difficulty());
    Block { header, transactions: all_txs }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::is_coinbase;
    use crate::pow::check_pow;

    fn empty_chain() -> Chain { Chain::new() }

    #[test]
    fn build_block_has_correct_height() {
        let chain = empty_chain();
        let block = build_block(&chain, vec![], 1);
        assert_eq!(block.header.height, 1);
    }

    #[test]
    fn build_block_links_to_tip() {
        let chain = empty_chain();
        let block = build_block(&chain, vec![], 1);
        assert_eq!(block.header.prev_hash, chain.tip_hash());
    }

    #[test]
    fn build_block_always_has_coinbase_first() {
        let chain = empty_chain();
        let block = build_block(&chain, vec![], 1);
        assert!(is_coinbase(&block.transactions[0], 1));
    }

    #[test]
    fn build_block_includes_supplied_transactions() {
        let chain = empty_chain();
        let root  = chain.ledger().root();
        let tx = Transaction::new(
            root, vec![[0x01; 32]], vec![[0xCC; 64]],
            vec![asterias_ledger::transaction::EncryptedNote {
                kem_ciphertext: vec![0; 1568], nonce: [0; 12], aead_ciphertext: vec![0; 48],
            }],
            vec![], 5,
        );
        let block = build_block(&chain, vec![tx], 1);
        // coinbase + user tx
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.transactions[1].fee, 5);
    }

    #[test]
    fn build_block_tx_root_matches() {
        let chain = empty_chain();
        let block = build_block(&chain, vec![], 1);
        assert_eq!(block.header.tx_root, compute_tx_root(&block.transactions));
    }

    #[test]
    fn built_block_passes_apply_block() {
        let mut chain = empty_chain();
        let block = build_block(&chain, vec![], 1);
        chain.apply_block(block).expect("built block should be accepted");
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn satisfies_difficulty() {
        let chain = empty_chain();
        // difficulty = 0 (default) — any hash passes, nonce = 0.
        let block = build_block(&chain, vec![], 1);
        assert!(check_pow(&block.hash(), chain.difficulty()));
    }

    #[test]
    fn sequential_blocks_accepted() {
        let mut chain = empty_chain();
        for ts in 1u64..=5 {
            let block = build_block(&chain, vec![], ts);
            chain.apply_block(block).unwrap_or_else(|e| panic!("block {ts}: {e}"));
        }
        assert_eq!(chain.height(), 5);
    }
}
