// Property-based tests for chain construction.
//
// These tests use proptest to generate arbitrary sequences of block operations
// and verify invariants that must hold regardless of input:
//   1. Height is strictly monotonic (each apply_block increments by 1)
//   2. Replay (from_blocks) always produces an identical chain state
//   3. A block with a tampered tx_root is always rejected
//   4. A block with a tampered prev_hash is always rejected
//   5. Double-spending a nullifier is always rejected
//   6. The ledger note_count equals the total output_commitments across all blocks

use proptest::prelude::*;

use asterias_consensus::{
    block::{Block, BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx},
    chain::Chain,
};
use asterias_ledger::transaction::{EncryptedNote, Transaction};

// ── Helpers ──────────────────────────────────────────────────────────────────

fn dummy_enc() -> EncryptedNote {
    EncryptedNote {
        kem_ciphertext:  vec![0u8; 1568],
        nonce:           [0u8; 12],
        aead_ciphertext: vec![0u8; 32],
    }
}

/// Build a valid next block for `chain` using a unique nullifier/commitment seed.
///
/// Always starts with a coinbase; `seed` determines the subsequent user transaction.
fn valid_block(chain: &Chain, seed: u8, timestamp: u64) -> Block {
    let next_height = chain.height() + 1;
    let nf = [seed; 32];
    let oc = [(seed.wrapping_add(100)); 64];
    let user_tx = Transaction::new(
        [0u8; 32], vec![nf], vec![oc], vec![dummy_enc()], vec![], 0,
    );
    let txs = vec![make_coinbase_tx(next_height), user_tx];
    Block {
        header: BlockHeader {
            version:   BLOCK_VERSION,
            height:    next_height,
            prev_hash: chain.tip_hash(),
            tx_root:   compute_tx_root(&txs),
            timestamp,
            nonce:     0,
        },
        transactions: txs,
    }
}

// ── Property tests ────────────────────────────────────────────────────────────

proptest! {
    /// Height is strictly monotonic: applying N valid blocks yields height N.
    #[test]
    fn prop_height_monotonic(n in 1usize..=20) {
        let mut chain = Chain::new();
        for i in 0..n {
            let b = valid_block(&chain, i as u8, i as u64);
            chain.apply_block(b).unwrap();
        }
        prop_assert_eq!(chain.height() as usize, n);
    }

    /// Replay (from_blocks) produces the same tip hash and note count.
    #[test]
    fn prop_replay_idempotent(n in 1usize..=15) {
        let mut chain = Chain::new();
        for i in 0..n {
            let b = valid_block(&chain, i as u8, i as u64);
            chain.apply_block(b).unwrap();
        }

        let replayed = Chain::from_blocks(chain.blocks().to_vec()).unwrap();
        prop_assert_eq!(replayed.height(),              chain.height());
        prop_assert_eq!(replayed.tip_hash(),            chain.tip_hash());
        prop_assert_eq!(replayed.ledger().note_count(), chain.ledger().note_count());
    }

    /// note_count equals total output_commitments applied across all blocks.
    #[test]
    fn prop_note_count_matches_outputs(n in 1usize..=20) {
        let mut chain = Chain::new();
        let mut expected_notes: u64 = 0;
        for i in 0..n {
            let b = valid_block(&chain, i as u8, i as u64);
            expected_notes += b.transactions.iter()
                .map(|tx| tx.output_commitments.len() as u64)
                .sum::<u64>();
            chain.apply_block(b).unwrap();
        }
        prop_assert_eq!(chain.ledger().note_count(), expected_notes);
    }

    /// A block with a tampered tx_root is always rejected.
    #[test]
    fn prop_tampered_tx_root_rejected(n in 0usize..=10, seed in 0u8..200u8) {
        let mut chain = Chain::new();
        for i in 0..n {
            let b = valid_block(&chain, i as u8, i as u64);
            chain.apply_block(b).unwrap();
        }
        let mut bad = valid_block(&chain, seed, 0);
        bad.header.tx_root = [0xFFu8; 32]; // tamper
        prop_assert!(chain.apply_block(bad).is_err());
        // Chain height must be unchanged.
        prop_assert_eq!(chain.height() as usize, n);
    }

    /// A block with a wrong prev_hash is always rejected.
    #[test]
    fn prop_wrong_prev_hash_rejected(n in 0usize..=10, seed in 0u8..200u8) {
        let mut chain = Chain::new();
        for i in 0..n {
            let b = valid_block(&chain, i as u8, i as u64);
            chain.apply_block(b).unwrap();
        }
        let txs = vec![];
        let bad = Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    chain.height() + 1,
                prev_hash: [seed; 32], // wrong (unless it accidentally matches)
                tx_root:   compute_tx_root(&txs),
                timestamp: 0,
                nonce:     0,
            },
            transactions: txs,
        };
        // Only reject if the random seed doesn't happen to equal the real tip hash.
        if [seed; 32] != chain.tip_hash() {
            prop_assert!(chain.apply_block(bad).is_err());
        }
    }

    /// Re-using a nullifier in a later block is always rejected.
    #[test]
    fn prop_double_spend_rejected(n in 1usize..=10) {
        let mut chain = Chain::new();
        // Apply n blocks with seeds 1..=n.
        for i in 1..=n {
            let b = valid_block(&chain, i as u8, i as u64);
            chain.apply_block(b).unwrap();
        }
        // Try to re-spend the nullifier from block 1's user tx.
        let spent_seed = 1u8;
        let nf = [spent_seed; 32];
        let oc = [200u8; 64];
        let double_spend = Transaction::new(
            [0u8; 32], vec![nf], vec![oc], vec![dummy_enc()], vec![], 0,
        );
        let next_height = chain.height() + 1;
        // The block must have a valid coinbase first; then the double-spend tx.
        let txs = vec![make_coinbase_tx(next_height), double_spend];
        let bad = Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    next_height,
                prev_hash: chain.tip_hash(),
                tx_root:   compute_tx_root(&txs),
                timestamp: 0,
                nonce:     0,
            },
            transactions: txs,
        };
        prop_assert!(chain.apply_block(bad).is_err());
    }
}
