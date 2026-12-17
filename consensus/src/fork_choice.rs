// Fork-choice rule: longest chain wins.
//
// When two chains have equal height, the chain whose tip hash is
// lexicographically smaller wins (deterministic tiebreak — no randomness).
//
// This is a placeholder for a proper accumulated-work comparison once PoW
// difficulty adjustment is implemented.

use crate::chain::Chain;

/// Given a slice of chains (all sharing the same genesis), return the index
/// of the chain that should be the canonical tip.
///
/// Returns `None` only if `chains` is empty.
pub fn select_chain(chains: &[Chain]) -> Option<usize> {
    if chains.is_empty() {
        return None;
    }
    let mut best = 0;
    for (i, chain) in chains.iter().enumerate().skip(1) {
        if is_heavier(chain, &chains[best]) {
            best = i;
        }
    }
    Some(best)
}

/// True if `candidate` should displace `current` as the canonical tip.
pub fn is_heavier(candidate: &Chain, current: &Chain) -> bool {
    let ch = candidate.height();
    let cur = current.height();
    if ch != cur {
        return ch > cur;
    }
    // Equal height: smaller tip hash wins (lexicographic).
    candidate.tip_hash() < current.tip_hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx, Block};

    fn coinbase_block(chain: &Chain, timestamp: u64) -> Block {
        let next_height = chain.height() + 1;
        let txs = vec![make_coinbase_tx(next_height)];
        let tx_root = compute_tx_root(&txs);
        Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    next_height,
                prev_hash: chain.tip_hash(),
                tx_root,
                timestamp,
                nonce:     0,
            },
            transactions: txs,
        }
    }

    fn advance(chain: &mut Chain, n: u64) {
        for i in 0..n {
            chain.apply_block(coinbase_block(chain, i)).unwrap();
        }
    }

    #[test]
    fn longer_chain_wins() {
        let mut short = Chain::new();
        let mut long  = Chain::new();
        advance(&mut short, 2);
        advance(&mut long, 3);
        let idx = select_chain(&[short, long]).unwrap();
        assert_eq!(idx, 1);
    }

    #[test]
    fn single_chain_always_selected() {
        let chain = Chain::new();
        assert_eq!(select_chain(&[chain]).unwrap(), 0);
    }

    #[test]
    fn empty_slice_returns_none() {
        assert!(select_chain(&[]).is_none());
    }

    #[test]
    fn equal_height_deterministic() {
        // Two chains of same height with different timestamps → different hashes.
        // The coinbase nullifier is the same for both (height 1), but block hashes
        // differ because timestamps differ.
        let mut a = Chain::new();
        let mut b = Chain::new();
        a.apply_block(coinbase_block(&a, 0)).unwrap();
        b.apply_block(coinbase_block(&b, 1)).unwrap(); // different timestamp
        let idx1 = select_chain(&[a, b]).unwrap();

        let mut a2 = Chain::new();
        let mut b2 = Chain::new();
        a2.apply_block(coinbase_block(&a2, 0)).unwrap();
        b2.apply_block(coinbase_block(&b2, 1)).unwrap();
        let idx2 = select_chain(&[a2, b2]).unwrap();

        assert_eq!(idx1, idx2);
    }
}
