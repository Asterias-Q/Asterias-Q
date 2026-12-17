// UTXO state snapshot — allows a joining node to skip full block replay.
//
// A `StateSnapshot` captures the complete UTXO set at a given block height:
//   • Merkle tree: stored as ordered Poseidon2 leaf hashes (level-0 nodes).
//     The full tree is rebuilt from these by calling `insert_leaf` in order.
//   • Nullifier set: stored as the insertion-ordered nullifier list.
//     The in-memory HashSet is rebuilt from this.
//   • Tip header: preserved for hash-chain continuity (new blocks must
//     reference `tip_hash` as their `prev_hash`).
//   • Difficulty: carried so the first adjustment window is correct.
//
// Snapshots do not include block bodies.  A node loaded from a snapshot can
// accept new blocks normally.  Difficulty adjustments whose window spans the
// snapshot boundary are silently skipped (the snapshot difficulty is used).
//
// ── Serialization ─────────────────────────────────────────────────────────────
// `StateSnapshot::encode` / `StateSnapshot::decode` use `postcard` — compact
// and deterministic.  Encoded size ≈ 32·N + 32·M + 48 bytes overhead, where
// N = note count and M = nullifier count.

use crate::block::BlockHeader;

/// A portable snapshot of the UTXO set at a given block height.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StateSnapshot {
    /// Height of the tip block when this snapshot was taken.
    pub height: u64,
    /// Header of the tip block.  Preserves `prev_hash` continuity for new
    /// blocks and lets the receiver verify the snapshot matches a known hash.
    pub tip_header: BlockHeader,
    /// Poseidon2 leaf hashes (level-0 Merkle tree nodes) in insertion order.
    pub leaf_hashes: Vec<[u8; 32]>,
    /// Spent nullifiers in insertion order.
    pub nullifiers: Vec<[u8; 32]>,
    /// PoW difficulty at the snapshot height.
    pub difficulty: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("restored chain tip hash does not match snapshot tip_header")]
    TipHashMismatch,
    #[error("snapshot leaf count does not match restored note count")]
    NoteCountMismatch,
    #[error("snapshot nullifier count does not match restored set size")]
    NullifierCountMismatch,
}

impl StateSnapshot {
    /// Encode to bytes using postcard.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("StateSnapshot serialization")
    }

    /// Decode from bytes previously produced by [`encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    /// Encoded byte length.
    pub fn encoded_len(&self) -> usize {
        self.encode().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{
        make_coinbase_tx, compute_tx_root, Block, BlockHeader, BLOCK_VERSION,
    };
    use crate::chain::Chain;

    fn coinbase_block(chain: &Chain, ts: u64) -> Block {
        let h = chain.height() + 1;
        let txs = vec![make_coinbase_tx(h)];
        Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    h,
                prev_hash: chain.tip_hash(),
                tx_root:   compute_tx_root(&txs),
                timestamp: ts,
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
    fn snapshot_encode_decode_roundtrip() {
        let mut chain = Chain::new();
        advance(&mut chain, 3);
        let snap  = chain.snapshot();
        let bytes = snap.encode();
        let dec   = StateSnapshot::decode(&bytes).unwrap();
        assert_eq!(dec.height,     3);
        assert_eq!(dec.tip_header, chain.tip().header);
        assert_eq!(dec.leaf_hashes.len(), snap.leaf_hashes.len());
        assert_eq!(dec.nullifiers.len(),  snap.nullifiers.len());
    }

    #[test]
    fn from_snapshot_height_and_root_match() {
        let mut chain = Chain::new();
        advance(&mut chain, 5);
        let snap      = chain.snapshot();
        let restored  = Chain::from_snapshot(snap);
        assert_eq!(restored.height(),   chain.height());
        assert_eq!(restored.tip_hash(), chain.tip_hash());
        assert_eq!(restored.ledger().root(), chain.ledger().root());
    }

    #[test]
    fn from_snapshot_note_and_nullifier_counts_match() {
        let mut chain = Chain::new();
        advance(&mut chain, 4);
        let restored = Chain::from_snapshot(chain.snapshot());
        assert_eq!(
            restored.ledger().note_count(),
            chain.ledger().note_count()
        );
        assert_eq!(
            restored.ledger().nullifiers.len(),
            chain.ledger().nullifiers.len()
        );
    }

    #[test]
    fn from_snapshot_accepts_next_block() {
        let mut chain = Chain::new();
        advance(&mut chain, 3);
        let next = coinbase_block(&chain, 99);

        let mut restored = Chain::from_snapshot(chain.snapshot());
        restored.apply_block(next).expect("first block after snapshot");
        assert_eq!(restored.height(), 4);
    }

    #[test]
    fn verify_snapshot_passes_own_chain() {
        let mut chain = Chain::new();
        advance(&mut chain, 2);
        chain.verify_snapshot(&chain.snapshot())
            .expect("own snapshot must verify");
    }

    #[test]
    fn encoded_len_matches_actual() {
        let mut chain = Chain::new();
        advance(&mut chain, 2);
        let snap = chain.snapshot();
        assert_eq!(snap.encoded_len(), snap.encode().len());
    }
}
