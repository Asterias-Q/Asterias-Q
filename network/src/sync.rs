// Chain synchronisation between two nodes.
//
// `sync_from` brings a behind node up to date by fetching all blocks from
// an ahead node.  It iterates from `behind.height() + 1` to `ahead.height()`
// and applies each block in order.
//
// This is a simple sequential sync.  A real implementation would pipeline
// block requests across multiple peers for throughput.

use asterias_consensus::chain::ChainError;
use asterias_consensus::snapshot::StateSnapshot;

use crate::propagation::Node;

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("chain apply failed: {0}")]
    Chain(#[from] ChainError),
    #[error("source node is missing block at height {0}")]
    MissingBlock(u64),
}

/// Bring `behind` up to the same height as `ahead` by applying blocks in order.
///
/// `ahead` must share the same genesis as `behind` (same block at height 0).
/// Returns the number of blocks applied.
pub fn sync_from(behind: &mut Node, ahead: &Node) -> Result<usize, SyncError> {
    let start = behind.height() + 1;
    let end   = ahead.height();

    if start > end {
        return Ok(0); // already up to date or ahead
    }

    let mut applied = 0;
    for h in start..=end {
        let block = ahead
            .chain()
            .get_block(h)
            .ok_or(SyncError::MissingBlock(h))?
            .clone();

        behind.chain_mut().apply_block(block)?;
        applied += 1;
    }
    Ok(applied)
}

/// Bring `behind` up to date using a pre-built snapshot plus any subsequent
/// blocks held by `ahead`.
///
/// 1. Load `snapshot` into `behind` (replaces its chain state).
/// 2. Call `sync_from` to apply any blocks that arrived after the snapshot.
///
/// Returns the number of post-snapshot blocks applied.
pub fn sync_from_snapshot(
    behind:   &mut Node,
    snapshot: StateSnapshot,
    ahead:    &Node,
) -> Result<usize, SyncError> {
    behind.load_snapshot(snapshot);
    sync_from(behind, ahead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{message::PeerId, propagation::Node};

    fn pid(b: u8) -> PeerId { PeerId([b; 32]) }

    #[test]
    fn sync_empty_to_full() {
        let mut leader = Node::new(pid(0xAA));
        leader.mine_block(1).unwrap();
        leader.mine_block(2).unwrap();
        leader.mine_block(3).unwrap();

        let mut follower = Node::new(pid(0xBB));
        let applied = sync_from(&mut follower, &leader).unwrap();

        assert_eq!(applied, 3);
        assert_eq!(follower.height(), 3);
        assert_eq!(follower.tip_hash(), leader.tip_hash());
    }

    #[test]
    fn sync_already_synced_is_noop() {
        let mut a = Node::new(pid(0xAA));
        a.mine_block(1).unwrap();

        let mut b = Node::new(pid(0xBB));
        sync_from(&mut b, &a).unwrap();

        // Syncing again should return 0.
        let applied = sync_from(&mut b, &a).unwrap();
        assert_eq!(applied, 0);
        assert_eq!(b.height(), a.height());
    }

    #[test]
    fn leader_ahead_by_one() {
        let mut leader   = Node::new(pid(0xAA));
        let mut follower = Node::new(pid(0xBB));

        leader.mine_block(1).unwrap();
        sync_from(&mut follower, &leader).unwrap();
        assert_eq!(follower.height(), 1);

        leader.mine_block(2).unwrap();
        let applied = sync_from(&mut follower, &leader).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(follower.height(), 2);
    }

    #[test]
    fn sync_carries_transactions() {
        use asterias_ledger::transaction::{EncryptedNote, Transaction};

        let mut leader = Node::new(pid(0xAA));
        let tx = Transaction::new(
            [0u8; 32], vec![[0x01u8; 32]], vec![[0x02u8; 64]],
            vec![EncryptedNote { kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12], aead_ciphertext: vec![0u8; 32] }],
            vec![], 0,
        );
        leader.submit_tx(tx);
        leader.mine_block(1).unwrap();

        let mut follower = Node::new(pid(0xBB));
        sync_from(&mut follower, &leader).unwrap();

        // 1 coinbase output + 1 user tx output
        assert_eq!(follower.chain().ledger().note_count(), 2);
    }

    // ── snapshot-based sync tests ─────────────────────────────────────────────

    #[test]
    fn snapshot_sync_reaches_same_tip() {
        let mut leader = Node::new(pid(0xAA));
        leader.mine_block(1).unwrap();
        leader.mine_block(2).unwrap();
        leader.mine_block(3).unwrap();

        // Take a snapshot at height 2, then mine one more block.
        // Follower loads the snapshot and syncs the remaining block.
        let snap = {
            let mut tmp = Node::new(pid(0xCC));
            sync_from(&mut tmp, &leader).unwrap();
            // Export snapshot at the current tip (height 3).
            tmp.export_snapshot()
        };
        assert_eq!(snap.height, 3);

        let mut follower = Node::new(pid(0xBB));
        let applied = sync_from_snapshot(&mut follower, snap, &leader).unwrap();
        // Already at height 3; nothing to apply.
        assert_eq!(applied, 0);
        assert_eq!(follower.height(), leader.height());
        assert_eq!(follower.tip_hash(), leader.tip_hash());
    }

    #[test]
    fn snapshot_then_new_blocks() {
        let mut leader = Node::new(pid(0xAA));
        leader.mine_block(1).unwrap();
        leader.mine_block(2).unwrap();

        let snap = leader.export_snapshot();
        assert_eq!(snap.height, 2);

        // Mine 2 more blocks AFTER the snapshot.
        leader.mine_block(3).unwrap();
        leader.mine_block(4).unwrap();

        let mut follower = Node::new(pid(0xBB));
        let applied = sync_from_snapshot(&mut follower, snap, &leader).unwrap();
        assert_eq!(applied, 2);
        assert_eq!(follower.height(), 4);
        assert_eq!(follower.tip_hash(), leader.tip_hash());
    }

    #[test]
    fn snapshot_ledger_state_preserved() {
        use asterias_ledger::transaction::{EncryptedNote, Transaction};

        let mut leader = Node::new(pid(0xAA));
        let tx = Transaction::new(
            [0u8; 32], vec![[0xABu8; 32]], vec![[0xCDu8; 64]],
            vec![EncryptedNote {
                kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12],
                aead_ciphertext: vec![0u8; 32],
            }],
            vec![], 0,
        );
        leader.submit_tx(tx);
        leader.mine_block(1).unwrap();

        let snap = leader.export_snapshot();
        let mut follower = Node::new(pid(0xBB));
        sync_from_snapshot(&mut follower, snap, &leader).unwrap();

        // Both leader and follower should have the same note count and root.
        assert_eq!(
            follower.chain().ledger().note_count(),
            leader.chain().ledger().note_count()
        );
        assert_eq!(
            follower.chain().ledger().root(),
            leader.chain().ledger().root()
        );
    }

    #[test]
    fn snapshot_encode_decode_roundtrip() {
        let mut leader = Node::new(pid(0xAA));
        leader.mine_block(1).unwrap();
        leader.mine_block(2).unwrap();

        let snap    = leader.export_snapshot();
        let bytes   = snap.encode();
        let decoded = asterias_consensus::snapshot::StateSnapshot::decode(&bytes).unwrap();

        assert_eq!(decoded.height,     snap.height);
        assert_eq!(decoded.tip_header, snap.tip_header);
        assert_eq!(decoded.leaf_hashes.len(), snap.leaf_hashes.len());

        // Load the decoded snapshot and verify the chain is usable.
        let mut follower = Node::new(pid(0xBB));
        follower.load_snapshot(decoded);
        assert_eq!(follower.height(), leader.height());
        assert_eq!(follower.tip_hash(), leader.tip_hash());
    }
}
