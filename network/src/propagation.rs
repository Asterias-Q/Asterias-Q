// Block and transaction propagation.
//
// A `Node` wraps a `Chain` and a pending transaction mempool.  It processes
// inbound `Message`s and returns a list of outbound `(PeerId, Message)` pairs
// to deliver to other nodes.
//
// The in-process simulation is single-threaded and deterministic — suitable
// for property tests and the local devnet.  A real implementation would
// drive this logic from an async network runtime.

use std::collections::HashMap;

use asterias_consensus::{
    block::{Block, BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx},
    chain::{Chain, ChainError},
    snapshot::StateSnapshot,
};
use asterias_ledger::transaction::Transaction;

use crate::{
    message::{Message, PeerId},
    peer::{PeerInfo, PeerStore},
};

/// A single network node: a chain tip + peer view + pending mempool.
pub struct Node {
    pub id:    PeerId,
    chain:     Chain,
    peers:     PeerStore,
    /// Pending transactions not yet included in a block.
    mempool:   HashMap<[u8; 32], Transaction>,
    /// Blocks received but not yet appended (waiting for parent).
    orphans:   HashMap<[u8; 32], Block>,
}

impl Node {
    pub fn new(id: PeerId) -> Self {
        Self {
            id,
            chain:   Chain::new(),
            peers:   PeerStore::new(),
            mempool: HashMap::new(),
            orphans: HashMap::new(),
        }
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    pub fn chain_mut(&mut self) -> &mut Chain {
        &mut self.chain
    }

    /// Export a snapshot of the current UTXO state.
    pub fn export_snapshot(&self) -> StateSnapshot {
        self.chain.snapshot()
    }

    /// Replace this node's chain state with the given snapshot.
    /// Any previously queued orphan blocks are cleared.
    /// Call `sync_from` afterward to apply blocks that arrived after the snapshot.
    pub fn load_snapshot(&mut self, snap: StateSnapshot) {
        self.chain   = Chain::from_snapshot(snap);
        self.orphans.clear();
    }

    pub fn height(&self) -> u64 {
        self.chain.height()
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        self.chain.tip_hash()
    }

    /// Connect this node to a peer (adds peer to our store).
    pub fn add_peer(&mut self, info: PeerInfo) {
        self.peers.add(info);
    }

    /// Add a transaction to the mempool.
    pub fn submit_tx(&mut self, tx: Transaction) -> [u8; 32] {
        use asterias_consensus::block::tx_hash;
        let h = tx_hash(&tx);
        self.mempool.insert(h, tx);
        h
    }

    /// Mine a new block containing all current mempool transactions.
    ///
    /// A coinbase transaction is always prepended as the first transaction.
    /// Uses difficulty = 0 (any nonce valid) for the local devnet.
    /// Returns the new block and outbound messages (BlockAnnounce to all peers).
    pub fn mine_block(
        &mut self,
        timestamp: u64,
    ) -> Result<(Block, Vec<(PeerId, Message)>), ChainError> {
        let next_height = self.chain.height() + 1;
        let mut txs = vec![make_coinbase_tx(next_height)];
        txs.extend(self.mempool.values().cloned());
        let tx_root = compute_tx_root(&txs);

        let block = Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    next_height,
                prev_hash: self.chain.tip_hash(),
                tx_root,
                timestamp,
                nonce:     0, // difficulty = 0
            },
            transactions: txs,
        };

        self.chain.apply_block(block.clone())?;
        self.mempool.clear();

        let announce = Message::BlockAnnounce {
            height: self.chain.height(),
            hash:   self.chain.tip_hash(),
        };
        let msgs = self
            .peers
            .all()
            .map(|p| (p.id.clone(), announce.clone()))
            .collect();

        Ok((block, msgs))
    }

    /// Process an inbound message from `sender`.
    ///
    /// Returns zero or more `(PeerId, Message)` pairs to send out.
    pub fn handle(&mut self, sender: PeerId, msg: Message) -> Vec<(PeerId, Message)> {
        match msg {
            Message::StatusUpdate { height, tip_hash } => {
                self.peers.update_tip(&sender, height, tip_hash);
                vec![]
            }

            Message::BlockAnnounce { height, hash } => {
                self.peers.update_tip(&sender, height, hash);
                // If we don't have this block and it's ahead of us, request it.
                if height > self.chain.height() {
                    vec![(sender, Message::BlockRequest { hash })]
                } else {
                    vec![]
                }
            }

            Message::BlockRequest { hash } => {
                let block = self
                    .chain
                    .blocks()
                    .iter()
                    .find(|b| b.hash() == hash)
                    .cloned();
                vec![(sender, Message::BlockResponse { block })]
            }

            Message::BlockResponse { block: Some(block) } => {
                let mut out = Vec::new();
                match self.chain.apply_block(block.clone()) {
                    Ok(()) => {
                        // Announce our new tip to all peers.
                        let ann = Message::BlockAnnounce {
                            height: self.chain.height(),
                            hash:   self.chain.tip_hash(),
                        };
                        for p in self.peers.all() {
                            if p.id != sender {
                                out.push((p.id.clone(), ann.clone()));
                            }
                        }
                    }
                    Err(ChainError::WrongHeight { .. }) => {
                        // We may need a parent block first; stash as orphan.
                        self.orphans.insert(block.hash(), block);
                    }
                    Err(_) => {} // invalid block — drop silently
                }
                out
            }

            Message::BlockResponse { block: None } => vec![],

            Message::TxAnnounce { tx_hash } => {
                if !self.mempool.contains_key(&tx_hash) {
                    vec![(sender, Message::TxRequest { tx_hash })]
                } else {
                    vec![]
                }
            }

            Message::TxRequest { tx_hash } => {
                let tx = self.mempool.get(&tx_hash).cloned();
                vec![(sender, Message::TxResponse { tx })]
            }

            Message::TxResponse { tx: Some(tx) } => {
                use asterias_consensus::block::tx_hash;
                self.mempool.insert(tx_hash(&tx), tx);
                vec![]
            }

            Message::TxResponse { tx: None } => vec![],

            // Chain sync and peer exchange messages are handled by the node layer.
            Message::GetBlocks { .. }
            | Message::BlocksBatch { .. }
            | Message::GetSnapshot
            | Message::SnapshotResponse { .. }
            | Message::GetPeers
            | Message::PeersResponse { .. } => vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(b: u8) -> PeerId { PeerId([b; 32]) }

    fn make_node(b: u8) -> Node {
        Node::new(pid(b))
    }

    fn connect(a: &mut Node, b: &mut Node) {
        a.add_peer(PeerInfo { id: b.id.clone(), height: b.height(), tip_hash: b.tip_hash() });
        b.add_peer(PeerInfo { id: a.id.clone(), height: a.height(), tip_hash: a.tip_hash() });
    }

    #[test]
    fn mine_advances_height() {
        let mut node = make_node(0xAA);
        node.mine_block(1).unwrap();
        assert_eq!(node.height(), 1);
    }

    #[test]
    fn block_announce_triggers_request() {
        let mut receiver = make_node(0xBB);
        let sender_id = pid(0xAA);
        receiver.add_peer(PeerInfo { id: sender_id.clone(), height: 0, tip_hash: [0u8; 32] });

        let msgs = receiver.handle(
            sender_id.clone(),
            Message::BlockAnnounce { height: 1, hash: [0x01u8; 32] },
        );
        assert_eq!(msgs.len(), 1);
        assert!(matches!(msgs[0].1, Message::BlockRequest { .. }));
    }

    #[test]
    fn block_response_advances_chain() {
        let mut miner  = make_node(0xAA);
        let mut syncer = make_node(0xBB);
        connect(&mut miner, &mut syncer);

        let (block, _) = miner.mine_block(1).unwrap();

        // Syncer receives the block directly.
        syncer.handle(miner.id.clone(), Message::BlockResponse { block: Some(block) });
        assert_eq!(syncer.height(), 1);
        assert_eq!(syncer.tip_hash(), miner.tip_hash());
    }

    #[test]
    fn mempool_cleared_after_mine() {
        use asterias_ledger::transaction::{EncryptedNote, Transaction};
        let mut node = make_node(0xAA);
        let tx = Transaction::new(
            [0u8; 32], vec![[0x01u8; 32]], vec![[0x02u8; 64]],
            vec![EncryptedNote { kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12], aead_ciphertext: vec![0u8; 32] }],
            vec![], 0,
        );
        node.submit_tx(tx);
        node.mine_block(1).unwrap();
        assert_eq!(node.mempool.len(), 0);
        // 1 coinbase output + 1 user tx output
        assert_eq!(node.chain().ledger().note_count(), 2);
    }
}
