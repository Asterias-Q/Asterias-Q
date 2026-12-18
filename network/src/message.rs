// Network message types for block and transaction propagation.

use asterias_consensus::block::Block;
use asterias_consensus::snapshot::StateSnapshot;
use asterias_ledger::transaction::Transaction;

/// A unique peer identifier (32-byte hash of connection details or public key).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PeerId(pub [u8; 32]);

/// Messages exchanged between nodes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Message {
    /// Announce a new block tip (sent after mining or receiving a valid block).
    BlockAnnounce {
        height: u64,
        hash:   [u8; 32],
    },
    /// Request a full block by hash.
    BlockRequest {
        hash: [u8; 32],
    },
    /// Response carrying a full block (or None if not found).
    BlockResponse {
        block: Option<Block>,
    },
    /// Announce a pending transaction by hash.
    TxAnnounce {
        tx_hash: [u8; 32],
    },
    /// Request a full transaction by hash.
    TxRequest {
        tx_hash: [u8; 32],
    },
    /// Response carrying a pending transaction.
    TxResponse {
        tx: Option<Transaction>,
    },
    /// Announce current chain height (used for initial handshake / sync).
    StatusUpdate {
        height:   u64,
        tip_hash: [u8; 32],
    },
    /// Request up to SYNC_BATCH_SIZE consecutive blocks starting after `from_height`.
    GetBlocks {
        from_height: u64,
    },
    /// Response to GetBlocks: a batch of consecutive blocks.
    /// Empty vec means the requester is already at the tip.
    BlocksBatch {
        blocks: Vec<Block>,
    },
    /// Request the peer's current UTXO snapshot (sent by fresh nodes at height 0).
    GetSnapshot,
    /// Response carrying the peer's latest UTXO snapshot.
    SnapshotResponse {
        snapshot: StateSnapshot,
    },
    /// Request the peer's known peer addresses (peer exchange).
    GetPeers,
    /// Response: up to 50 known peer addresses.
    PeersResponse {
        addrs: Vec<std::net::SocketAddr>,
    },
}
