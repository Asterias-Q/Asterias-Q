// AsteriasNode: shared mutable state for the long-running node process.
//
// All async tasks (P2P, RPC, miner) share a single Arc<Mutex<AsteriasNode>>.
// The lock should be held briefly: grab state, compute, release, then do I/O.

use std::path::PathBuf;

use asterias_consensus::{
    block::{Block, block_reward, coinbase_nullifier, tx_hash},
    block_builder,
    chain::{Chain, ChainError},
    mempool::{Mempool, MempoolError},
};
use asterias_ledger::transaction::Transaction;
use asterias_network::message::Message;

use crate::persist;

/// Build a real coinbase transaction encrypted to the miner's wallet seed.
///
/// Uses the same `MasterSeed` key derivation and 2-step encryption protocol as
/// the CLI wallet so that `asterias-cli sync` can discover and spend the note.
fn make_miner_coinbase_tx(height: u64, seed: &[u8; 32]) -> Transaction {
    use rand_core::{OsRng, RngCore};
    use asterias_crypto::{
        encrypt::{encapsulate_for_note, derive_note_spend_key, encrypt_note_body, AEAD_NONCE},
        kem,
        keys::MasterSeed,
    };
    use asterias_ledger::{note::{self, Note}, transaction::EncryptedNote};

    // Key derivation must match the CLI wallet (MasterSeed domains).
    let master   = MasterSeed::from_bytes(*seed);
    let kem_seed = master.kem_seed().0;
    let (_dk, ek) = kem::generate_keypair(&kem_seed);
    let ek_bytes  = kem::ek_to_bytes(&ek);

    let mut rho        = [0u8; 32]; OsRng.fill_bytes(&mut rho);
    let mut randomness = [0u8; 32]; OsRng.fill_bytes(&mut randomness);
    let value = block_reward(height);

    // 2-step encryption: encapsulate first to derive note_spend_key, then
    // build the note (which fixes the commitment), then AEAD-encrypt.
    // This matches the protocol expected by `scan_transaction` in the wallet.
    let (kem_ct_bytes, shared_secret) = encapsulate_for_note(&ek);
    let note_spend_key = derive_note_spend_key(&shared_secret, &rho);
    let oc         = note::owner_commitment(&note_spend_key, &rho);
    let note       = Note::new(value, oc, rho, randomness);
    let commitment: [u8; 64] = note.commitment().0;

    let aad = {
        let mut a = Vec::with_capacity(64 + ek_bytes.len());
        a.extend_from_slice(&commitment);
        a.extend_from_slice(&ek_bytes);
        a
    };
    let aead_ct = encrypt_note_body(&shared_secret, &note.canonical_encode(), &aad)
        .expect("coinbase note encryption");

    let leaf_hash = asterias_ledger::tree::note_value_leaf(value, &commitment);
    Transaction::new(
        [0u8; 32],
        vec![coinbase_nullifier(height)],
        vec![commitment],
        vec![EncryptedNote {
            kem_ciphertext:  kem_ct_bytes,
            nonce:           AEAD_NONCE,
            aead_ciphertext: aead_ct,
        }],
        vec![],
        0,
    ).with_output_leaf_hashes(vec![leaf_hash])
}

/// Maximum blocks returned per GetBlocks response.
/// Sized so a batch of mostly-coinbase blocks stays well under the 4 MiB
/// transport frame limit.  Proof-heavy blocks are rare on the devnet.
pub const SYNC_BATCH_SIZE: usize = 50;

/// Routing tag returned by handle_p2p.
pub enum Outbound {
    /// Send only back to the peer who sent the inbound message.
    Reply(Message),
    /// Broadcast to all currently connected peers.
    Broadcast(Message),
    /// Dial a newly discovered peer address.
    Dial(std::net::SocketAddr),
}

pub struct AsteriasNode {
    pub chain:       Chain,
    pub mempool:     Mempool,
    pub data_dir:    PathBuf,
    pub miner_seed:  Option<[u8; 32]>,
    pub known_peers: std::collections::HashSet<std::net::SocketAddr>,
    pub require_proofs: bool,
}

impl AsteriasNode {
    #[allow(dead_code)]
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            chain:          Chain::new(),
            mempool:        Mempool::new(),
            data_dir,
            miner_seed:     None,
            known_peers:    Default::default(),
            require_proofs: false,
        }
    }

    pub fn with_chain(
        mut chain:      Chain,
        data_dir:       PathBuf,
        miner_seed:     Option<[u8; 32]>,
        require_proofs: bool,
        difficulty:     u32,
        min_fee:        u64,
    ) -> Self {
        chain.set_difficulty(difficulty);
        Self {
            chain,
            mempool: Mempool::new()
                .with_require_proofs(require_proofs)
                .with_min_fee(min_fee),
            data_dir,
            miner_seed,
            known_peers: Default::default(),
            require_proofs,
        }
    }

    /// Insert a transaction into the mempool.  Returns the tx hash on success.
    pub fn submit_tx(&mut self, tx: Transaction) -> Result<[u8; 32], MempoolError> {
        let hash = tx_hash(&tx);
        self.mempool.insert(tx, &self.chain)?;
        Ok(hash)
    }

    /// Mine a block from the current mempool and apply it to the chain.
    ///
    /// Returns `None` only if `apply_block` fails (should not happen on a
    /// correctly built block).  Always mines, even if the mempool is empty
    /// (coinbase-only blocks advance the chain height).
    pub fn build_and_mine(&mut self, max_txs: usize) -> Option<Block> {
        let txs   = self.mempool.select(max_txs);
        let block = if let Some(seed) = self.miner_seed {
            let next_height = self.chain.height() + 1;
            let coinbase    = make_miner_coinbase_tx(next_height, &seed);
            block_builder::build_block_with_coinbase(&self.chain, coinbase, txs, 0)
        } else {
            block_builder::build_block(&self.chain, txs, 0)
        };
        self.chain.apply_block(block.clone()).ok()?;
        self.mempool.remove_confirmed(&block);
        Some(block)
    }

    /// Save a block to disk, logging a warning on failure.
    fn persist_block(&self, block: &Block) {
        if let Err(e) = persist::save_block(&self.data_dir, block) {
            tracing::warn!("failed to persist block {}: {e}", block.header.height);
        }
    }

    /// Save a snapshot if we just crossed a snapshot interval boundary.
    fn maybe_save_snapshot(&self) {
        let h = self.chain.height();
        if h.is_multiple_of(persist::SNAPSHOT_INTERVAL) {
            let snap = self.chain.snapshot();
            if let Err(e) = persist::save_snapshot(&self.data_dir, &snap) {
                tracing::warn!("failed to save snapshot at {h}: {e}");
            } else {
                tracing::info!("snapshot saved at height {h}");
            }
        }
    }

    /// Handle one inbound P2P message.  Returns messages to route outbound.
    pub fn handle_p2p(&mut self, msg: Message) -> Vec<Outbound> {
        match msg {
            // ── Handshake ────────────────────────────────────────────────────
            // If the peer is ahead of us, kick off a chain sync.
            Message::StatusUpdate { height, .. } => {
                if height > self.chain.height() {
                    vec![Outbound::Reply(Message::GetBlocks {
                        from_height: self.chain.height(),
                    })]
                } else {
                    vec![]
                }
            }

            // ── Block gossip ─────────────────────────────────────────────────
            Message::BlockAnnounce { height, hash } => {
                if height > self.chain.height() {
                    vec![Outbound::Reply(Message::BlockRequest { hash })]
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
                vec![Outbound::Reply(Message::BlockResponse { block })]
            }

            Message::BlockResponse { block: Some(block) } => {
                let height = block.header.height;
                let hash   = block.hash();
                match self.chain.apply_block(block.clone()) {
                    Ok(()) => {
                        self.mempool.remove_confirmed(&block);
                        self.persist_block(&block);
                        self.maybe_save_snapshot();
                        vec![Outbound::Broadcast(Message::BlockAnnounce { height, hash })]
                    }
                    Err(ChainError::WrongHeight { .. }) => vec![],
                    Err(_) => vec![],
                }
            }

            Message::BlockResponse { block: None } => vec![],

            // ── Chain sync ───────────────────────────────────────────────────
            // Fresh nodes send GetSnapshot first; the peer replies with the
            // current UTXO snapshot so the node can skip full block replay.
            Message::GetSnapshot => {
                let snap = self.chain.snapshot();
                vec![Outbound::Reply(Message::SnapshotResponse { snapshot: snap })]
            }

            // Apply the snapshot from the seed, persist it so the node can
            // restart without re-syncing, then request any blocks since it.
            Message::SnapshotResponse { snapshot } => {
                let snap_height = snapshot.height;
                tracing::info!("P2P sync: received snapshot at height {snap_height}");
                if let Err(e) = persist::save_snapshot(&self.data_dir, &snapshot) {
                    tracing::warn!("failed to persist received snapshot: {e}");
                }
                let mut new_chain = asterias_consensus::chain::Chain::from_snapshot(snapshot);
                new_chain.set_verifier(asterias_wallet::chain_verifier::WalletVerifier);
                self.chain = new_chain;
                self.mempool = Mempool::new()
                    .with_require_proofs(self.require_proofs)
                    .with_min_fee(self.mempool.min_fee());
                vec![Outbound::Reply(Message::GetBlocks {
                    from_height: snap_height,
                })]
            }

            // Serve up to SYNC_BATCH_SIZE consecutive blocks starting after
            // `from_height`.  Empty response means the requester is at our tip.
            Message::GetBlocks { from_height } => {
                let tip = self.chain.height();
                let end = tip.min(from_height + SYNC_BATCH_SIZE as u64);
                let mut blocks = Vec::new();
                for h in (from_height + 1)..=end {
                    if let Some(b) = self.chain.get_block(h) {
                        blocks.push(b.clone());
                    }
                }
                vec![Outbound::Reply(Message::BlocksBatch { blocks })]
            }

            // Apply a batch of blocks received during initial sync, persisting
            // each one so the node can restart without re-syncing from scratch.
            // If the batch was full, request the next chunk.
            // If partial (or empty), we have caught up — announce our tip.
            Message::BlocksBatch { blocks } => {
                let batch_full = blocks.len() == SYNC_BATCH_SIZE;
                for block in blocks {
                    let height = block.header.height;
                    match self.chain.apply_block(block.clone()) {
                        Ok(()) => {
                            self.mempool.remove_confirmed(&block);
                            self.persist_block(&block);
                        }
                        Err(ChainError::WrongHeight { .. }) => {
                            // Already have this block; skip (can happen on reconnect).
                        }
                        Err(e) => {
                            tracing::warn!("P2P sync: rejected block {height}: {e}");
                            return vec![];
                        }
                    }
                }
                self.maybe_save_snapshot();
                if batch_full {
                    vec![Outbound::Reply(Message::GetBlocks {
                        from_height: self.chain.height(),
                    })]
                } else {
                    let h = self.chain.height();
                    tracing::info!("P2P sync: caught up to height {h}");
                    vec![Outbound::Broadcast(Message::BlockAnnounce {
                        height: h,
                        hash:   self.chain.tip_hash(),
                    })]
                }
            }

            // ── Transaction gossip ───────────────────────────────────────────
            Message::TxAnnounce { tx_hash: h } => {
                // Only request if we don't already have it.
                if self.mempool.get_by_hash(&h).is_none() {
                    vec![Outbound::Reply(Message::TxRequest { tx_hash: h })]
                } else {
                    vec![]
                }
            }

            Message::TxRequest { tx_hash: h } => {
                let tx = self.mempool.get_by_hash(&h).cloned();
                vec![Outbound::Reply(Message::TxResponse { tx })]
            }

            Message::TxResponse { tx: Some(tx) } => {
                let hash = tx_hash(&tx);
                match self.submit_tx(tx) {
                    Ok(_) => vec![Outbound::Broadcast(Message::TxAnnounce { tx_hash: hash })],
                    Err(_) => vec![],
                }
            }

            Message::TxResponse { tx: None } => vec![],

            // ── Peer exchange ────────────────────────────────────────────────
            Message::GetPeers => {
                let addrs: Vec<std::net::SocketAddr> =
                    self.known_peers.iter().take(50).cloned().collect();
                vec![Outbound::Reply(Message::PeersResponse { addrs })]
            }

            Message::PeersResponse { addrs } => {
                addrs
                    .into_iter()
                    .filter(|a| self.known_peers.insert(*a))
                    .map(Outbound::Dial)
                    .collect()
            }
        }
    }
}
