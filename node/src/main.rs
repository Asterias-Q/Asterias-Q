// Asterias-Q node binary.
//
// Spawns four concurrent tasks:
//   P2P listener  — accepts inbound TCP connections
//   P2P dialer    — connects to configured seed peers
//   RPC server    — HTTP API for wallets and tooling
//   Mining loop   — periodically builds blocks from the mempool
//
// All tasks share `Arc<Mutex<AsteriasNode>>` and `PeerMap`.
// Ctrl-C triggers a graceful shutdown.

use std::sync::Arc;

use clap::Parser;
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

mod config;
mod p2p;
mod persist;
mod rpc;
mod state;

use config::Config;
use state::AsteriasNode;

#[tokio::main]
async fn main() {
    // Logging: RUST_LOG=info by default.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = Config::parse();
    tracing::info!("starting asterias-node");
    tracing::info!("  P2P listen : {}", cfg.listen);
    tracing::info!("  RPC server : {}", cfg.rpc);
    tracing::info!("  data dir   : {}", cfg.data_dir.display());

    // Ensure storage directories exist.
    persist::ensure_dirs(&cfg.data_dir)
        .unwrap_or_else(|e| panic!("cannot create data dir: {e}"));

    // Load chain from disk (snapshot + block replay).
    let mut chain = persist::load_chain(&cfg.data_dir)
        .unwrap_or_else(|e| panic!("cannot load chain: {e}"));
    chain.set_verifier(asterias_wallet::chain_verifier::WalletVerifier);
    tracing::info!("ZK proof verifier: WalletVerifier (STARK proofs required)");
    let miner_seed: Option<[u8; 32]> = cfg.miner_seed.as_deref().and_then(|s| {
        let bytes = hex::decode(s).ok()?;
        bytes.try_into().ok()
    });
    if miner_seed.is_some() {
        tracing::info!("miner seed configured — coinbase notes will be spendable");
    }
    if cfg.require_proofs {
        tracing::info!("proof enforcement: ENABLED — empty-proof transactions will be rejected");
    } else {
        tracing::info!("proof enforcement: disabled (devnet mode; use --require-proofs to enable)");
    }
    let node     = Arc::new(Mutex::new(AsteriasNode::with_chain(chain, cfg.data_dir.clone(), miner_seed, cfg.require_proofs, cfg.difficulty, cfg.min_fee)));
    let peer_map = p2p::new_peer_map();

    // Parse seed peers.
    let seed_peers = cfg.seed_peers();

    // Pre-populate known_peers with configured seeds so we can share them with others.
    {
        let mut n = node.lock().await;
        for addr in &seed_peers {
            n.known_peers.insert(*addr);
        }
    }
    if seed_peers.is_empty() {
        tracing::info!("seed peers: none (use --peers or remove --no-default-peers)");
    } else {
        tracing::info!("seed peers: {:?}", seed_peers);
    }

    // Spawn tasks.
    let node_p2p  = node.clone();
    let pm_p2p    = peer_map.clone();
    let listen    = cfg.listen;
    tokio::spawn(async move {
        p2p::run_listener(listen, node_p2p, pm_p2p).await;
    });

    if !seed_peers.is_empty() {
        let node_dial = node.clone();
        let pm_dial   = peer_map.clone();
        tokio::spawn(async move {
            p2p::run_dialer(seed_peers, node_dial, pm_dial).await;
        });
    }

    // Periodic peer reconnect: re-dial known peers when connection count drops.
    {
        let node_rc = node.clone();
        let pm_rc   = peer_map.clone();
        tokio::spawn(async move {
            p2p::run_reconnect(node_rc, pm_rc, 60, 3).await;
        });
    }

    let node_rpc = node.clone();
    let pm_rpc   = peer_map.clone();
    let rpc_addr = cfg.rpc;
    tokio::spawn(async move {
        rpc::run_rpc(rpc_addr, node_rpc, pm_rpc).await;
    });

    let node_mine  = node.clone();
    let pm_mine    = peer_map.clone();
    let data_dir   = cfg.data_dir.clone();
    let interval   = cfg.mine_interval;
    let max_txs    = cfg.max_block_txs;
    tokio::spawn(async move {
        run_miner(node_mine, pm_mine, data_dir, interval, max_txs).await;
    });

    // Wait for Ctrl-C.
    tokio::signal::ctrl_c()
        .await
        .expect("failed to listen for ctrl-c");
    tracing::info!("shutting down");
}

async fn run_miner(
    node:         Arc<Mutex<AsteriasNode>>,
    peer_map:     p2p::PeerMap,
    data_dir:     std::path::PathBuf,
    interval_sec: u64,
    max_txs:      usize,
) {
    let interval = tokio::time::Duration::from_secs(interval_sec);
    loop {
        tokio::time::sleep(interval).await;

        let block = {
            let mut n = node.lock().await;
            n.build_and_mine(max_txs)
        };

        if let Some(block) = block {
            let height = block.header.height;
            tracing::info!("mined block {} (txs: {})", height, block.transactions.len());

            if let Err(e) = persist::save_block(&data_dir, &block) {
                tracing::error!("failed to save block {height}: {e}");
            }

            // Snapshot every SNAPSHOT_INTERVAL blocks.
            if height % persist::SNAPSHOT_INTERVAL == 0 {
                let snap = node.lock().await.chain.snapshot();
                if let Err(e) = persist::save_snapshot(&data_dir, &snap) {
                    tracing::error!("failed to save snapshot at {height}: {e}");
                } else {
                    tracing::info!("snapshot saved at height {height}");
                }
            }

            // Announce new tip to all peers.
            let announce = asterias_network::message::Message::BlockAnnounce {
                height,
                hash: block.hash(),
            };
            p2p::broadcast(&peer_map, announce).await;
        }
    }
}
