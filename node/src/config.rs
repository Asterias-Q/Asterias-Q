use std::{net::SocketAddr, path::PathBuf};

use clap::Parser;

/// Built-in seed nodes for the Asterias-Q devnet.
/// Override with --peers or suppress with --no-default-peers.
pub const DEFAULT_SEEDS: &[&str] = &[
    "162.243.71.207:7000",
];

#[derive(Parser, Debug, Clone)]
#[command(name = "asterias-node", about = "Asterias-Q post-quantum privacy node")]
pub struct Config {
    /// TCP address to listen for P2P connections.
    #[arg(long, default_value = "0.0.0.0:7000")]
    pub listen: SocketAddr,

    /// TCP address for the HTTP RPC server.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub rpc: SocketAddr,

    /// Comma-separated list of seed peer addresses (host:port).
    /// If omitted, the built-in devnet seeds are used.
    #[arg(long, value_delimiter = ',')]
    pub peers: Vec<String>,

    /// Do not connect to the built-in default seed peers.
    #[arg(long, default_value_t = false)]
    pub no_default_peers: bool,

    /// Directory for persistent block storage and snapshots.
    #[arg(long, default_value = "data")]
    pub data_dir: PathBuf,

    /// Mining interval in seconds (how often to attempt building a block).
    #[arg(long, default_value_t = 5)]
    pub mine_interval: u64,

    /// PoW difficulty (leading zero bits required; 0 = devnet/instant mining).
    #[arg(long, default_value_t = 0)]
    pub difficulty: u32,

    /// Maximum transactions to include per block.
    #[arg(long, default_value_t = 500)]
    pub max_block_txs: usize,

    /// 32-byte hex seed for the mining wallet (optional).
    ///
    /// When set, each coinbase note is encrypted to the wallet derived from
    /// this seed and is spendable by `asterias-cli` using the same seed.
    /// When omitted, coinbase outputs use a placeholder commitment (devnet default).
    #[arg(long)]
    pub miner_seed: Option<String>,

    /// Reject transactions that have empty proof bytes.
    ///
    /// Enable this on production nodes to enforce that every non-coinbase
    /// transaction carries a valid STARK proof bundle.  Disable (default) on
    /// devnets to allow `--no-prove` test transactions.
    #[arg(long, default_value_t = false)]
    pub require_proofs: bool,

    /// Minimum transaction fee (in nAQ) accepted into the mempool.
    ///
    /// Transactions with a fee below this threshold are rejected at submission.
    /// Defaults to 0 (no minimum) for devnet compatibility.
    #[arg(long, default_value_t = 0)]
    pub min_fee: u64,
}

impl Config {
    /// Return the full list of seed peers to dial on startup.
    ///
    /// If `--peers` is provided those are used exclusively.
    /// Otherwise the built-in DEFAULT_SEEDS are added unless
    /// `--no-default-peers` is set.
    pub fn seed_peers(&self) -> Vec<SocketAddr> {
        let explicit: Vec<&str> = self.peers.iter().map(String::as_str).collect();

        let sources: Vec<&str> = if !explicit.is_empty() {
            explicit
        } else if self.no_default_peers {
            vec![]
        } else {
            DEFAULT_SEEDS.to_vec()
        };

        sources
            .into_iter()
            .filter_map(|s| {
                s.parse::<SocketAddr>()
                    .map_err(|e| tracing::warn!("invalid peer address {s}: {e}"))
                    .ok()
            })
            .collect()
    }
}
