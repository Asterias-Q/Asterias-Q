// Block and snapshot persistence.
//
// Layout under data_dir/:
//   blocks/NNNNNNNNNN.bin  — one postcard-encoded Block per height
//   snapshot.bin           — latest StateSnapshot (written every SNAPSHOT_INTERVAL blocks)
//
// Startup sequence:
//   1. If snapshot.bin exists, load it into a Chain.
//   2. Scan blocks/ for any .bin files with height > snapshot height and replay them.
//   3. Return the reconstructed Chain (or a fresh one if no data exists).

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    fs,
};

use asterias_consensus::{
    block::Block,
    chain::{Chain, ChainError},
    snapshot::StateSnapshot,
};

pub const SNAPSHOT_INTERVAL: u64 = 100;

#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("codec: {0}")]
    Codec(#[from] postcard::Error),
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
}

fn blocks_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("blocks")
}

fn snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join("snapshot.bin")
}

fn block_path(data_dir: &Path, height: u64) -> PathBuf {
    blocks_dir(data_dir).join(format!("{:010}.bin", height))
}

/// Create the data directory and blocks subdirectory if they do not exist.
pub fn ensure_dirs(data_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(blocks_dir(data_dir))
}

/// Persist a block to disk.
pub fn save_block(data_dir: &Path, block: &Block) -> Result<(), PersistError> {
    let bytes = postcard::to_allocvec(block)?;
    let path  = block_path(data_dir, block.header.height);
    let mut f = fs::File::create(path)?;
    f.write_all(&bytes)?;
    Ok(())
}

/// Persist a chain snapshot.
pub fn save_snapshot(data_dir: &Path, snap: &StateSnapshot) -> io::Result<()> {
    fs::write(snapshot_path(data_dir), snap.encode())
}

/// Load persisted chain state from disk.
///
/// Returns a fresh empty chain if no data exists.
pub fn load_chain(data_dir: &Path) -> Result<Chain, PersistError> {
    let snap_path = snapshot_path(data_dir);
    let mut chain = if snap_path.exists() {
        let bytes = fs::read(&snap_path)?;
        let snap  = StateSnapshot::decode(&bytes)?;
        tracing::info!("loaded snapshot at height {}", snap.height);
        Chain::from_snapshot(snap)
    } else {
        Chain::new()
    };

    let dir = blocks_dir(data_dir);
    if dir.exists() {
        let mut paths: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map_or(false, |x| x == "bin"))
            .collect();
        paths.sort();

        for path in paths {
            let bytes = fs::read(&path)?;
            let block: Block = postcard::from_bytes(&bytes)?;
            if block.header.height <= chain.height() {
                continue;
            }
            chain.apply_block(block)?;
        }
    }

    tracing::info!("chain loaded at height {}", chain.height());
    Ok(chain)
}
