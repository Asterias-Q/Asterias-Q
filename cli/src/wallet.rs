// Local wallet state file for the CLI.
//
// WalletFile is serialized with postcard and stored on disk.
// It contains the master seed (all keys are re-derived on use) plus the
// incrementally-updated set of owned notes and Merkle leaf hashes.

use std::{fs, path::Path};

use asterias_crypto::{
    keys::{MasterSeed, NullifierKey, SpendKey},
    kem::{self, Dk, Ek},
};
use asterias_ledger::{
    transaction::Transaction,
    tree::{commitment_to_leaf, note_value_leaf},
};
use asterias_wallet::recovery::{OwnedNote, recover_wallet};

// ── Stored note ───────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct StoredNote {
    pub value:            u64,
    pub owner_commitment: [u8; 32],
    pub rho:              [u8; 32],
    pub randomness:       [u8; 32],
    #[serde(with = "commitment_serde")]
    pub commitment:       [u8; 64],
    pub leaf_index:       u64,
    pub nullifier:        [u8; 32],
    pub spent:            bool,
    /// Note-specific spend key derived from the KEM shared secret.
    /// Must be used (not the master spend_key) when building SpendInfo.
    pub spend_key:        [u8; 32],
}

mod commitment_serde {
    use serde::{Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(val: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(val.as_ref())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = serde::Deserialize::deserialize(d)?;
        v.try_into().map_err(|_| D::Error::custom("expected 64 bytes"))
    }
}

impl From<&OwnedNote> for StoredNote {
    fn from(n: &OwnedNote) -> Self {
        Self {
            value:            n.note.value,
            owner_commitment: n.note.owner_commitment,
            rho:              n.note.rho,
            randomness:       n.note.randomness,
            commitment:       n.commitment,
            leaf_index:       n.leaf_index,
            nullifier:        n.nullifier,
            spent:            n.spent,
            spend_key:        n.spend_key,
        }
    }
}

// ── Wallet file ───────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
pub struct WalletFile {
    /// Master seed — all keys are deterministically derived from this.
    pub master_seed:    [u8; 32],
    /// Chain height we have scanned up to.
    pub synced_height:  u64,
    /// All Merkle leaf hashes seen (matches LedgerState::tree insertion order).
    pub leaf_hashes:    Vec<[u8; 32]>,
    /// Notes owned by this wallet.
    pub owned:          Vec<StoredNote>,
    /// Chain height at which each note in `owned` was first seen.
    /// Parallel to `owned`; always the same length after a sync.
    #[serde(default)]
    pub received_heights: Vec<u64>,
}

impl WalletFile {
    pub fn new(master_seed: [u8; 32]) -> Self {
        Self {
            master_seed,
            synced_height:    0,
            leaf_hashes:      Vec::new(),
            owned:            Vec::new(),
            received_heights: Vec::new(),
        }
    }

    /// Re-derive all keys from the master seed.
    pub fn derive_keys(&self) -> (SpendKey, NullifierKey, Dk, Ek) {
        let seed = MasterSeed::from_bytes(self.master_seed);
        let sk   = seed.spend_key();
        let nk   = seed.nullifier_key();
        let ks   = seed.kem_seed();
        let (dk, ek) = kem::generate_keypair(&ks.0);
        (sk, nk, dk, ek)
    }

    /// Ingest a block's transactions: update leaf_hashes and discover owned notes.
    #[allow(dead_code)]
    pub fn ingest_block(
        &mut self,
        txs:  &[Transaction],
        dk:   &Dk,
        ek:   &Ek,
        nk:   &[u8; 32],
    ) {
        // Collect all new commitments as leaf hashes using value-binding formula.
        for tx in txs {
            for (i, commitment) in tx.output_commitments.iter().enumerate() {
                let leaf = if i < tx.output_values.len() {
                    note_value_leaf(tx.output_values[i], commitment)
                } else {
                    commitment_to_leaf(commitment)
                };
                self.leaf_hashes.push(leaf);
            }
        }

        // Collect on-chain nullifiers to mark notes spent.
        let spent_set: std::collections::HashSet<[u8; 32]> = txs.iter()
            .flat_map(|tx| tx.nullifiers.iter().copied())
            .collect();
        for note in &mut self.owned {
            if spent_set.contains(&note.nullifier) {
                note.spent = true;
            }
        }

        // Scan for newly received notes.
        // We need to know the starting leaf index for these txs.
        let base_leaf: u64 = (self.leaf_hashes.len() as u64)
            - txs.iter().map(|tx| tx.output_commitments.len() as u64).sum::<u64>();

        let ws = recover_wallet(dk, ek, nk, txs.iter());
        for note in &ws.notes {
            // Adjust leaf_index to global chain offset.
            let global_leaf = base_leaf + note.leaf_index;
            let mut stored = StoredNote::from(note);
            stored.leaf_index = global_leaf;
            self.owned.push(stored);
        }
    }

    /// Select the minimum set of unspent notes covering `needed` base units.
    ///
    /// Returns `(indices, total_value)` or `None` if balance is insufficient.
    /// At most 2 inputs are selected (prove_transaction handles 1 or 2).
    pub fn select_inputs(&self, needed: u64) -> Option<(Vec<usize>, u64)> {
        let candidates: Vec<(usize, u64)> = self.owned.iter()
            .enumerate()
            .filter(|(_, n)| !n.spent && n.value >= 1)
            .map(|(i, n)| (i, n.value))
            .collect();

        // Single-input: find the smallest note that covers the amount.
        if let Some(&(i, v)) = candidates.iter()
            .filter(|&&(_, v)| v >= needed)
            .min_by_key(|&&(_, v)| v)
        {
            return Some((vec![i], v));
        }

        // Two-input: find the best pair.
        for a in 0..candidates.len() {
            for b in (a + 1)..candidates.len() {
                let total = candidates[a].1 + candidates[b].1;
                if total >= needed {
                    return Some((vec![candidates[a].0, candidates[b].0], total));
                }
            }
        }

        None
    }
}

// ── I/O ──────────────────────────────────────────────────────────────────────

pub fn save_wallet(path: &Path, w: &WalletFile) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = postcard::to_allocvec(w)?;
    fs::write(path, bytes)?;
    Ok(())
}

pub fn load_wallet(path: &Path) -> Result<WalletFile, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Err(format!("wallet not found: {} — run `keygen` first", path.display()).into());
    }
    let bytes = fs::read(path)?;
    Ok(postcard::from_bytes(&bytes)?)
}
