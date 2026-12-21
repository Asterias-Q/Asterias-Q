// Asterias-Q CLI wallet.
//
// Commands:
//   keygen  — generate a new wallet from a seed (or random seed)
//   sync    — download blocks from node and update local wallet state
//   balance — show spendable balance (syncs first)
//   send    — build, prove, and broadcast a transaction

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

mod wallet;
use wallet::{WalletFile, load_wallet, save_wallet};

const NAQ_PER_AQ: u64 = 1_000_000_000;

fn fmt_aq(naq: u64) -> String {
    let whole = naq / NAQ_PER_AQ;
    let frac  = naq % NAQ_PER_AQ;
    if frac == 0 {
        format!("{whole} AQ")
    } else {
        format!("{whole}.{frac:09} AQ")
    }
}

#[derive(Parser)]
#[command(name = "asterias-cli", about = "Asterias-Q post-quantum privacy wallet")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new wallet keypair.
    Keygen {
        /// 32-byte hex seed (omit for a random seed).
        #[arg(long)]
        seed: Option<String>,
        /// Output file path.
        #[arg(long, default_value = "wallet.bin")]
        out: PathBuf,
    },
    /// Sync the wallet with the node.
    Sync {
        /// Node RPC base URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        node: String,
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
    },
    /// Show wallet balance.
    Balance {
        /// Node RPC base URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        node: String,
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
    },
    /// Send a transaction.
    Send {
        /// Node RPC base URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        node: String,
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
        /// Recipient address (aq:... or hex-encoded key).
        #[arg(long)]
        to: String,
        /// Amount to send in nAQ (1 AQ = 1_000_000_000 nAQ).
        #[arg(long)]
        amount: u64,
        /// Miner fee in nAQ.
        #[arg(long, default_value_t = 1)]
        fee: u64,
        /// Skip ZK proof generation (devnet testing only).
        #[arg(long)]
        no_prove: bool,
    },
    /// Print this wallet's encapsulation key (share with senders).
    Address {
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
    },
    /// Show received and spent notes.
    History {
        /// Node RPC base URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        node: String,
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
    },
    /// Clear synced chain state (keeps seed). Use after a testnet wipe.
    Reset {
        /// Wallet file path.
        #[arg(long, default_value = "wallet.bin")]
        wallet: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli.command).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cmd: Commands) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Commands::Keygen { seed, out } => cmd_keygen(seed, &out),
        Commands::Sync { node, wallet } => cmd_sync(&node, &wallet).await,
        Commands::Balance { node, wallet } => cmd_balance(&node, &wallet).await,
        Commands::Send { node, wallet, to, amount, fee, no_prove } => {
            cmd_send(&node, &wallet, &to, amount, fee, no_prove).await
        }
        Commands::Address { wallet } => cmd_address(&wallet),
        Commands::History { node, wallet } => cmd_history(&node, &wallet).await,
        Commands::Reset { wallet } => cmd_reset(&wallet),
    }
}

// ── keygen ────────────────────────────────────────────────────────────────────

fn cmd_keygen(seed_hex: Option<String>, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let master_seed: [u8; 32] = if let Some(hex) = seed_hex {
        let bytes = hex::decode(&hex)?;
        if bytes.len() != 32 {
            return Err("seed must be exactly 32 hex bytes (64 chars)".into());
        }
        bytes.try_into().unwrap()
    } else {
        use rand_core::{OsRng, RngCore};
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        s
    };

    let w = WalletFile::new(master_seed);
    save_wallet(out, &w)?;

    let (_, _, _, ek) = w.derive_keys();
    println!("wallet created: {}", out.display());
    println!("seed (keep private): {}", hex::encode(master_seed));
    println!("address: {}", asterias_crypto::address::encode(&ek));
    Ok(())
}

// ── address ───────────────────────────────────────────────────────────────────

fn cmd_address(wallet_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let w = load_wallet(wallet_path)?;
    let (_, _, _, ek) = w.derive_keys();
    println!("{}", asterias_crypto::address::encode(&ek));
    Ok(())
}

// ── sync ──────────────────────────────────────────────────────────────────────

async fn cmd_sync(node_url: &str, wallet_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut w = load_wallet(wallet_path)?;
    let synced = w.synced_height;
    let client = reqwest::Client::new();

    // Single request: all transactions since last sync + current tip height.
    let txs_body = client
        .get(format!("{node_url}/txs/since/{synced}"))
        .send().await?.bytes().await?;
    let (tip, new_txs): (u64, Vec<asterias_ledger::transaction::Transaction>) =
        postcard::from_bytes(&txs_body)
            .map_err(|e| format!("txs/since/{synced}: {e} (body={} bytes)", txs_body.len()))?;

    if tip <= synced {
        println!("already synced at height {synced}");
        return Ok(());
    }

    println!("syncing {} → {} ({} blocks)", synced, tip, tip - synced);

    // Single request: full leaf list for correct global indices after pruning.
    let leaves_body = client.get(format!("{node_url}/leaves")).send().await?.bytes().await?;
    let all_leaves: Vec<[u8; 32]> = postcard::from_bytes(&leaves_body)
        .map_err(|e| format!("leaves: {e} (body={} bytes)", leaves_body.len()))?;
    w.leaf_hashes = all_leaves;

    let leaf_index_map: std::collections::HashMap<[u8; 32], u64> = w.leaf_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| (*h, i as u64))
        .collect();

    let (_, _, dk, ek) = w.derive_keys();

    // Mark notes spent by any nullifier in the new transactions.
    let spent_set: std::collections::HashSet<[u8; 32]> = new_txs.iter()
        .flat_map(|tx| tx.nullifiers.iter().copied())
        .collect();
    for note in &mut w.owned {
        if spent_set.contains(&note.nullifier) {
            note.spent = true;
        }
    }

    // Scan all new transactions for owned notes.
    let ws = asterias_wallet::recovery::recover_wallet(&dk, &ek, new_txs.iter());
    for note in &ws.notes {
        let leaf_hash = asterias_ledger::tree::note_value_leaf(note.note.value, &note.commitment);
        let global_idx = match leaf_index_map.get(&leaf_hash) {
            Some(&idx) => idx,
            None       => continue,
        };
        let mut stored = wallet::StoredNote::from(note);
        stored.leaf_index = global_idx;
        w.owned.push(stored);
        w.received_heights.push(tip);
    }

    w.synced_height = tip;
    save_wallet(wallet_path, &w)?;
    println!("synced to height {tip}, owned notes: {}", w.owned.len());
    Ok(())
}

// ── balance ───────────────────────────────────────────────────────────────────

async fn cmd_balance(node_url: &str, wallet_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    cmd_sync(node_url, wallet_path).await?;
    let w = load_wallet(wallet_path)?;
    let spendable: Vec<_> = w.owned.iter().filter(|n| !n.spent).collect();
    let total: u64 = spendable.iter().map(|n| n.value).sum();
    println!("height:    {}", w.synced_height);
    println!("notes:     {}", spendable.len());
    println!("balance:   {}", fmt_aq(total));
    Ok(())
}

// ── send ──────────────────────────────────────────────────────────────────────

async fn cmd_send(
    node_url: &str,
    wallet_path: &Path,
    to_hex: &str,
    amount: u64,
    fee: u64,
    no_prove: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Sync first so we have the latest state.
    cmd_sync(node_url, wallet_path).await?;
    let mut w = load_wallet(wallet_path)?;

    let (sk, _, _dk, ek) = w.derive_keys();

    // Decode recipient address (aq:... or legacy hex).
    let recipient_ek = asterias_crypto::address::decode(to_hex)
        .ok_or("invalid recipient address: expected aq:... or hex-encoded key")?;

    // Select input notes to cover amount + fee.
    let needed = amount + fee;
    let (inputs_idx, total_in) = w.select_inputs(needed)
        .ok_or(format!("insufficient balance: need {needed} base units"))?;

    let change = total_in - amount - fee;

    // Build Merkle tree from local leaf hashes (matches chain at synced height).
    let mut tree = asterias_ledger::tree::MerkleTree::new();
    for leaf in &w.leaf_hashes {
        tree.insert_leaf(leaf);
    }
    let accepted_root = tree.root();

    // Build SpendInfo for each input, using the note-specific spend key.
    let inputs: Vec<asterias_wallet::proving::SpendInfo> = inputs_idx.iter().map(|&i| {
        let n = &w.owned[i];
        let note = asterias_ledger::note::Note::new(
            n.value, n.owner_commitment, n.rho, n.randomness,
        );
        let mp = tree.prove(n.leaf_index).expect("leaf in tree");
        asterias_wallet::proving::SpendInfo {
            note,
            spend_key:    n.spend_key,
            merkle_proof: mp,
        }
    }).collect();

    // Build output notes using 2-step encryption so we can derive note_spend_key
    // before the note commitment is finalized (§3.4).
    use rand_core::{OsRng, RngCore};
    use asterias_crypto::encrypt::{encapsulate_for_note, derive_note_spend_key, encrypt_note_body, AEAD_NONCE};

    let mut rho_send  = [0u8; 32]; OsRng.fill_bytes(&mut rho_send);
    let mut rcm_send  = [0u8; 32]; OsRng.fill_bytes(&mut rcm_send);
    let mut rho_change = [0u8; 32]; OsRng.fill_bytes(&mut rho_change);
    let mut rcm_change = [0u8; 32]; OsRng.fill_bytes(&mut rcm_change);

    // Recipient note: step 1 — encapsulate, derive note_spend_key, build note.
    let (kem_ct_recv, shared_recv) = encapsulate_for_note(&recipient_ek);
    let note_spend_key_recv = derive_note_spend_key(&shared_recv, &rho_send);
    let oc_recv   = asterias_ledger::note::owner_commitment(&note_spend_key_recv, &rho_send);
    let note_recv = asterias_ledger::note::Note::new(amount, oc_recv, rho_send, rcm_send);
    let commitment_recv: [u8; 64] = note_recv.commitment().0;

    // Recipient note: step 2 — AEAD encrypt now that commitment is known.
    let ek_bytes_recv = asterias_crypto::kem::ek_to_bytes(&recipient_ek);
    let aad_recv = [commitment_recv.as_ref(), ek_bytes_recv.as_ref()].concat();
    let aead_ct_recv = encrypt_note_body(&shared_recv, &note_recv.canonical_encode(), &aad_recv)?;

    let enc_note_recv = asterias_ledger::transaction::EncryptedNote {
        kem_ciphertext:  kem_ct_recv,
        nonce:           AEAD_NONCE,
        aead_ciphertext: aead_ct_recv,
    };

    let (output_commitments, encrypted_notes, output_values) = if change > 0 {
        // Change note: same 2-step approach, encrypted to our own ek.
        let (kem_ct_change, shared_change) = encapsulate_for_note(&ek);
        let note_spend_key_change = derive_note_spend_key(&shared_change, &rho_change);
        let oc_change   = asterias_ledger::note::owner_commitment(&note_spend_key_change, &rho_change);
        let note_change = asterias_ledger::note::Note::new(change, oc_change, rho_change, rcm_change);
        let commitment_change: [u8; 64] = note_change.commitment().0;

        let ek_bytes_self = asterias_crypto::kem::ek_to_bytes(&ek);
        let aad_change = [commitment_change.as_ref(), ek_bytes_self.as_ref()].concat();
        let aead_ct_change = encrypt_note_body(&shared_change, &note_change.canonical_encode(), &aad_change)?;

        let enc_note_change = asterias_ledger::transaction::EncryptedNote {
            kem_ciphertext:  kem_ct_change,
            nonce:           AEAD_NONCE,
            aead_ciphertext: aead_ct_change,
        };

        (
            vec![commitment_recv, commitment_change],
            vec![enc_note_recv, enc_note_change],
            vec![amount, change],
        )
    } else {
        (vec![commitment_recv], vec![enc_note_recv], vec![amount])
    };

    // suppress unused warning when no_prove path is taken
    let _ = &sk;

    // Build the transaction.
    let tx = if no_prove {
        // Devnet mode: skip ZK proofs, build a bare transaction.
        // Leaf hashes are still required so the node can insert UTXOs correctly.
        let output_leaf_hashes: Vec<[u8; 32]> = output_commitments
            .iter()
            .zip(output_values.iter())
            .map(|(cmt, &v)| asterias_ledger::tree::note_value_leaf(v, cmt))
            .collect();
        asterias_ledger::transaction::Transaction::new(
            accepted_root,
            inputs.iter().map(|s| {
                let nk = asterias_crypto::keys::nk_from_note_spend_key(&s.spend_key);
                asterias_crypto::nullifier::derive(&nk, &s.merkle_proof.leaf).0
            }).collect(),
            output_commitments,
            encrypted_notes,
            vec![],
            fee,
        ).with_output_leaf_hashes(output_leaf_hashes)
    } else {
        println!("generating ZK proofs (this may take a while)…");
        let bundle = asterias_wallet::proving::prove_transaction(&inputs, &output_values, fee);
        asterias_wallet::proving::build_transaction(&inputs, output_commitments, encrypted_notes, bundle, output_values, fee)
    };

    // POST to node.
    let body  = postcard::to_allocvec(&tx)?;
    let client = reqwest::Client::new();
    let resp: serde_json::Value = client
        .post(format!("{node_url}/tx"))
        .body(body)
        .send().await?
        .json().await?;

    if resp["ok"].as_bool().unwrap_or(false) {
        let hash = resp["hash"].as_str().unwrap_or("?");
        println!("sent {} (fee: {} nAQ)  tx: {hash}", fmt_aq(amount), fee);

        // Mark inputs as spent in local wallet.
        for &i in &inputs_idx {
            w.owned[i].spent = true;
        }
        save_wallet(wallet_path, &w)?;
    } else {
        let err = resp["error"].as_str().unwrap_or("unknown error");
        return Err(format!("node rejected transaction: {err}").into());
    }

    Ok(())
}

// ── reset ─────────────────────────────────────────────────────────────────────

fn cmd_reset(wallet_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut w = load_wallet(wallet_path)?;
    let notes_cleared = w.owned.len();
    w.synced_height    = 0;
    w.leaf_hashes      = Vec::new();
    w.owned            = Vec::new();
    w.received_heights = Vec::new();
    save_wallet(wallet_path, &w)?;
    println!("reset {}: cleared {notes_cleared} notes, synced_height → 0", wallet_path.display());
    Ok(())
}

// ── history ───────────────────────────────────────────────────────────────────

async fn cmd_history(node_url: &str, wallet_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    cmd_sync(node_url, wallet_path).await?;
    let w = load_wallet(wallet_path)?;

    if w.owned.is_empty() {
        println!("no notes found");
        return Ok(());
    }

    let spendable: u64 = w.owned.iter().filter(|n| !n.spent).map(|n| n.value).sum();
    let total_in:  u64 = w.owned.iter().map(|n| n.value).sum();
    let total_spent = total_in - spendable;

    println!("height: {}  |  notes: {}  |  balance: {}",
        w.synced_height, w.owned.len(), fmt_aq(spendable));
    println!();
    println!("{:<8}  {:<20}  {:<10}  nullifier", "height", "value", "status");
    println!("{}", "-".repeat(66));

    // Zip notes with their received heights, sort by leaf_index.
    let mut notes: Vec<(&wallet::StoredNote, u64)> = w.owned.iter()
        .enumerate()
        .map(|(i, n)| (n, w.received_heights.get(i).copied().unwrap_or(0)))
        .collect();
    notes.sort_by_key(|(n, _)| n.leaf_index);
    for (n, h) in &notes {
        let status = if n.spent { "spent" } else { "unspent" };
        let height = if *h > 0 { h.to_string() } else { "?".into() };
        println!("{:<8}  {:<20}  {:<10}  {}...",
            height, fmt_aq(n.value), status, hex::encode(&n.nullifier[..8]));
    }

    println!();
    println!("total received: {}  |  spent: {}  |  spendable: {}",
        fmt_aq(total_in), fmt_aq(total_spent), fmt_aq(spendable));
    Ok(())
}
