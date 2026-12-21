// HTTP RPC server for the Asterias-Q node.
//
// All GET responses are JSON.  Transaction submission (POST /tx) accepts a
// postcard-encoded Transaction body and returns JSON.
//
// Endpoints:
//   GET  /                        — node status (height, root, mempool count, difficulty)
//   GET  /block/:height           — block header + tx count
//   GET  /block/:height/txs       — full transaction list for a block
//   POST /tx                      — submit a postcard-encoded Transaction
//   GET  /mempool                 — pending tx hashes
//   GET  /merkle_proof/:idx       — Merkle authentication path for leaf index
//   GET  /fee                     — min_fee and suggested_fee for new transactions

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::Json,
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use asterias_consensus::block::tx_hash;
use asterias_ledger::transaction::Transaction;
use asterias_network::message::Message;

use crate::p2p::PeerMap;
use crate::p2p::broadcast;
use crate::state::AsteriasNode;

#[derive(Clone)]
pub struct RpcState {
    pub node:     Arc<Mutex<AsteriasNode>>,
    pub peer_map: PeerMap,
}

pub async fn run_rpc(addr: SocketAddr, node: Arc<Mutex<AsteriasNode>>, peer_map: PeerMap) {
    let state = RpcState { node, peer_map };
    let app = Router::new()
        .route("/", get(get_status))
        .route("/block/{height}", get(get_block))
        .route("/block/{height}/txs", get(get_block_txs))
        .route("/tx", post(submit_tx))
        .route("/mempool", get(get_mempool))
        .route("/merkle_proof/{leaf_index}", get(get_merkle_proof))
        .route("/leaves", get(get_leaves))
        .route("/txs/since/{height}", get(get_txs_since))
        .route("/faucet", post(faucet))
        .route("/fee", get(get_fee))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(addr).await
        .unwrap_or_else(|e| panic!("RPC bind {addr}: {e}"));
    tracing::info!("RPC server listening on http://{addr}");
    axum::serve(listener, app).await.unwrap();
}

async fn get_status(State(s): State<RpcState>) -> Json<Value> {
    let n = s.node.lock().await;
    Json(json!({
        "name":       "asterias-node",
        "version":    env!("CARGO_PKG_VERSION"),
        "height":     n.chain.height(),
        "root":       hex::encode(n.chain.ledger().root()),
        "mempool":    n.mempool.len(),
        "difficulty": n.chain.difficulty(),
    }))
}

async fn get_fee(State(s): State<RpcState>) -> Json<Value> {
    let n = s.node.lock().await;
    Json(json!({
        "min_fee":       n.mempool.min_fee(),
        "suggested_fee": n.mempool.suggested_fee(),
        "mempool_size":  n.mempool.len(),
    }))
}

async fn get_block(
    State(s): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Json<Value>, StatusCode> {
    let n = s.node.lock().await;
    let b = n.chain.get_block(height).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(json!({
        "height":    b.header.height,
        "hash":      hex::encode(b.hash()),
        "prev_hash": hex::encode(b.header.prev_hash),
        "tx_root":   hex::encode(b.header.tx_root),
        "timestamp": b.header.timestamp,
        "nonce":     b.header.nonce,
        "tx_count":  b.transactions.len(),
    })))
}

async fn get_block_txs(
    State(s): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Bytes, StatusCode> {
    let n = s.node.lock().await;
    let txs: Vec<asterias_ledger::transaction::Transaction> = n.chain
        .get_block(height)
        .map(|b| b.transactions.clone())
        .unwrap_or_default();
    let bytes = postcard::to_allocvec(&txs)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Bytes::from(bytes))
}

async fn submit_tx(State(s): State<RpcState>, body: Bytes) -> Json<Value> {
    match postcard::from_bytes::<Transaction>(&body) {
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        Ok(tx) => {
            let result = {
                let mut n = s.node.lock().await;
                n.submit_tx(tx)
            };
            match result {
                Ok(hash) => {
                    broadcast(&s.peer_map, Message::TxAnnounce { tx_hash: hash }).await;
                    Json(json!({ "ok": true, "hash": hex::encode(hash) }))
                }
                Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
            }
        }
    }
}

async fn get_mempool(State(s): State<RpcState>) -> Json<Value> {
    let n = s.node.lock().await;
    let hashes: Vec<String> = n.mempool.pending()
        .iter()
        .map(|tx| hex::encode(tx_hash(tx)))
        .collect();
    Json(json!({ "count": hashes.len(), "hashes": hashes }))
}

/// Return all transactions from blocks after `height` up to the current tip,
/// plus the tip height itself.  Serialized as postcard `(u64, Vec<Transaction>)`.
/// Pruned blocks contribute no transactions (their bodies were discarded at snapshot time).
/// Two calls replace N per-block calls during wallet sync.
async fn get_txs_since(
    State(s): State<RpcState>,
    Path(height): Path<u64>,
) -> Result<Bytes, StatusCode> {
    let n = s.node.lock().await;
    let tip = n.chain.height();
    let mut txs: Vec<Transaction> = Vec::new();
    for h in (height + 1)..=tip {
        if let Some(block) = n.chain.get_block(h) {
            txs.extend(block.transactions.clone());
        }
    }
    let payload: (u64, Vec<Transaction>) = (tip, txs);
    let bytes = postcard::to_allocvec(&payload)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Bytes::from(bytes))
}

async fn get_leaves(State(s): State<RpcState>) -> Bytes {
    let n = s.node.lock().await;
    let leaves = n.chain.ledger().tree.leaf_hashes();
    Bytes::from(postcard::to_allocvec(&leaves).unwrap_or_default())
}

async fn faucet(State(s): State<RpcState>, Json(body): Json<serde_json::Value>) -> Json<Value> {
    let to_hex = match body["to"].as_str() {
        Some(s) => s,
        None    => return Json(json!({ "ok": false, "error": "missing 'to' field" })),
    };
    let amount = match body["amount"].as_u64() {
        Some(v) => v,
        None    => return Json(json!({ "ok": false, "error": "missing or invalid 'amount' field" })),
    };
    if amount == 0 {
        return Json(json!({ "ok": false, "error": "amount must be > 0" }));
    }

    let recipient_ek = match asterias_crypto::address::decode(to_hex) {
        Some(k) => k,
        None    => return Json(json!({ "ok": false, "error": "invalid recipient address: expected aq1... or hex" })),
    };

    use rand_core::{OsRng, RngCore};
    use asterias_crypto::encrypt::{encapsulate_for_note, derive_note_spend_key, encrypt_note_body, AEAD_NONCE};

    let mut rho     = [0u8; 32]; OsRng.fill_bytes(&mut rho);
    let mut rcm     = [0u8; 32]; OsRng.fill_bytes(&mut rcm);
    let mut phantom = [0u8; 32]; OsRng.fill_bytes(&mut phantom);

    // 2-step: encapsulate first to derive note_spend_key, then build note, then AEAD.
    let (kem_ct_bytes, shared_secret) = encapsulate_for_note(&recipient_ek);
    let note_spend_key = derive_note_spend_key(&shared_secret, &rho);
    let oc   = asterias_ledger::note::owner_commitment(&note_spend_key, &rho);
    let note = asterias_ledger::note::Note::new(amount, oc, rho, rcm);
    let commitment: [u8; 64] = note.commitment().0;

    let ek_ser = asterias_crypto::kem::ek_to_bytes(&recipient_ek);
    let aad    = [commitment.as_ref(), ek_ser.as_ref()].concat();
    let aead_ct = match encrypt_note_body(&shared_secret, &note.canonical_encode(), &aad) {
        Ok(ct) => ct,
        Err(e) => return Json(json!({ "ok": false, "error": e.to_string() })),
    };

    let enc_note = asterias_ledger::transaction::EncryptedNote {
        kem_ciphertext:  kem_ct_bytes,
        nonce:           AEAD_NONCE,
        aead_ciphertext: aead_ct,
    };

    let accepted_root = s.node.lock().await.chain.ledger().root();
    let tx = asterias_ledger::transaction::Transaction::new(
        accepted_root,
        vec![phantom],
        vec![commitment],
        vec![enc_note],
        vec![],
        0,
    );

    let result = {
        let mut n = s.node.lock().await;
        n.submit_tx(tx)
    };
    match result {
        Ok(hash) => {
            broadcast(&s.peer_map, Message::TxAnnounce { tx_hash: hash }).await;
            Json(json!({ "ok": true, "hash": hex::encode(hash) }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn get_merkle_proof(
    State(s): State<RpcState>,
    Path(leaf_index): Path<u64>,
) -> Result<Json<Value>, StatusCode> {
    let n = s.node.lock().await;
    let proof = n.chain.ledger().tree.prove(leaf_index)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(json!({
        "leaf_index": proof.leaf_index,
        "leaf":       hex::encode(proof.leaf),
        "siblings":   proof.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "root":       hex::encode(proof.root()),
    })))
}
