// TCP P2P networking for the Asterias-Q node.
//
// Architecture:
//   run_listener  — accepts inbound TCP connections
//   run_dialer    — dials seed peers on startup
//   handle_conn   — per-connection read/write loop
//
// Each connected peer gets an mpsc channel for outbound messages.
// The PeerMap maps PeerId → channel sender so any task can send to any peer.
// Inbound messages are dispatched through AsteriasNode::handle_p2p, which
// returns Outbound::Reply (to sender only) or Outbound::Broadcast (all peers).

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use tokio::{
    net::TcpStream,
    sync::{Mutex, mpsc},
};

use asterias_network::{
    message::{Message, PeerId},
    transport::{self, FramedReader, FramedWriter, TransportError, peer_id_from_addr},
};

use crate::state::{AsteriasNode, Outbound};

pub type PeerMap = Arc<Mutex<HashMap<PeerId, mpsc::UnboundedSender<Message>>>>;

pub fn new_peer_map() -> PeerMap {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Send a message to every currently connected peer.
pub async fn broadcast(peer_map: &PeerMap, msg: Message) {
    let pm = peer_map.lock().await;
    for sender in pm.values() {
        let _ = sender.send(msg.clone());
    }
}

/// Listen for inbound TCP connections and spawn a handler per peer.
pub async fn run_listener(
    addr: SocketAddr,
    node: Arc<Mutex<AsteriasNode>>,
    peer_map: PeerMap,
) {
    let listener = tokio::net::TcpListener::bind(addr).await
        .unwrap_or_else(|e| panic!("P2P bind {addr}: {e}"));
    tracing::info!("P2P listening on {addr}");

    loop {
        match listener.accept().await {
            Ok((stream, remote)) => {
                tracing::info!("inbound P2P connection from {remote}");
                let peer_id  = peer_id_from_addr(&remote);
                let node_c   = node.clone();
                let pm_c     = peer_map.clone();
                tokio::spawn(handle_conn(stream, remote, peer_id, node_c, pm_c));
            }
            Err(e) => tracing::warn!("accept error: {e}"),
        }
    }
}

/// Periodically reconnect to known peers when the connected peer count is low.
///
/// Runs every `interval_secs` seconds.  If the peer_map has fewer than
/// `target_peers` entries, iterates `known_peers` from the node and dials
/// any that are not already connected.  This keeps the node connected after
/// transient disconnects without flooding the network.
pub async fn run_reconnect(
    node: Arc<Mutex<AsteriasNode>>,
    peer_map: PeerMap,
    interval_secs: u64,
    target_peers: usize,
) {
    let interval = tokio::time::Duration::from_secs(interval_secs);
    loop {
        tokio::time::sleep(interval).await;

        let connected = peer_map.lock().await.len();
        if connected >= target_peers {
            continue;
        }

        let candidates: Vec<SocketAddr> = {
            let n = node.lock().await;
            n.known_peers.iter().cloned().collect()
        };

        let pm_snap: std::collections::HashSet<PeerId> = {
            peer_map.lock().await.keys().cloned().collect()
        };

        for addr in candidates {
            let pid = peer_id_from_addr(&addr);
            if pm_snap.contains(&pid) {
                continue;
            }
            let node_c = node.clone();
            let pm_c   = peer_map.clone();
            tokio::spawn(async move {
                match transport::connect(addr).await {
                    Ok((r, w)) => {
                        let pid2 = peer_id_from_addr(&addr);
                        run_peer(r, w, pid2, Some(addr), node_c, pm_c).await;
                    }
                    Err(e) => tracing::debug!("reconnect dial {addr}: {e}"),
                }
            });
        }
    }
}

/// Dial each seed peer and spawn a connection handler.
pub async fn run_dialer(
    peers: Vec<SocketAddr>,
    node: Arc<Mutex<AsteriasNode>>,
    peer_map: PeerMap,
) {
    for addr in peers {
        let node_c = node.clone();
        let pm_c   = peer_map.clone();
        tokio::spawn(async move {
            match transport::connect(addr).await {
                Ok((reader, writer)) => {
                    tracing::info!("connected to seed peer {addr}");
                    let peer_id = peer_id_from_addr(&addr);
                    run_peer(reader, writer, peer_id, Some(addr), node_c, pm_c).await;
                }
                Err(e) => tracing::warn!("could not connect to {addr}: {e}"),
            }
        });
    }
}

async fn handle_conn(
    stream: TcpStream,
    remote: SocketAddr,
    peer_id: PeerId,
    node: Arc<Mutex<AsteriasNode>>,
    peer_map: PeerMap,
) {
    let (reader, writer) = transport::split(stream);
    run_peer(reader, writer, peer_id, Some(remote), node, peer_map).await;
}

async fn run_peer(
    mut reader: FramedReader,
    mut writer: FramedWriter,
    peer_id: PeerId,
    remote_addr: Option<SocketAddr>,
    node: Arc<Mutex<AsteriasNode>>,
    peer_map: PeerMap,
) {
    // Register outbound channel for this peer and record their address.
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    {
        let mut pm = peer_map.lock().await;
        pm.insert(peer_id.clone(), tx);
    }
    if let Some(addr) = remote_addr {
        node.lock().await.known_peers.insert(addr);
    }

    // Send initial handshake.
    // Fresh nodes (height 0) request the snapshot before anything else so they
    // can skip full block replay.  All nodes follow up with a StatusUpdate so
    // the peer knows our tip for gossip purposes.  Then ask for peer addresses.
    {
        let n = node.lock().await;
        let height   = n.chain.height();
        let tip_hash = n.chain.tip_hash();
        drop(n);

        if height == 0
            && writer.send(&Message::GetSnapshot).await.is_err() {
                peer_map.lock().await.remove(&peer_id);
                return;
            }

        let status = Message::StatusUpdate { height, tip_hash };
        if writer.send(&status).await.is_err() {
            peer_map.lock().await.remove(&peer_id);
            return;
        }

        if writer.send(&Message::GetPeers).await.is_err() {
            peer_map.lock().await.remove(&peer_id);
            return;
        }
    }

    // Spawn a writer task that drains the outbound channel.
    let write_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if writer.send(&msg).await.is_err() {
                break;
            }
        }
    });

    // Reader loop.
    loop {
        match reader.recv().await {
            Ok(msg) => {
                let responses = {
                    let mut n = node.lock().await;
                    n.handle_p2p(msg)
                };
                let pm = peer_map.lock().await;
                for resp in responses {
                    match resp {
                        Outbound::Reply(m) => {
                            if let Some(sender) = pm.get(&peer_id) {
                                let _ = sender.send(m);
                            }
                        }
                        Outbound::Broadcast(m) => {
                            for sender in pm.values() {
                                let _ = sender.send(m.clone());
                            }
                        }
                        Outbound::Dial(addr) => {
                            const MAX_PEERS: usize = 25;
                            let pid = peer_id_from_addr(&addr);
                            if pm.len() >= MAX_PEERS || pm.contains_key(&pid) {
                                continue;
                            }
                            let node_c = node.clone();
                            let pm_c   = peer_map.clone();
                            tokio::spawn(async move {
                                match transport::connect(addr).await {
                                    Ok((r, w)) => {
                                        let pid2 = peer_id_from_addr(&addr);
                                        run_peer(r, w, pid2, Some(addr), node_c, pm_c).await;
                                    }
                                    Err(e) => tracing::debug!("peer exchange dial {addr}: {e}"),
                                }
                            });
                        }
                    }
                }
            }
            Err(TransportError::Closed) | Err(_) => break,
        }
    }

    // Cleanup.
    peer_map.lock().await.remove(&peer_id);
    write_task.abort();
    tracing::info!("peer {:?} disconnected", &peer_id.0[..4]);
}
