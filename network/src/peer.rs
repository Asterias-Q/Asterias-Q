// Peer tracking: maintains the known state of connected peers.

use std::collections::HashMap;

use crate::message::PeerId;

/// Last-known state of a connected peer.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub id:        PeerId,
    /// Peer's best-known chain height.
    pub height:    u64,
    /// Peer's best-known tip hash.
    pub tip_hash:  [u8; 32],
}

/// In-memory store of connected peers.
#[derive(Debug, Default)]
pub struct PeerStore {
    peers: HashMap<PeerId, PeerInfo>,
}

impl PeerStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, info: PeerInfo) {
        self.peers.insert(info.id.clone(), info);
    }

    pub fn remove(&mut self, id: &PeerId) {
        self.peers.remove(id);
    }

    pub fn update_tip(&mut self, id: &PeerId, height: u64, tip_hash: [u8; 32]) {
        if let Some(p) = self.peers.get_mut(id) {
            p.height   = height;
            p.tip_hash = tip_hash;
        }
    }

    /// Return the peer advertising the greatest height, if any.
    pub fn best_peer(&self) -> Option<&PeerInfo> {
        self.peers.values().max_by_key(|p| p.height)
    }

    pub fn all(&self) -> impl Iterator<Item = &PeerInfo> {
        self.peers.values()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(b: u8) -> PeerId { PeerId([b; 32]) }

    fn info(b: u8, height: u64) -> PeerInfo {
        PeerInfo { id: pid(b), height, tip_hash: [b; 32] }
    }

    #[test]
    fn add_and_retrieve() {
        let mut store = PeerStore::new();
        store.add(info(0xAA, 5));
        assert_eq!(store.len(), 1);
        assert_eq!(store.best_peer().unwrap().height, 5);
    }

    #[test]
    fn best_peer_is_highest() {
        let mut store = PeerStore::new();
        store.add(info(0xAA, 3));
        store.add(info(0xBB, 7));
        store.add(info(0xCC, 1));
        assert_eq!(store.best_peer().unwrap().id, pid(0xBB));
    }

    #[test]
    fn remove_peer() {
        let mut store = PeerStore::new();
        store.add(info(0xAA, 1));
        store.remove(&pid(0xAA));
        assert!(store.is_empty());
    }

    #[test]
    fn update_tip() {
        let mut store = PeerStore::new();
        store.add(info(0xAA, 1));
        store.update_tip(&pid(0xAA), 10, [0xFF; 32]);
        assert_eq!(store.best_peer().unwrap().height, 10);
    }
}
