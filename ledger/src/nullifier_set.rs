use std::collections::HashSet;
use asterias_crypto::nullifier::Nullifier;

/// Append-only nullifier database. Double-spends are detected by checking
/// membership before accepting any input nullifier.
pub struct NullifierSet {
    seen: HashSet<[u8; 32]>,
    ordered: Vec<[u8; 32]>,
}

impl Default for NullifierSet {
    fn default() -> Self {
        Self::new()
    }
}

impl NullifierSet {
    pub fn new() -> Self {
        Self {
            seen: HashSet::new(),
            ordered: Vec::new(),
        }
    }

    /// Returns `true` if the nullifier was newly inserted, `false` if already present.
    pub fn insert(&mut self, n: &Nullifier) -> bool {
        if self.seen.insert(n.0) {
            self.ordered.push(n.0);
            true
        } else {
            false
        }
    }

    pub fn contains(&self, n: &Nullifier) -> bool {
        self.seen.contains(&n.0)
    }

    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    /// Ordered nullifiers in insertion order (for deterministic serialization).
    pub fn as_slice(&self) -> &[[u8; 32]] {
        &self.ordered
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_crypto::nullifier::Nullifier;

    fn n(v: u8) -> Nullifier {
        Nullifier([v; 32])
    }

    #[test]
    fn insert_new_returns_true() {
        let mut s = NullifierSet::new();
        assert!(s.insert(&n(0x01)));
    }

    #[test]
    fn insert_duplicate_returns_false() {
        let mut s = NullifierSet::new();
        s.insert(&n(0x01));
        assert!(!s.insert(&n(0x01)));
    }

    #[test]
    fn contains_after_insert() {
        let mut s = NullifierSet::new();
        s.insert(&n(0x42));
        assert!(s.contains(&n(0x42)));
        assert!(!s.contains(&n(0x01)));
    }

    #[test]
    fn len_tracks_unique_insertions() {
        let mut s = NullifierSet::new();
        s.insert(&n(0x01));
        s.insert(&n(0x01));
        s.insert(&n(0x02));
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn as_slice_preserves_insertion_order() {
        let mut s = NullifierSet::new();
        s.insert(&n(0x03));
        s.insert(&n(0x01));
        s.insert(&n(0x02));
        let slice = s.as_slice();
        assert_eq!(slice[0], n(0x03).0);
        assert_eq!(slice[1], n(0x01).0);
        assert_eq!(slice[2], n(0x02).0);
    }
}
