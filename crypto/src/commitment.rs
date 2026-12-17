use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

pub const OUTPUT_LEN: usize = 64;
pub const DOMAIN_NOTE: &[u8] = b"asterias-q:commitment:note";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment(pub [u8; OUTPUT_LEN]);

/// Domain-separated SHAKE256 commitment over arbitrary data.
/// C = SHAKE256(domain || data), output 512 bits.
pub fn commit(domain: &[u8], data: &[u8]) -> Commitment {
    let mut h = Shake256::default();
    h.update(domain);
    h.update(data);
    let mut reader = h.finalize_xof();
    let mut out = [0u8; OUTPUT_LEN];
    reader.read(&mut out);
    Commitment(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let a = commit(DOMAIN_NOTE, b"test-note");
        let b = commit(DOMAIN_NOTE, b"test-note");
        assert_eq!(a, b);
    }

    #[test]
    fn domain_separation() {
        let a = commit(b"domain-a", b"data");
        let b = commit(b"domain-b", b"data");
        assert_ne!(a, b);
    }

    #[test]
    fn different_data() {
        let a = commit(DOMAIN_NOTE, b"note-1");
        let b = commit(DOMAIN_NOTE, b"note-2");
        assert_ne!(a, b);
    }
}
