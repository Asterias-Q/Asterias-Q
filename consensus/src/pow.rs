// Proof-of-work stub.
//
// A real PoW scheme (e.g. RandomX) will replace this before mainnet.
// For the local devnet we use a simple leading-zeros check on the block hash:
//   difficulty = number of leading zero bits required in the hash.
//   difficulty = 0 → any hash passes (useful for tests).
//
// The miner increments the nonce until the hash satisfies the target.

use crate::block::{block_hash, BlockHeader};

/// Returns true if `hash` satisfies `difficulty` leading zero bits.
pub fn check_pow(hash: &[u8; 32], difficulty: u32) -> bool {
    if difficulty == 0 {
        return true;
    }
    let full_bytes = (difficulty / 8) as usize;
    let remainder  = difficulty % 8;

    // Check full zero bytes.
    if hash[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    // Check partial byte.
    if remainder > 0 {
        let mask = 0xFF_u8 << (8 - remainder);
        if hash[full_bytes] & mask != 0 {
            return false;
        }
    }
    true
}

/// Find a nonce for `header` satisfying `difficulty` leading zero bits.
///
/// Sets `header.nonce` and returns the nonce.  With difficulty=0 this returns
/// immediately.  For tests, use difficulty ≤ 8 to keep runtimes short.
pub fn mine(header: &mut BlockHeader, difficulty: u32) -> u64 {
    loop {
        let hash = block_hash(header);
        if check_pow(&hash, difficulty) {
            return header.nonce;
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::genesis_block;

    #[test]
    fn zero_difficulty_always_passes() {
        assert!(check_pow(&[0xFFu8; 32], 0));
        assert!(check_pow(&[0u8; 32], 0));
    }

    #[test]
    fn eight_bit_difficulty() {
        let mut hash = [0u8; 32];
        assert!(check_pow(&hash, 8));

        hash[0] = 1;
        assert!(!check_pow(&hash, 8));
    }

    #[test]
    fn mine_difficulty_zero() {
        let mut b = genesis_block(0);
        let nonce = mine(&mut b.header, 0);
        assert_eq!(nonce, 0); // No iteration needed.
    }

    #[test]
    fn mine_difficulty_4() {
        let mut b = genesis_block(42);
        mine(&mut b.header, 4);
        let hash = block_hash(&b.header);
        assert!(check_pow(&hash, 4));
    }
}
