// Difficulty adjustment for Asterias-Q PoW.
//
// The chain tracks difficulty as a u32 count of required leading zero bits in
// the block hash.  Every ADJUSTMENT_WINDOW blocks the chain measures the
// elapsed wall time and adjusts the difficulty by ±1 bit to keep the block
// rate near TARGET_BLOCK_SECS.
//
// Local devnet defaults (chosen for fast iteration):
//   ADJUSTMENT_WINDOW   = 10 blocks
//   TARGET_BLOCK_SECS   = 30 seconds per block
//
// Mainnet parameters will be tuned after benchmark baselines are established.
//
// Adjustment rule (conservative ±1 bit per window):
//   actual_secs < target_secs / 2  →  difficulty += 1  (blocks too fast)
//   actual_secs > target_secs * 2  →  difficulty -= 1  (blocks too slow)
//   otherwise                      →  unchanged
//
// Clamped to [MIN_DIFFICULTY, MAX_DIFFICULTY].

/// Number of blocks between difficulty re-evaluations (devnet).
pub const ADJUSTMENT_WINDOW: u64 = 10;

/// Target seconds per block (devnet).
pub const TARGET_BLOCK_SECS: u64 = 30;

/// Starting difficulty (1 leading zero bit — roughly 1-in-2 hashes pass).
pub const INITIAL_DIFFICULTY: u32 = 1;

pub const MIN_DIFFICULTY: u32 = 0;
pub const MAX_DIFFICULTY: u32 = 32;

/// Compute the difficulty for the next adjustment window.
///
/// `window_start_ts` and `window_end_ts` are Unix timestamps (seconds) of the
/// first and last block in the completed window.  Returns the new difficulty
/// clamped to [MIN_DIFFICULTY, MAX_DIFFICULTY].
pub fn adjust(current: u32, window_start_ts: u64, window_end_ts: u64) -> u32 {
    let target_secs  = ADJUSTMENT_WINDOW * TARGET_BLOCK_SECS;
    let actual_secs  = window_end_ts.saturating_sub(window_start_ts).max(1);

    if actual_secs * 2 < target_secs {
        // Blocks came in too fast — increase difficulty.
        current.saturating_add(1).min(MAX_DIFFICULTY)
    } else if actual_secs > target_secs * 2 {
        // Blocks came in too slow — decrease difficulty.
        current.saturating_sub(1).max(MIN_DIFFICULTY)
    } else {
        current
    }
}

/// True if `height` is the last block of an adjustment window.
pub fn is_adjustment_block(height: u64) -> bool {
    height > 0 && height % ADJUSTMENT_WINDOW == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_fast_increases_difficulty() {
        // Window should take 300 s but took only 10 s.
        let d = adjust(8, 0, 10);
        assert_eq!(d, 9);
    }

    #[test]
    fn too_slow_decreases_difficulty() {
        // Window should take 300 s but took 2000 s.
        let d = adjust(8, 0, 2000);
        assert_eq!(d, 7);
    }

    #[test]
    fn on_target_unchanged() {
        // Window took exactly 300 s — no adjustment.
        let d = adjust(8, 0, 300);
        assert_eq!(d, 8);
    }

    #[test]
    fn within_2x_unchanged() {
        // 150 s is within [150, 600] target band.
        assert_eq!(adjust(8, 0, 150), 8);
        // 600 s is at the boundary — still unchanged.
        assert_eq!(adjust(8, 0, 600), 8);
        // 601 s is just over 2×, decrease.
        assert_eq!(adjust(8, 0, 601), 7);
    }

    #[test]
    fn clamped_at_max() {
        assert_eq!(adjust(MAX_DIFFICULTY, 0, 1), MAX_DIFFICULTY);
    }

    #[test]
    fn clamped_at_min() {
        assert_eq!(adjust(MIN_DIFFICULTY, 0, 9999), MIN_DIFFICULTY);
    }

    #[test]
    fn adjustment_block_detection() {
        assert!(!is_adjustment_block(0));
        assert!(!is_adjustment_block(9));
        assert!(is_adjustment_block(10));
        assert!(!is_adjustment_block(11));
        assert!(is_adjustment_block(20));
    }
}
