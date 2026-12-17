// Block reward emission schedule.
//
// Initial reward: 50 tokens (5_000_000_000 base units, 8 decimal places).
// Halves every HALVING_INTERVAL blocks.  Drops to zero after 64 halvings
// (~13.4 million blocks).

/// Base units per token (8 decimal places, like Bitcoin).
pub const BASE_UNITS_PER_TOKEN: u64 = 100_000_000;

/// Initial block reward in base units (50 tokens).
pub const INITIAL_REWARD: u64 = 50 * BASE_UNITS_PER_TOKEN;

/// Number of blocks between halvings.
pub const HALVING_INTERVAL: u64 = 210_000;

/// Block reward at `height`.  Returns 0 after 64 halvings.
pub fn block_reward(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= 64 {
        return 0;
    }
    INITIAL_REWARD >> halvings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_reward() {
        assert_eq!(block_reward(0), INITIAL_REWARD);
        assert_eq!(block_reward(209_999), INITIAL_REWARD);
    }

    #[test]
    fn first_halving() {
        assert_eq!(block_reward(210_000), INITIAL_REWARD / 2);
        assert_eq!(block_reward(419_999), INITIAL_REWARD / 2);
    }

    #[test]
    fn second_halving() {
        assert_eq!(block_reward(420_000), INITIAL_REWARD / 4);
    }

    #[test]
    fn reward_reaches_zero() {
        // After 64 halvings (block 64 * 210_000 = 13_440_000)
        assert_eq!(block_reward(64 * HALVING_INTERVAL), 0);
        assert_eq!(block_reward(u64::MAX), 0);
    }

    #[test]
    fn total_supply_bounded() {
        // Sum of all block rewards converges to ~21 million tokens.
        // Check that partial sum over first 10 halvings is in expected range.
        let mut total: u128 = 0;
        for era in 0u64..10 {
            let reward = block_reward(era * HALVING_INTERVAL) as u128;
            total += reward * HALVING_INTERVAL as u128;
        }
        let tokens = total / BASE_UNITS_PER_TOKEN as u128;
        // Should be close to 21_000_000 * (1 - 1/1024) ≈ 20_979_492
        assert!(tokens > 20_900_000 && tokens < 21_000_000);
    }
}
