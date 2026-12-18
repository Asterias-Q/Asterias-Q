// STARK configuration for Asterias-Q proofs.
//
// Stack: BabyBear base field → degree-4 binomial extension, Poseidon2-width-16
// for both the FRI Merkle tree and the Fiat-Shamir challenger (DuplexChallenger).
//
// Security note: FRI parameters below target ~100-bit conjectured soundness.
// Run the p3-security analyzer before mainnet to verify against the chosen
// security level and trace dimensions.

use p3_baby_bear::{BabyBear, Poseidon2BabyBear, default_babybear_poseidon2_16};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{Field, extension::BinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;

pub type Val  = BabyBear;
pub type Perm = Poseidon2BabyBear<16>;

// PaddingFreeSponge<Perm, WIDTH, RATE, OUT>
pub type AsteriasHash     = PaddingFreeSponge<Perm, 16, 8, 8>;
// TruncatedPermutation<Perm, N, CHUNK, WIDTH>: N=2 (binary Merkle), CHUNK=8
pub type AsteriasCompress = TruncatedPermutation<Perm, 2, 8, 16>;

pub type ValMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    AsteriasHash,
    AsteriasCompress,
    2,
    8,
>;

pub type Challenge     = BinomialExtensionField<Val, 4>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger    = DuplexChallenger<Val, Perm, 16, 8>;
pub type Dft           = Radix2DitParallel<Val>;
pub type Pcs           = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

/// Full STARK configuration for Asterias-Q.
pub type AsteriasConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// Build the Asterias-Q STARK config with hard-coded Poseidon2 round constants.
///
/// No external randomness is required: the permutation round constants are
/// derived deterministically from the Grain LFSR (see p3-baby-bear/src/poseidon2.rs).
pub fn new_config() -> AsteriasConfig {
    let perm = default_babybear_poseidon2_16();

    let hash           = AsteriasHash::new(perm.clone());
    let compress       = AsteriasCompress::new(perm.clone());
    let val_mmcs       = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft            = Dft::default();

    let fri_params = FriParameters {
        log_blowup:              2,  // rate = 1/4; needed for degree-3 Poseidon2 S-box constraints
        log_final_poly_len:      0,  // FRI terminates at degree 0
        max_log_arity:           1,  // binary folding
        num_queries:             100,
        batch_proof_of_work_bits:   16,
        commit_proof_of_work_bits:  16,
        query_proof_of_work_bits:   16,
        mmcs: challenge_mmcs,
    };

    let pcs        = Pcs::new(dft, val_mmcs, fri_params);
    let challenger = Challenger::new(perm);

    AsteriasConfig::new(pcs, challenger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_uni_stark::{prove, verify};

    struct TrivialAir;

    impl<F> BaseAir<F> for TrivialAir {
        fn width(&self) -> usize { 1 }
    }

    impl<AB: AirBuilder> Air<AB> for TrivialAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            // x * (x - 1) == 0  (each cell must be 0 or 1)
            let x: AB::Expr = local[0].into();
            builder.assert_zero(x.clone() * (x - AB::Expr::ONE));
        }
    }

    #[test]
    fn config_constructs_without_panic() {
        let _ = new_config();
    }

    #[test]
    fn prove_and_verify_trivial_air() {
        let config = new_config();
        let air    = TrivialAir;
        // 8-row all-ones trace — satisfies x*(x-1)==0 since 1*(1-1)=0
        let trace  = RowMajorMatrix::new(
            vec![BabyBear::ONE; 8],
            1,
        );
        let proof = prove(&config, &air, trace, &[]).expect("prove failed");
        verify(&config, &air, &proof, &[]).expect("verify failed");
    }
}
