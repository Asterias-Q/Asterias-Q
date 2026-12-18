#![allow(clippy::needless_range_loop)]
// NullifierAir — proves Poseidon2(nk || leaf) = nullifier without revealing nk.
//
// A transaction reveals `nullifier` on-chain (to prevent double-spends) and
// proves it was derived correctly from the actual note being spent.  Combined
// with the MembershipAir (which uses the same `leaf` as a public value), the
// verifier can confirm the nullifier links to a real UTXO without learning
// *which* UTXO — the spend key `nk` remains private.
//
// ── Linkage to MembershipAir ─────────────────────────────────────────────────
//
//   MembershipAir PVs: leaf[8] || root[8]
//   NullifierAir  PVs: nullifier[8] || leaf[8]
//
//   Verifier checks: membership_pv_leaf[i] == nullifier_pv_leaf[i]
//   This binds: "the note in the tree" == "the note whose nullifier is revealed"
//
// ── Trace layout ─────────────────────────────────────────────────────────────
//   cols [0..PERM_COLS) — Poseidon2Cols<16,7,1,4,13>
//     inputs[0..8]  = nullifier_key (private)
//     inputs[8..16] = leaf_hash     (public, matches MembershipAir PV)
//     ending_full_rounds[last].post[0..8] = nullifier (output, public)
//
// TRACE_WIDTH = PERM_COLS = 298  (same as OwnershipAir, no extra columns)
// 2 rows (FRI minimum; both rows identical, no transition constraints)
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0..8)   — nullifier (Poseidon2 output)
//   pv[8..16)  — leaf_hash (Poseidon2 input, second half)
//
// ── Constraints (every row) ───────────────────────────────────────────────────
//   1. Poseidon2 permutation correctness
//   2. inputs[8+j] == pv_leaf[j]       for j in 0..8  (leaf binding)
//   3. output[j]   == pv_nullifier[j]  for j in 0..8  (nullifier binding)

use core::borrow::{Borrow, BorrowMut};
use core::mem::MaybeUninit;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::generate_trace_rows_for_perm;

use crate::membership::{
    canonical_rc, bytes_to_elems, eval_full_round, eval_partial_round,
    MaybeUninitCols, MembershipRc, P2Cols,
    HASH_ELEMS, PERM_COLS, PERM_WIDTH,
};

// ── Layout constants ──────────────────────────────────────────────────────────

pub const TRACE_WIDTH:        usize = PERM_COLS; // 298
pub const NUM_PUBLIC_VALUES:  usize = 2 * HASH_ELEMS; // nullifier[8] || leaf[8]
pub const PV_NULLIFIER_START: usize = 0;
pub const PV_LEAF_START:      usize = HASH_ELEMS;

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct NullifierAir {
    constants: MembershipRc,
}

impl NullifierAir {
    pub fn new() -> Self {
        Self { constants: canonical_rc() }
    }
}

impl Default for NullifierAir {
    fn default() -> Self { Self::new() }
}

impl<F> BaseAir<F> for NullifierAir {
    fn width(&self) -> usize { TRACE_WIDTH }
    fn num_public_values(&self) -> usize { NUM_PUBLIC_VALUES }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for NullifierAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();
        let p2: &P2Cols<AB::Var> = local.borrow();

        // ── 1. Poseidon2 permutation correctness ─────────────────────────────
        {
            let mut state: [AB::Expr; PERM_WIDTH] = p2.inputs.map(|x| x.into());
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);

            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &p2.beginning_full_rounds[r],
                    &self.constants.beginning_full_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16 {
                eval_partial_round(
                    &mut state,
                    &p2.partial_rounds[r],
                    &self.constants.partial_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &p2.ending_full_rounds[r],
                    &self.constants.ending_full_round_constants()[r],
                    builder,
                );
            }
        }

        let last_round = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        let output: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| p2.ending_full_rounds[last_round].post[j].into());

        let pv_nullifier: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_NULLIFIER_START + j]);
        let pv_leaf: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_LEAF_START + j]);

        // ── 2. Leaf binding ───────────────────────────────────────────────────
        for j in 0..HASH_ELEMS {
            let inp_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
            builder.assert_eq(inp_j, pv_leaf[j].into());
        }

        // ── 3. Nullifier output binding ───────────────────────────────────────
        for j in 0..HASH_ELEMS {
            builder.assert_eq(output[j].clone(), pv_nullifier[j].into());
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

fn make_nullifier_row(nk: &[u8; 32], leaf: &[u8; 32]) -> Vec<BabyBear> {
    let nk_e   = bytes_to_elems(nk);
    let leaf_e = bytes_to_elems(leaf);

    let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
    perm_input[..HASH_ELEMS].copy_from_slice(&nk_e);
    perm_input[HASH_ELEMS..].copy_from_slice(&leaf_e);

    let rc = canonical_rc();
    let mut perm_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
    let perm_cols: &mut MaybeUninitCols = perm_data[..].borrow_mut();
    generate_trace_rows_for_perm::<
        BabyBear,
        GenericPoseidon2LinearLayersBabyBear,
        PERM_WIDTH, 7, 1,
        BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
        BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    >(perm_cols, perm_input, &rc);

    (0..PERM_COLS).map(|j| unsafe { perm_data[j].assume_init() }).collect()
}

fn into_trace(nk: &[u8; 32], leaf: &[u8; 32]) -> RowMajorMatrix<BabyBear> {
    let row = make_nullifier_row(nk, leaf);
    // Duplicate for 2-row FRI minimum (identical rows, no transition constraints).
    let mut data = row.clone();
    data.extend_from_slice(&row);
    RowMajorMatrix::new(data, TRACE_WIDTH)
}

pub fn public_values(nk: &[u8; 32], leaf: &[u8; 32]) -> Vec<BabyBear> {
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_field::PrimeCharacteristicRing;
    use p3_symmetric::Permutation;

    let nk_e   = bytes_to_elems(nk);
    let leaf_e = bytes_to_elems(leaf);
    let mut state = [BabyBear::ZERO; PERM_WIDTH];
    state[..HASH_ELEMS].copy_from_slice(&nk_e);
    state[HASH_ELEMS..].copy_from_slice(&leaf_e);
    default_babybear_poseidon2_16().permute_mut(&mut state);

    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&state[..HASH_ELEMS]); // nullifier elements
    pv.extend_from_slice(&leaf_e);               // leaf elements
    pv
}

/// Prove nullifier correctness: `Poseidon2(nk || leaf)[0..8] == nullifier`.
pub fn prove_nullifier(nk: &[u8; 32], leaf: &[u8; 32]) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let pv    = public_values(nk, leaf);
    let trace = into_trace(nk, leaf);
    let air   = NullifierAir::new();
    prove(&new_config(), &air, trace, &pv).expect("nullifier proof")
}

/// Verify a nullifier proof.
///
/// The verifier supplies the on-chain `nullifier_bytes` and the `leaf_hash`
/// from the corresponding membership proof.  The nullifier key remains private.
pub fn verify_nullifier(
    proof:          &crate::AsteriasProof,
    nullifier_bytes: &[u8; 32],
    leaf_hash:       &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;

    let nf_e   = bytes_to_elems(nullifier_bytes);
    let leaf_e = bytes_to_elems(leaf_hash);
    let mut pv: Vec<BabyBear> = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&nf_e);
    pv.extend_from_slice(&leaf_e);

    let air = NullifierAir::new();
    verify(&new_config(), &air, proof, &pv)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::check_constraints;
    use p3_field::PrimeField32;

    fn nk()   -> [u8; 32] { [0x11u8; 32] }
    fn leaf() -> [u8; 32] { [0x22u8; 32] }

    #[test]
    fn nullifier_constraints_check() {
        let trace = into_trace(&nk(), &leaf());
        let pv    = public_values(&nk(), &leaf());
        let air   = NullifierAir::new();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn nullifier_prove_and_verify() {
        let proof = prove_nullifier(&nk(), &leaf());
        verify_nullifier(&proof, &nullifier_output(&nk(), &leaf()), &leaf())
            .expect("nullifier verify should pass");
    }

    #[test]
    fn wrong_nullifier_bytes_fail() {
        let proof = prove_nullifier(&nk(), &leaf());
        let bad   = [0xFFu8; 32];
        verify_nullifier(&proof, &bad, &leaf())
            .expect_err("wrong nullifier should fail");
    }

    #[test]
    fn wrong_leaf_fails() {
        let proof    = prove_nullifier(&nk(), &leaf());
        let bad_leaf = [0xFFu8; 32];
        verify_nullifier(&proof, &nullifier_output(&nk(), &leaf()), &bad_leaf)
            .expect_err("wrong leaf should fail");
    }

    #[test]
    fn matches_crypto_derive() {
        // Consistency: the proof's nullifier must match what crypto::nullifier::derive produces.
        let pv       = public_values(&nk(), &leaf());
        let nf_elems = &pv[..HASH_ELEMS];
        let mut out = [0u8; 32];
        for (i, e) in nf_elems.iter().enumerate() {
            out[4*i..4*i+4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
        }
        let expected = asterias_crypto::nullifier::derive(&nk(), &leaf()).0;
        assert_eq!(out, expected, "NullifierAir output must match crypto::nullifier::derive");
    }

    fn nullifier_output(nk: &[u8; 32], leaf: &[u8; 32]) -> [u8; 32] {
        asterias_crypto::nullifier::derive(nk, leaf).0
    }
}
