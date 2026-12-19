#![allow(clippy::needless_range_loop)]
// Batch ownership proof AIR — k=2 witnesses, one STARK.
//
// Proves that the prover knows two spend_keys such that:
//   owner_commitment_i == Poseidon2(spend_key_i || rho_i)[0..8]  for i ∈ {0, 1}
//
// Compared with two separate `OwnershipAir` proofs, one batch proof eliminates
// the entire second FRI commitment while keeping the same trace height (2 rows
// is the FRI minimum for both single and batch ownership).
//
// ── Trace layout (2 rows) ─────────────────────────────────────────────────────
//   cols [0..PERM_COLS)  — Poseidon2Cols<16,7,1,4,13>  (same as OwnershipAir)
//     row 0: inputs[0..8] = spend_key_0, inputs[8..16] = rho_0
//     row 1: inputs[0..8] = spend_key_1, inputs[8..16] = rho_1
//
// BATCH_TRACE_WIDTH = PERM_COLS = 298  (no extra columns — selector logic is
// absorbed into when_first_row / when_last_row)
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0..8)    — owner_commitment_0
//   pv[8..16)   — rho_0
//   pv[16..24)  — owner_commitment_1
//   pv[24..32)  — rho_1
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   Both rows:
//     1. Poseidon2 permutation correctness
//   First row (witness 0):
//     2. inputs[8+j] == pv_rho_0_j   (rho binding)
//     3. output[j]   == pv_oc_0_j    (owner-commitment binding)
//   Last row (witness 1):
//     4. inputs[8+j] == pv_rho_1_j
//     5. output[j]   == pv_oc_1_j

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

pub const BATCH_OWN_TRACE_WIDTH: usize = PERM_COLS; // 298 — no extra columns

pub const BATCH_OWN_PV_OC_0:  usize = 0;
pub const BATCH_OWN_PV_RHO_0: usize = HASH_ELEMS;
pub const BATCH_OWN_PV_OC_1:  usize = 2 * HASH_ELEMS;
pub const BATCH_OWN_PV_RHO_1: usize = 3 * HASH_ELEMS;
pub const BATCH_OWN_NUM_PV:   usize = 4 * HASH_ELEMS; // 32

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct BatchOwnershipAir {
    constants: MembershipRc,
}

impl BatchOwnershipAir {
    pub fn new() -> Self {
        Self { constants: canonical_rc() }
    }
}

impl Default for BatchOwnershipAir {
    fn default() -> Self { Self::new() }
}

impl<F> BaseAir<F> for BatchOwnershipAir {
    fn width(&self) -> usize { BATCH_OWN_TRACE_WIDTH }
    fn num_public_values(&self) -> usize { BATCH_OWN_NUM_PV }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for BatchOwnershipAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();

        let p2: &P2Cols<AB::Var> = local.borrow();

        // ── 1. Poseidon2 permutation correctness (every row) ─────────────────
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

        // Extract output = ending_full_rounds[last].post[0..8].
        let last_round = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        let output: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| p2.ending_full_rounds[last_round].post[j].into());

        // Copy PVs before any `when_*` calls.
        let pv_oc_0:  [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_OWN_PV_OC_0  + j]);
        let pv_rho_0: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_OWN_PV_RHO_0 + j]);
        let pv_oc_1:  [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_OWN_PV_OC_1  + j]);
        let pv_rho_1: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_OWN_PV_RHO_1 + j]);

        // ── 2–3. First row: bind witness 0 ───────────────────────────────────
        {
            let mut wfr = builder.when_first_row();
            for j in 0..HASH_ELEMS {
                let rho_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
                wfr.assert_eq(rho_j,            pv_rho_0[j].into());
                wfr.assert_eq(output[j].clone(), pv_oc_0[j].into());
            }
        }

        // ── 4–5. Last row: bind witness 1 ────────────────────────────────────
        {
            let mut wlr = builder.when_last_row();
            for j in 0..HASH_ELEMS {
                let rho_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
                wlr.assert_eq(rho_j,            pv_rho_1[j].into());
                wlr.assert_eq(output[j].clone(), pv_oc_1[j].into());
            }
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

pub struct BatchOwnershipWitness {
    pub spend_key_0: [u8; 32],
    pub rho_0:       [u8; 32],
    pub spend_key_1: [u8; 32],
    pub rho_1:       [u8; 32],
}

fn make_ownership_row(
    spend_key: &[u8; 32],
    rho:       &[u8; 32],
) -> Vec<BabyBear> {
    let spend_e = bytes_to_elems(spend_key);
    let rho_e   = bytes_to_elems(rho);

    let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
    perm_input[..HASH_ELEMS].copy_from_slice(&spend_e);
    perm_input[HASH_ELEMS..].copy_from_slice(&rho_e);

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

pub fn build_batch_ownership_trace(
    w: &BatchOwnershipWitness,
) -> RowMajorMatrix<BabyBear> {
    let row0 = make_ownership_row(&w.spend_key_0, &w.rho_0);
    let row1 = make_ownership_row(&w.spend_key_1, &w.rho_1);
    let mut data = row0;
    data.extend_from_slice(&row1);
    RowMajorMatrix::new(data, BATCH_OWN_TRACE_WIDTH)
}

pub fn batch_ownership_public_values(
    spend_key_0: &[u8; 32],
    rho_0:       &[u8; 32],
    spend_key_1: &[u8; 32],
    rho_1:       &[u8; 32],
) -> Vec<BabyBear> {
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_field::PrimeCharacteristicRing;
    use p3_symmetric::Permutation;

    let perm = default_babybear_poseidon2_16();

    let compute_oc = |sk: &[u8; 32], rho: &[u8; 32]| -> [BabyBear; HASH_ELEMS] {
        let sk_e  = bytes_to_elems(sk);
        let rho_e = bytes_to_elems(rho);
        let mut s = [BabyBear::ZERO; PERM_WIDTH];
        s[..HASH_ELEMS].copy_from_slice(&sk_e);
        s[HASH_ELEMS..].copy_from_slice(&rho_e);
        perm.permute_mut(&mut s);
        s[..HASH_ELEMS].try_into().unwrap()
    };

    let oc_0  = compute_oc(spend_key_0, rho_0);
    let rho_e0 = bytes_to_elems(rho_0);
    let oc_1  = compute_oc(spend_key_1, rho_1);
    let rho_e1 = bytes_to_elems(rho_1);

    let mut pv = Vec::with_capacity(BATCH_OWN_NUM_PV);
    pv.extend_from_slice(&oc_0);
    pv.extend_from_slice(&rho_e0);
    pv.extend_from_slice(&oc_1);
    pv.extend_from_slice(&rho_e1);
    pv
}

/// Prove that the prover knows two spend keys whose commitments match.
pub fn prove_batch_ownership(
    spend_key_0: &[u8; 32],
    rho_0:       &[u8; 32],
    spend_key_1: &[u8; 32],
    rho_1:       &[u8; 32],
) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let w = BatchOwnershipWitness {
        spend_key_0: *spend_key_0, rho_0: *rho_0,
        spend_key_1: *spend_key_1, rho_1: *rho_1,
    };
    let pv    = batch_ownership_public_values(spend_key_0, rho_0, spend_key_1, rho_1);
    let trace = build_batch_ownership_trace(&w);
    let air   = BatchOwnershipAir::new();
    prove(&new_config(), &air, trace, &pv).expect("batch ownership proof")
}

/// Verify a batch ownership proof.
pub fn verify_batch_ownership(
    proof:       &crate::AsteriasProof,
    spend_key_0: &[u8; 32],
    rho_0:       &[u8; 32],
    spend_key_1: &[u8; 32],
    rho_1:       &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = batch_ownership_public_values(spend_key_0, rho_0, spend_key_1, rho_1);
    let air = BatchOwnershipAir::new();
    verify(&new_config(), &air, proof, &pv)
}

/// Build public values from pre-computed owner_commitment bytes instead of spend keys.
pub fn batch_ownership_pv_from_commitments(
    oc_0:  &[u8; 32],
    rho_0: &[u8; 32],
    oc_1:  &[u8; 32],
    rho_1: &[u8; 32],
) -> Vec<BabyBear> {
    let mut pv = Vec::with_capacity(BATCH_OWN_NUM_PV);
    pv.extend_from_slice(&bytes_to_elems(oc_0));
    pv.extend_from_slice(&bytes_to_elems(rho_0));
    pv.extend_from_slice(&bytes_to_elems(oc_1));
    pv.extend_from_slice(&bytes_to_elems(rho_1));
    pv
}

/// Verify a batch ownership proof without the spend keys.
///
/// The chain verifier supplies the two owner_commitments and `rho` values
/// from the proof bundle rather than the private spend keys.
pub fn verify_batch_ownership_public(
    proof: &crate::AsteriasProof,
    oc_0:  &[u8; 32],
    rho_0: &[u8; 32],
    oc_1:  &[u8; 32],
    rho_1: &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = batch_ownership_pv_from_commitments(oc_0, rho_0, oc_1, rho_1);
    let air = BatchOwnershipAir::new();
    verify(&new_config(), &air, proof, &pv)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ownership::prove_ownership;
    use p3_air::{check_all_constraints, check_constraints};

    fn sk0() -> [u8; 32] { [0x11u8; 32] }
    fn sk1() -> [u8; 32] { [0x22u8; 32] }
    fn rho0() -> [u8; 32] { [0xAAu8; 32] }
    fn rho1() -> [u8; 32] { [0xBBu8; 32] }

    #[test]
    fn batch_ownership_constraints_check() {
        let w   = BatchOwnershipWitness {
            spend_key_0: sk0(), rho_0: rho0(),
            spend_key_1: sk1(), rho_1: rho1(),
        };
        let trace = build_batch_ownership_trace(&w);
        let pv    = batch_ownership_public_values(&sk0(), &rho0(), &sk1(), &rho1());
        let air   = BatchOwnershipAir::new();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn batch_ownership_prove_and_verify() {
        let proof = prove_batch_ownership(&sk0(), &rho0(), &sk1(), &rho1());
        verify_batch_ownership(&proof, &sk0(), &rho0(), &sk1(), &rho1())
            .expect("batch ownership verify failed");
    }

    #[test]
    fn wrong_spend_key_fails() {
        let w   = BatchOwnershipWitness {
            spend_key_0: [0xFFu8; 32], rho_0: rho0(), // wrong key
            spend_key_1: sk1(),         rho_1: rho1(),
        };
        let trace = build_batch_ownership_trace(&w);
        let pv    = batch_ownership_public_values(&sk0(), &rho0(), &sk1(), &rho1());
        let air   = BatchOwnershipAir::new();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong spend key should fail");
    }

    #[test]
    fn wrong_rho_fails() {
        let proof = prove_batch_ownership(&sk0(), &rho0(), &sk1(), &rho1());
        let bad_rho = [0xFFu8; 32];
        verify_batch_ownership(&proof, &sk0(), &bad_rho, &sk1(), &rho1())
            .expect_err("wrong rho should fail");
    }

    // Demonstrate FRI amortisation for ownership proofs.
    #[test]
    fn batch_ownership_smaller_than_two_singles() {
        let (p0, _, _) = prove_ownership(&sk0(), &rho0());
        let (p1, _, _) = prove_ownership(&sk1(), &rho1());
        let single_total = crate::encode_proof(&p0).len() + crate::encode_proof(&p1).len();

        let pb = prove_batch_ownership(&sk0(), &rho0(), &sk1(), &rho1());
        let batch_total = crate::encode_proof(&pb).len();

        println!(
            "2 × single ownership = {} bytes,  1 × batch = {} bytes  ({:.0}%)",
            single_total, batch_total,
            100.0 * batch_total as f64 / single_total as f64,
        );
        assert!(
            batch_total < single_total,
            "batch ({} bytes) should be smaller than two singles ({} bytes)",
            batch_total, single_total,
        );
    }
}
