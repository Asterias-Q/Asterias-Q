// Ownership proof AIR.
//
// Proves: the prover knows a spend_key such that
//   owner_commitment == Poseidon2BabyBear<16>(spend_key_elems || rho_elems)[0..8]
// without revealing spend_key.
//
// SHAKE256 boundary: the note's outer commitment C = SHAKE256(note_data) is
// on-chain.  owner_commitment is an *internal* field inside the encrypted note,
// computed with Poseidon2 so it is verifiable in-circuit.
//
// ── Trace layout (2 rows, each holding one full Poseidon2 permutation) ────────
//   cols [0..PERM_COLS)  — Poseidon2Cols<16,7,1,4,13> layout
//     inputs[0..8]       = spend_key (8 BabyBear elements, private)
//     inputs[8..16]      = rho       (8 BabyBear elements, semi-public)
//     ending_full_rounds[3].post[0..8] = owner_commitment (hash output)
//
// TRACE_WIDTH = PERM_COLS = 298 (no direction bit column)
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0..8)   — owner_commitment (Poseidon2 output)
//   pv[8..16)  — rho              (second half of Poseidon2 input)
//
// ── Constraints (applied to every row) ───────────────────────────────────────
//   1. Poseidon2 permutation correctness (21 rounds, x^7 S-box, 1 register)
//      — max constraint degree = 3; requires log_blowup ≥ 2
//   2. inputs[8+j] == pv_rho[j]                     for j in 0..8  (rho binding)
//   3. ending_full_rounds[3].post[j] == pv_owner[j]  for j in 0..8  (output binding)
//
// No transition constraints — both rows in the 2-row trace are identical.
// (2 rows is the minimum power-of-two for the FRI protocol.)

use core::borrow::{Borrow, BorrowMut};
use core::mem::MaybeUninit;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL, BABYBEAR_S_BOX_DEGREE,
};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{
    FullRound, PartialRound, Poseidon2Cols, RoundConstants, SBox,
    generate_trace_rows_for_perm,
};

use crate::membership::{bytes_to_elems, HASH_ELEMS, PERM_COLS, PERM_WIDTH};

// ── Layout constants ──────────────────────────────────────────────────────────

pub const TRACE_WIDTH: usize = PERM_COLS; // 298 — no direction bit column

pub const NUM_PUBLIC_VALUES: usize = 2 * HASH_ELEMS; // owner_commitment[8] || rho[8]
pub const PV_OWNER_START: usize = 0;
pub const PV_RHO_START:   usize = HASH_ELEMS;

// ── Round-constants type alias ────────────────────────────────────────────────

type OwnershipRc = RoundConstants<
    BabyBear,
    PERM_WIDTH,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

fn canonical_rc() -> OwnershipRc {
    OwnershipRc::new(
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_16_INTERNAL,
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct OwnershipAir {
    constants: OwnershipRc,
}

impl OwnershipAir {
    pub fn new() -> Self {
        Self { constants: canonical_rc() }
    }
}

impl Default for OwnershipAir {
    fn default() -> Self { Self::new() }
}

impl<F> BaseAir<F> for OwnershipAir {
    fn width(&self) -> usize { TRACE_WIDTH }
    fn num_public_values(&self) -> usize { NUM_PUBLIC_VALUES }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

// ── Inline Poseidon2 constraint helpers ───────────────────────────────────────
// Re-implement pub(crate) functions from p3-poseidon2-air.

#[inline]
fn eval_sbox<AB: AirBuilder>(
    sbox: &SBox<AB::Var, 7, 1>,
    x: &mut AB::Expr,
    builder: &mut AB,
) {
    let committed_x3: AB::Expr = sbox.0[0].into();
    builder.assert_eq(committed_x3.dup(), x.cube());
    *x = committed_x3.square() * x.dup();
}

#[inline]
fn eval_full_round<AB: AirBuilder<F = BabyBear>>(
    state: &mut [AB::Expr; PERM_WIDTH],
    full_round: &FullRound<AB::Var, PERM_WIDTH, 7, 1>,
    round_constants: &[BabyBear; PERM_WIDTH],
    builder: &mut AB,
) {
    for (i, (s, r)) in state.iter_mut().zip(round_constants.iter()).enumerate() {
        *s += r.dup();
        eval_sbox(&full_round.sbox[i], s, builder);
    }
    GenericPoseidon2LinearLayersBabyBear::external_linear_layer(state);
    for (state_i, post_i) in state.iter_mut().zip(full_round.post) {
        builder.assert_eq(state_i.clone(), post_i);
        *state_i = post_i.into();
    }
}

#[inline]
fn eval_partial_round<AB: AirBuilder<F = BabyBear>>(
    state: &mut [AB::Expr; PERM_WIDTH],
    partial_round: &PartialRound<AB::Var, 7, 1>,
    round_constant: &BabyBear,
    builder: &mut AB,
) {
    state[0] += round_constant.dup();
    eval_sbox(&partial_round.sbox, &mut state[0], builder);
    builder.assert_eq(state[0].dup(), partial_round.post_sbox);
    state[0] = partial_round.post_sbox.into();
    GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(state);
}

// ── Poseidon2Cols type alias ───────────────────────────────────────────────────

type P2Cols<V> = Poseidon2Cols<
    V,
    PERM_WIDTH,
    BABYBEAR_S_BOX_DEGREE,
    1,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

// ── Air<AB> implementation ────────────────────────────────────────────────────

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for OwnershipAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();

        // TRACE_WIDTH == PERM_COLS: borrow the entire row as Poseidon2Cols.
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

        // ── 2. Bind rho (inputs[8..16]) to pv_rho ────────────────────────────
        let pv_rho: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_RHO_START + j]);
        for j in 0..HASH_ELEMS {
            let rho_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
            builder.assert_eq(rho_j, pv_rho[j]);
        }

        // ── 3. Bind output[0..8] to pv_owner_commitment ──────────────────────
        let pv_owner: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_OWNER_START + j]);
        let last = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        for j in 0..HASH_ELEMS {
            let out_j: AB::Expr = p2.ending_full_rounds[last].post[j].into();
            builder.assert_eq(out_j, pv_owner[j]);
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

type MaybeUninitCols = Poseidon2Cols<
    MaybeUninit<BabyBear>,
    PERM_WIDTH,
    BABYBEAR_S_BOX_DEGREE,
    1,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

pub struct OwnershipWitness {
    pub spend_key: [u8; 32],
    pub rho:       [u8; 32],
}

impl OwnershipWitness {
    pub fn into_trace(self) -> RowMajorMatrix<BabyBear> {
        let spend_key_e = bytes_to_elems(&self.spend_key);
        let rho_e       = bytes_to_elems(&self.rho);

        let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
        perm_input[..HASH_ELEMS].copy_from_slice(&spend_key_e);
        perm_input[HASH_ELEMS..].copy_from_slice(&rho_e);

        let rc = canonical_rc();
        let mut perm_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
        let perm_cols: &mut MaybeUninitCols = (&mut perm_data[..]).borrow_mut();
        generate_trace_rows_for_perm::<
            BabyBear,
            GenericPoseidon2LinearLayersBabyBear,
            PERM_WIDTH,
            BABYBEAR_S_BOX_DEGREE,
            1,
            BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
        >(perm_cols, perm_input, &rc);

        // 2-row trace (minimum power-of-two for FRI); second row is a copy.
        let row: Vec<BabyBear> =
            (0..PERM_COLS).map(|j| unsafe { perm_data[j].assume_init() }).collect();
        let data = row.repeat(2);
        RowMajorMatrix::new(data, TRACE_WIDTH)
    }
}

/// Build the public-values vector `[owner_commitment[8], rho[8]]`.
///
/// Uses `default_babybear_poseidon2_16().permute_mut()` — the same function as
/// `ledger::note::owner_commitment` — so both agree on the hash value.
/// The `prove_and_verify_ownership` test then validates that `into_trace()`
/// (which uses `generate_trace_rows_for_perm`) produces a trace consistent with
/// these public values, verifying cross-method agreement.
pub fn public_values(spend_key: &[u8; 32], rho: &[u8; 32]) -> Vec<BabyBear> {
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_symmetric::Permutation;

    let perm      = default_babybear_poseidon2_16();
    let spend_e   = bytes_to_elems(spend_key);
    let rho_e     = bytes_to_elems(rho);

    let mut state = [BabyBear::ZERO; PERM_WIDTH];
    state[..HASH_ELEMS].copy_from_slice(&spend_e);
    state[HASH_ELEMS..].copy_from_slice(&rho_e);
    perm.permute_mut(&mut state);

    let owner_e: [BabyBear; HASH_ELEMS] = state[..HASH_ELEMS].try_into().unwrap();

    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&owner_e);
    pv.extend_from_slice(&rho_e);
    pv
}

/// Generate and return a full Plonky3 STARK ownership proof.
///
/// Returns `(proof, owner_commitment_bytes)`.  The 32-byte owner_commitment
/// is the same value computed by `ledger::note::owner_commitment`.
/// Panics if the witness is invalid (i.e. prover bug).
pub fn prove_ownership(
    spend_key: &[u8; 32],
    rho:       &[u8; 32],
) -> (crate::AsteriasProof, [u8; 32]) {
    use crate::config::new_config;
    use p3_field::PrimeField32;
    use p3_uni_stark::prove;
    let pv    = public_values(spend_key, rho);
    let trace = OwnershipWitness { spend_key: *spend_key, rho: *rho }.into_trace();
    let air   = OwnershipAir::new();
    let proof = prove(&new_config(), &air, trace, &pv).expect("ownership proof");
    // owner_commitment is pv[0..HASH_ELEMS] encoded as u32-LE bytes
    let mut owner_bytes = [0u8; 32];
    for (j, e) in pv[PV_OWNER_START..PV_OWNER_START + HASH_ELEMS].iter().enumerate() {
        owner_bytes[4 * j..4 * j + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    (proof, owner_bytes)
}

/// Verify an ownership proof.
pub fn verify_ownership(
    proof:     &crate::AsteriasProof,
    spend_key: &[u8; 32],
    rho:       &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = public_values(spend_key, rho);
    let air = OwnershipAir::new();
    verify(&new_config(), &air, proof, &pv)
}

/// Verify an ownership proof without the spend key.
///
/// The chain verifier knows the owner_commitment (from the proof bundle) and
/// `rho` (also in the bundle), but not the private `spend_key`.  This variant
/// constructs the expected public values directly from the commitment bytes,
/// skipping the Poseidon2 recomputation that `verify_ownership` would do.
pub fn verify_ownership_public(
    proof:            &crate::AsteriasProof,
    owner_commitment: &[u8; 32],
    rho:              &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let oc_e  = bytes_to_elems(owner_commitment);
    let rho_e = bytes_to_elems(rho);
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&oc_e);
    pv.extend_from_slice(&rho_e);
    verify(&new_config(), &OwnershipAir::new(), proof, &pv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::{check_all_constraints, check_constraints};
    use p3_uni_stark::{prove, verify};
    use crate::config::new_config;

    fn sk()  -> [u8; 32] { [0x41u8; 32] }
    fn rho() -> [u8; 32] { [0xBBu8; 32] }

    #[test]
    fn correct_witness_passes() {
        let air   = OwnershipAir::new();
        let pv    = public_values(&sk(), &rho());
        let trace = OwnershipWitness { spend_key: sk(), rho: rho() }.into_trace();
        check_constraints(&air, &trace, &pv); // panics on failure
    }

    #[test]
    fn wrong_spend_key_fails() {
        let air   = OwnershipAir::new();
        let pv    = public_values(&sk(), &rho());
        // Witness uses a different spend_key — output binding constraint catches this.
        let trace = OwnershipWitness { spend_key: [0xFFu8; 32], rho: rho() }.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "expected constraint violation");
    }

    #[test]
    fn wrong_rho_fails() {
        let air   = OwnershipAir::new();
        let pv    = public_values(&sk(), &rho());
        // Wrong rho in the witness — rho binding constraint catches this.
        let trace = OwnershipWitness { spend_key: sk(), rho: [0x01u8; 32] }.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "expected constraint violation");
    }

    #[test]
    fn prove_and_verify_ownership() {
        // Also validates that generate_trace_rows_for_perm agrees with
        // default_babybear_poseidon2_16().permute_mut() (used in public_values).
        let config = new_config();
        let air    = OwnershipAir::new();
        let pv     = public_values(&sk(), &rho());
        let trace  = OwnershipWitness { spend_key: sk(), rho: rho() }.into_trace();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }
}
