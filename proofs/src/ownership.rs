#![allow(clippy::needless_range_loop)]
// Combined key-linkage AIR — proves ownership AND nk derivation share the same sk.
//
// The AIR proves two Poseidon2 permutations in a single proof:
//
//   LEFT  half: Poseidon2(spend_key || rho)   = owner_commitment   (oc)
//   RIGHT half: Poseidon2(spend_key || D_NK)  = nullifier_key_bb   (nk_bb)
//
// A cross-constraint enforces that BOTH halves use the SAME spend_key.
// A domain constraint enforces that the right half's second input equals D_NK.
//
// This closes the nk-sk linkage gap: a prover who uses a fake nk in a spend
// proof would need to also supply a fake spend_key that proves oc, but oc is
// on-chain and tied to the real spend_key.
//
// ── Trace layout (2 rows, each 596 columns = 2 × PERM_COLS) ──────────────────
//   cols [0..PERM_COLS)         — left  Poseidon2Cols (sk || rho  → oc)
//   cols [PERM_COLS..2*PERM_COLS) — right Poseidon2Cols (sk || D_NK → nk_bb)
//
// ── Public values (16 BabyBear elements) ─────────────────────────────────────
//   pv[0..8)   — owner_commitment (left output)
//   pv[8..16)  — nk_bb            (right output)
//
// ── Constraints (applied to every row) ───────────────────────────────────────
//   1a. Left  Poseidon2 permutation correctness
//   1b. Right Poseidon2 permutation correctness
//   2.  left.output[0..8]   == pv_oc[0..8]       (output binding)
//   3.  right.output[0..8]  == pv_nk[0..8]       (output binding)
//   4.  left.inputs[0..8]   == right.inputs[0..8] (same spend_key)
//   5.  right.inputs[8..16] == D_NK_bb            (domain enforcement)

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

pub const TRACE_WIDTH:        usize = 2 * PERM_COLS; // 596
pub const NUM_PUBLIC_VALUES:  usize = 2 * HASH_ELEMS; // 16
pub const PV_OWNER_START:     usize = 0;
pub const PV_NK_START:        usize = HASH_ELEMS; // 8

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
    /// D_NK as BabyBear elements — enforced as the right half's second input.
    d_nk_bb:   [BabyBear; HASH_ELEMS],
}

impl OwnershipAir {
    pub fn new() -> Self {
        Self {
            constants: canonical_rc(),
            d_nk_bb:   bytes_to_elems(&asterias_crypto::keys::D_NK),
        }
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

        // Borrow each half of the double-width row as independent Poseidon2Cols.
        let left_p2:  &P2Cols<AB::Var> = local[..PERM_COLS].borrow();
        let right_p2: &P2Cols<AB::Var> = local[PERM_COLS..2 * PERM_COLS].borrow();

        // ── 1a. Left Poseidon2 correctness ───────────────────────────────────
        {
            let mut state: [AB::Expr; PERM_WIDTH] = left_p2.inputs.map(|x| x.into());
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &left_p2.beginning_full_rounds[r],
                    &self.constants.beginning_full_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16 {
                eval_partial_round(
                    &mut state,
                    &left_p2.partial_rounds[r],
                    &self.constants.partial_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &left_p2.ending_full_rounds[r],
                    &self.constants.ending_full_round_constants()[r],
                    builder,
                );
            }
        }

        // ── 1b. Right Poseidon2 correctness ──────────────────────────────────
        {
            let mut state: [AB::Expr; PERM_WIDTH] = right_p2.inputs.map(|x| x.into());
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &right_p2.beginning_full_rounds[r],
                    &self.constants.beginning_full_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16 {
                eval_partial_round(
                    &mut state,
                    &right_p2.partial_rounds[r],
                    &self.constants.partial_round_constants()[r],
                    builder,
                );
            }
            for r in 0..BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS {
                eval_full_round(
                    &mut state,
                    &right_p2.ending_full_rounds[r],
                    &self.constants.ending_full_round_constants()[r],
                    builder,
                );
            }
        }

        let last = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;

        // ── 2. Bind left output[0..8] to pv_oc ──────────────────────────────
        let pv_oc: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_OWNER_START + j]);
        for j in 0..HASH_ELEMS {
            let out_j: AB::Expr = left_p2.ending_full_rounds[last].post[j].into();
            builder.assert_eq(out_j, pv_oc[j]);
        }

        // ── 3. Bind right output[0..8] to pv_nk_bb ──────────────────────────
        let pv_nk: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_NK_START + j]);
        for j in 0..HASH_ELEMS {
            let out_j: AB::Expr = right_p2.ending_full_rounds[last].post[j].into();
            builder.assert_eq(out_j, pv_nk[j]);
        }

        // ── 4. Cross-constraint: same spend_key in both halves ───────────────
        // left.inputs[0..8] == right.inputs[0..8]
        for j in 0..HASH_ELEMS {
            builder.assert_eq(
                left_p2.inputs[j].into(),
                right_p2.inputs[j].into(),
            );
        }

        // ── 5. Domain constraint: right.inputs[8..16] == D_NK_bb ────────────
        for j in 0..HASH_ELEMS {
            builder.assert_eq(
                right_p2.inputs[HASH_ELEMS + j].into(),
                self.d_nk_bb[j],
            );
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

fn gen_perm_data(input: [BabyBear; PERM_WIDTH], rc: &OwnershipRc) -> [BabyBear; PERM_COLS] {
    let mut data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
    let cols: &mut MaybeUninitCols = data[..].borrow_mut();
    generate_trace_rows_for_perm::<
        BabyBear,
        GenericPoseidon2LinearLayersBabyBear,
        PERM_WIDTH,
        BABYBEAR_S_BOX_DEGREE,
        1,
        BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
        BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    >(cols, input, rc);
    core::array::from_fn(|j| unsafe { data[j].assume_init() })
}

impl OwnershipWitness {
    pub fn into_trace(self) -> RowMajorMatrix<BabyBear> {
        let sk_e   = bytes_to_elems(&self.spend_key);
        let rho_e  = bytes_to_elems(&self.rho);
        let dnk_e  = bytes_to_elems(&asterias_crypto::keys::D_NK);

        // Left permutation: Poseidon2(sk || rho) → oc
        let mut left_input = [BabyBear::ZERO; PERM_WIDTH];
        left_input[..HASH_ELEMS].copy_from_slice(&sk_e);
        left_input[HASH_ELEMS..].copy_from_slice(&rho_e);

        // Right permutation: Poseidon2(sk || D_NK) → nk_bb
        let mut right_input = [BabyBear::ZERO; PERM_WIDTH];
        right_input[..HASH_ELEMS].copy_from_slice(&sk_e);
        right_input[HASH_ELEMS..].copy_from_slice(&dnk_e);

        let rc = canonical_rc();
        let left_data  = gen_perm_data(left_input,  &rc);
        let right_data = gen_perm_data(right_input, &rc);

        // Combined row = [left_data | right_data]; repeated twice (FRI minimum).
        let mut row = Vec::with_capacity(TRACE_WIDTH);
        row.extend_from_slice(&left_data);
        row.extend_from_slice(&right_data);
        let data = row.repeat(2);
        RowMajorMatrix::new(data, TRACE_WIDTH)
    }
}

/// Build the public-values vector `[oc[8] || nk_bb[8]]`.
///
/// oc    = Poseidon2(sk || rho)[0..8]
/// nk_bb = Poseidon2(sk || D_NK)[0..8]
pub fn public_values(spend_key: &[u8; 32], rho: &[u8; 32]) -> Vec<BabyBear> {
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_symmetric::Permutation;

    let sk_e  = bytes_to_elems(spend_key);
    let rho_e = bytes_to_elems(rho);
    let dnk_e = bytes_to_elems(&asterias_crypto::keys::D_NK);

    // Left: oc
    let mut left = [BabyBear::ZERO; PERM_WIDTH];
    left[..HASH_ELEMS].copy_from_slice(&sk_e);
    left[HASH_ELEMS..].copy_from_slice(&rho_e);
    default_babybear_poseidon2_16().permute_mut(&mut left);

    // Right: nk_bb
    let mut right = [BabyBear::ZERO; PERM_WIDTH];
    right[..HASH_ELEMS].copy_from_slice(&sk_e);
    right[HASH_ELEMS..].copy_from_slice(&dnk_e);
    default_babybear_poseidon2_16().permute_mut(&mut right);

    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&left[..HASH_ELEMS]);
    pv.extend_from_slice(&right[..HASH_ELEMS]);
    pv
}

/// Generate and return a combined ownership+nk_bb STARK proof.
///
/// Returns `(proof, owner_commitment_bytes, nk_bb_bytes)`.
/// nk_bb is `Poseidon2(spend_key || D_NK)[0..8]` — the per-note nullifier key.
pub fn prove_ownership(
    spend_key: &[u8; 32],
    rho:       &[u8; 32],
) -> (crate::AsteriasProof, [u8; 32], [u8; 32]) {
    use crate::config::new_config;
    use p3_field::PrimeField32;
    use p3_uni_stark::prove;
    let pv    = public_values(spend_key, rho);
    let trace = OwnershipWitness { spend_key: *spend_key, rho: *rho }.into_trace();
    let air   = OwnershipAir::new();
    let proof = prove(&new_config(), &air, trace, &pv).expect("ownership proof");
    let mut oc_bytes  = [0u8; 32];
    let mut nk_bytes  = [0u8; 32];
    for j in 0..HASH_ELEMS {
        oc_bytes[4*j..4*j+4].copy_from_slice(&pv[PV_OWNER_START + j].as_canonical_u32().to_le_bytes());
        nk_bytes[4*j..4*j+4].copy_from_slice(&pv[PV_NK_START    + j].as_canonical_u32().to_le_bytes());
    }
    (proof, oc_bytes, nk_bytes)
}

/// Verify an ownership proof (private — requires spend_key and rho).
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
/// The chain verifier knows oc (from the proof bundle) and nk_bb (from the
/// linked spend proof). Both are required to reconstruct the full public values.
pub fn verify_ownership_nk_public(
    proof:            &crate::AsteriasProof,
    owner_commitment: &[u8; 32],
    nk_bb:            &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let mut pv: Vec<BabyBear> = bytes_to_elems(owner_commitment).to_vec();
    pv.extend_from_slice(&bytes_to_elems(nk_bb));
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
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn wrong_spend_key_fails() {
        let air   = OwnershipAir::new();
        let pv    = public_values(&sk(), &rho());
        // Wrong spend_key — output binding constraint on left half catches it.
        let trace = OwnershipWitness { spend_key: [0xFFu8; 32], rho: rho() }.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "expected constraint violation");
    }

    #[test]
    fn prove_and_verify_ownership() {
        let config = new_config();
        let air    = OwnershipAir::new();
        let pv     = public_values(&sk(), &rho());
        let trace  = OwnershipWitness { spend_key: sk(), rho: rho() }.into_trace();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    #[test]
    fn prove_ownership_returns_consistent_nk() {
        let (proof, oc, nk_bb) = prove_ownership(&sk(), &rho());
        // oc should match ledger's owner_commitment
        let expected_oc = {
            use p3_baby_bear::default_babybear_poseidon2_16;
            use p3_symmetric::Permutation;
            use p3_field::PrimeField32;
            let mut state = [p3_baby_bear::BabyBear::ZERO; 16];
            state[..8].copy_from_slice(&bytes_to_elems(&sk()));
            state[8..].copy_from_slice(&bytes_to_elems(&rho()));
            default_babybear_poseidon2_16().permute_mut(&mut state);
            let mut b = [0u8; 32];
            for (j, e) in state[..8].iter().enumerate() {
                b[4*j..4*j+4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
            }
            b
        };
        assert_eq!(oc, expected_oc, "oc mismatch");
        // nk_bb should match nk_from_note_spend_key
        let expected_nk = asterias_crypto::keys::nk_from_note_spend_key(&sk());
        assert_eq!(nk_bb, expected_nk, "nk_bb mismatch");
        // verify_ownership_nk_public should pass
        verify_ownership_nk_public(&proof, &oc, &nk_bb).expect("public verify failed");
    }

    #[test]
    fn wrong_nk_in_public_values_fails() {
        let (proof, oc, _nk_bb) = prove_ownership(&sk(), &rho());
        let bad_nk = [0xFFu8; 32];
        assert!(
            verify_ownership_nk_public(&proof, &oc, &bad_nk).is_err(),
            "wrong nk_bb should fail verification",
        );
    }
}
