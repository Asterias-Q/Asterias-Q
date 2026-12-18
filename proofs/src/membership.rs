#![allow(clippy::needless_range_loop)]
// Merkle membership proof AIR with Poseidon2 hash correctness.
//
// Proves: a note commitment is a leaf of the global commitment tree at a
// given root, via an authentication path of `depth` levels.
//
// In-circuit hash: Poseidon2BabyBear<16> with TruncatedPermutation semantics
// — the same function used by `ledger::tree::combine`.
//
// SHAKE256 boundary: note commitments arrive as 64-byte values; `ledger::tree`
// converts them to 32-byte Poseidon2 leaf hashes before insertion.  The
// prover calls `MerkleTree::commitment_to_leaf` to get the 32-byte leaf that
// actually lives in the tree.
//
// ── Trace layout (one row = one level of the Merkle path) ────────────────────
//   cols [0..PERM_COLS)  — Poseidon2Cols<16,7,1,4,13> layout (1 full permutation)
//     inputs[0..8]       = left child hash (8 BabyBear elements = 32 bytes)
//     inputs[8..16]      = right child hash
//     ending_full_rounds[3].post[0..8] = parent hash (hash output)
//   col  PERM_COLS(298)  — direction bit (0 = current is left child, 1 = right)
//
// TRACE_WIDTH = 299
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0..8)   — leaf hash (8 BabyBear elements)
//   pv[8..16)  — accepted root (8 BabyBear elements)
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   1. Poseidon2 permutation correctness (21 rounds, x^7 S-box, 1 register)
//      — max constraint degree = 3; requires log_blowup ≥ 2 in STARK config
//   2. dir ∈ {0, 1}
//   3. First row: current (= inputs[0..8] if dir=0, inputs[8..16] if dir=1) == pv_leaf
//   4. Transition: parent (= ending_full_rounds[3].post[0..8]) == next.current
//   5. Last row: parent == pv_root
//
// ── Note on depth ─────────────────────────────────────────────────────────────
// `depth` must be a power of two (or 1) so the trace has no padding rows.
// Padding with the hash constraint enforced requires a fixed-point that
// doesn't exist for general inputs.  For depth=32 (production) and all
// power-of-two test depths this constraint is naturally satisfied.

use core::borrow::{Borrow, BorrowMut};
use core::mem::MaybeUninit;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    BABYBEAR_S_BOX_DEGREE,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
};
use p3_field::{Dup, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{
    FullRound, PartialRound, Poseidon2Cols, RoundConstants, SBox,
    generate_trace_rows_for_perm, num_cols,
};

// ── Layout constants ──────────────────────────────────────────────────────────

pub const HASH_ELEMS:  usize = 8;   // BabyBear elements per hash value
pub const PERM_WIDTH:  usize = 16;  // Poseidon2 input width (left[8] || right[8])

pub const PERM_COLS: usize = num_cols::<
    PERM_WIDTH,
    BABYBEAR_S_BOX_DEGREE,
    1,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>(); // = 298

pub const COL_DIR:    usize = PERM_COLS;      // col 298 — direction bit
pub const TRACE_WIDTH: usize = PERM_COLS + 1; // 299

pub const NUM_PUBLIC_VALUES: usize = 2 * HASH_ELEMS; // leaf[8] || root[8]
pub const PV_LEAF_START: usize = 0;
pub const PV_ROOT_START: usize = HASH_ELEMS;

// ── Round-constants type alias ────────────────────────────────────────────────

pub(crate) type MembershipRc = RoundConstants<
    BabyBear,
    PERM_WIDTH,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

pub(crate) fn canonical_rc() -> MembershipRc {
    MembershipRc::new(
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_16_INTERNAL,
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct MembershipAir {
    pub depth: usize,
    constants: MembershipRc,
}

impl MembershipAir {
    pub fn new(depth: usize) -> Self {
        Self { depth, constants: canonical_rc() }
    }
}

impl<F> BaseAir<F> for MembershipAir {
    fn width(&self) -> usize { TRACE_WIDTH }
    fn num_public_values(&self) -> usize { NUM_PUBLIC_VALUES }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

// ── Inline Poseidon2 constraint helpers ───────────────────────────────────────
// pub(crate) so batch_membership.rs can reuse them without duplicating.

#[inline]
pub(crate) fn eval_sbox<AB: AirBuilder>(
    sbox: &SBox<AB::Var, 7, 1>,
    x: &mut AB::Expr,
    builder: &mut AB,
) {
    let committed_x3: AB::Expr = sbox.0[0].into();
    builder.assert_eq(committed_x3.dup(), x.cube());
    *x = committed_x3.square() * x.dup();
}

#[inline]
pub(crate) fn eval_full_round<AB: AirBuilder<F = BabyBear>>(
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
pub(crate) fn eval_partial_round<AB: AirBuilder<F = BabyBear>>(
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

// ── Air<AB> implementation ────────────────────────────────────────────────────

pub(crate) type P2Cols<V> = Poseidon2Cols<
    V,
    PERM_WIDTH,
    7,
    1,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for MembershipAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();
        let next  = main.next_slice();

        // Borrow first PERM_COLS columns of local/next as Poseidon2Cols layout.
        let p2: &P2Cols<AB::Var> = local[..PERM_COLS].borrow();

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

        // ── 2. Direction bit ∈ {0, 1} ────────────────────────────────────────
        let dir_e: AB::Expr = local[COL_DIR].into();
        builder.assert_zero(dir_e.clone() * (dir_e.clone() - AB::Expr::ONE));

        // ── current = inputs[0..8]*(1-dir) + inputs[8..16]*dir ───────────────
        let current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
            let l: AB::Expr = p2.inputs[j].into();
            let r: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
            l.clone() + (r - l) * dir_e.clone()
        });

        // ── parent = ending_full_rounds[3].post[0..8] ────────────────────────
        let last_round = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        let parent: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| p2.ending_full_rounds[last_round].post[j].into());

        // Copy public values before any `when_*` calls to avoid borrow conflict.
        let pv_leaf: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_LEAF_START + j]);
        let pv_root: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_ROOT_START + j]);

        // ── 3. First row: current == pv_leaf ─────────────────────────────────
        {
            let mut when_first = builder.when_first_row();
            for j in 0..HASH_ELEMS {
                when_first.assert_eq(current[j].clone(), pv_leaf[j].into());
            }
        }

        // ── 4. Transition: parent == next.current ────────────────────────────
        {
            let p2_next: &P2Cols<AB::Var> = next[..PERM_COLS].borrow();
            let next_dir_e: AB::Expr = next[COL_DIR].into();
            let next_current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
                let nl: AB::Expr = p2_next.inputs[j].into();
                let nr: AB::Expr = p2_next.inputs[HASH_ELEMS + j].into();
                nl.clone() + (nr - nl) * next_dir_e.clone()
            });
            let mut when_transition = builder.when_transition();
            for j in 0..HASH_ELEMS {
                when_transition.assert_eq(parent[j].clone(), next_current[j].clone());
            }
        }

        // ── 5. Last row: parent == pv_root ───────────────────────────────────
        {
            let mut when_last = builder.when_last_row();
            for j in 0..HASH_ELEMS {
                when_last.assert_eq(parent[j].clone(), pv_root[j].into());
            }
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

pub(crate) type MaybeUninitCols = Poseidon2Cols<
    MaybeUninit<BabyBear>,
    PERM_WIDTH,
    7,
    1,
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
>;

pub fn bytes_to_elems(b: &[u8; 32]) -> [BabyBear; HASH_ELEMS] {
    core::array::from_fn(|i| {
        let chunk: [u8; 4] = b[4 * i..4 * i + 4].try_into().unwrap();
        BabyBear::from_u64(u32::from_le_bytes(chunk) as u64)
    })
}

pub fn elems_to_bytes(elems: [BabyBear; HASH_ELEMS]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, e) in elems.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    out
}

/// A Merkle authentication path (siblings bottom-to-top, direction bits).
pub struct MembershipWitness {
    pub leaf:     [u8; 32],      // 32-byte Poseidon2 leaf hash
    pub siblings: Vec<[u8; 32]>, // one per tree level, bottom-to-top
    pub dirs:     Vec<bool>,     // true = current node is right child at this level
}

impl MembershipWitness {
    /// Build the STARK trace.  `depth` must be a power of two.
    pub fn into_trace(self) -> RowMajorMatrix<BabyBear> {
        let depth = self.siblings.len();
        debug_assert!(
            depth == 0 || depth.is_power_of_two(),
            "depth must be a power of two for hash-constrained trace"
        );
        let n_rows = depth.next_power_of_two().max(1);
        let rc = canonical_rc();
        let mut data = vec![BabyBear::ZERO; n_rows * TRACE_WIDTH];
        let mut current = bytes_to_elems(&self.leaf);

        for (i, (sib, &dir)) in self.siblings.iter().zip(self.dirs.iter()).enumerate() {
            let sib_e = bytes_to_elems(sib);
            let (left_e, right_e) = if dir { (sib_e, current) } else { (current, sib_e) };

            // Build 16-element permutation input: left[0..8] || right[8..16]
            let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
            perm_input[..HASH_ELEMS].copy_from_slice(&left_e);
            perm_input[HASH_ELEMS..].copy_from_slice(&right_e);

            // Fill Poseidon2 columns via the library's trace generator.
            let mut perm_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
            let perm_cols: &mut MaybeUninitCols = perm_data[..].borrow_mut();
            generate_trace_rows_for_perm::<
                BabyBear,
                GenericPoseidon2LinearLayersBabyBear,
                PERM_WIDTH, 7, 1,
                BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
                BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
            >(perm_cols, perm_input, &rc);

            // Extract parent = permutation output[0..HASH_ELEMS].
            let parent: [BabyBear; HASH_ELEMS] = core::array::from_fn(|j| unsafe {
                perm_cols.ending_full_rounds[BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1]
                    .post[j]
                    .assume_init()
            });

            let row_start = i * TRACE_WIDTH;
            for j in 0..PERM_COLS {
                data[row_start + j] = unsafe { perm_data[j].assume_init() };
            }
            data[row_start + COL_DIR] = if dir { BabyBear::ONE } else { BabyBear::ZERO };

            current = parent;
        }

        RowMajorMatrix::new(data, TRACE_WIDTH)
    }
}

/// Build public values: leaf[0..8] || root[0..8].
pub fn public_values(leaf: &[u8; 32], root: &[u8; 32]) -> Vec<BabyBear> {
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&bytes_to_elems(leaf));
    pv.extend_from_slice(&bytes_to_elems(root));
    pv
}

/// Generate and return a full Plonky3 STARK membership proof.
///
/// `root` must be the Merkle root that was current when `witness` was created.
/// Panics if the witness does not satisfy the AIR (i.e. the prover has a bug).
pub fn prove_membership(
    witness: MembershipWitness,
    root:    &[u8; 32],
) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let depth = witness.siblings.len();
    let leaf  = witness.leaf;
    let pv    = public_values(&leaf, root);
    let trace = witness.into_trace();
    let air   = MembershipAir::new(depth);
    prove(&new_config(), &air, trace, &pv).expect("membership proof")
}

/// Verify a membership proof.
///
/// `depth` must match the depth used when the proof was generated
/// (equals `MerkleProof::siblings.len()`).
pub fn verify_membership(
    proof: &crate::AsteriasProof,
    leaf:  &[u8; 32],
    root:  &[u8; 32],
    depth: usize,
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = public_values(leaf, root);
    let air = MembershipAir::new(depth);
    verify(&new_config(), &air, proof, &pv)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::new_config;
    use p3_air::{check_all_constraints, check_constraints};
    use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
    use p3_field::PrimeCharacteristicRing;
    use p3_symmetric::{PseudoCompressionFunction, TruncatedPermutation};
    use p3_uni_stark::{prove, verify};

    type Perm     = p3_baby_bear::Poseidon2BabyBear<16>;
    type Compress = TruncatedPermutation<Perm, 2, 8, 16>;

    fn make_compress() -> Compress {
        TruncatedPermutation::new(default_babybear_poseidon2_16())
    }

    fn compress_nodes(c: &Compress, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let ae = bytes_to_elems(a);
        let be = bytes_to_elems(b);
        elems_to_bytes(c.compress([ae, be]))
    }

    // Build a minimal valid witness for a 1-level tree and return (trace, pv, air).
    fn one_level(dir: bool) -> (RowMajorMatrix<BabyBear>, Vec<BabyBear>, MembershipAir) {
        let compress = make_compress();
        let leaf:    [u8; 32] = { let mut b = [0u8; 32]; b[0] = 1; b };
        let sibling: [u8; 32] = { let mut b = [0u8; 32]; b[0] = 2; b };

        let root = if dir {
            compress_nodes(&compress, &sibling, &leaf) // current is right child
        } else {
            compress_nodes(&compress, &leaf, &sibling)
        };

        let witness = MembershipWitness {
            leaf,
            siblings: vec![sibling],
            dirs:     vec![dir],
        };
        let trace = witness.into_trace();
        let pv    = public_values(&leaf, &root);
        let air   = MembershipAir::new(1);
        (trace, pv, air)
    }

    // ── direction-bit tests ───────────────────────────────────────────────────

    #[test]
    fn direction_bit_zero_passes() {
        let (trace, pv, air) = one_level(false);
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn direction_bit_one_passes() {
        let (trace, pv, air) = one_level(true);
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn direction_bit_two_fails() {
        let (mut trace, pv, air) = one_level(false);
        trace.values[0 * TRACE_WIDTH + COL_DIR] = BabyBear::from_u64(2);
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "expected constraint violation");
    }

    // ── end-to-end path proof ─────────────────────────────────────────────────

    /// Build a 2-level Merkle path (depth=2) and produce a full STARK proof.
    #[test]
    fn prove_and_verify_membership_path() {
        let compress = make_compress();

        // 4-leaf tree; leaves indexed 0..3.
        let leaves: Vec<[u8; 32]> = (1u8..=4).map(|i| {
            let mut b = [0u8; 32]; b[0] = i; b
        }).collect();

        // Level-1 parents.
        let parent_01 = compress_nodes(&compress, &leaves[0], &leaves[1]);
        let parent_23 = compress_nodes(&compress, &leaves[2], &leaves[3]);
        let root      = compress_nodes(&compress, &parent_01, &parent_23);

        // Prove leaf[0] is in the tree at root.
        // Path: leaf[0] → parent_01 (sibling=leaf[1], dir=false → leaf[0] is left)
        //               → root      (sibling=parent_23, dir=false → parent_01 is left)
        let witness = MembershipWitness {
            leaf:     leaves[0],
            siblings: vec![leaves[1], parent_23],
            dirs:     vec![false, false],
        };

        let trace = witness.into_trace();
        let pv    = public_values(&leaves[0], &root);
        let air   = MembershipAir::new(2);

        // Verify structural + hash constraints hold on the trace.
        check_constraints(&air, &trace, &pv);

        // Generate and verify a full STARK proof.
        let config = new_config();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    /// Tampered leaf must be caught by the leaf public-value constraint.
    #[test]
    fn tampered_leaf_fails_verification() {
        let compress = make_compress();
        let leaf:    [u8; 32] = { let mut b = [0u8; 32]; b[0] = 1; b };
        let sibling: [u8; 32] = { let mut b = [0u8; 32]; b[0] = 2; b };
        let root = compress_nodes(&compress, &leaf, &sibling);

        let witness = MembershipWitness {
            leaf,
            siblings: vec![sibling],
            dirs:     vec![false],
        };
        let trace   = witness.into_trace();
        let real_pv = public_values(&leaf, &root);

        // Swap in a different leaf in the public values.
        let mut bad_pv = real_pv.clone();
        bad_pv[0] = BabyBear::from_u64(99);

        let air    = MembershipAir::new(1);
        let report = check_all_constraints(&air, &trace, &bad_pv, Some(1));
        assert!(!report.failures.is_empty(), "tampered leaf should fail");
    }
}
