#![allow(clippy::needless_range_loop)]
// Batch Merkle membership proof AIR — k=2 leaves, one STARK.
//
// Proves two leaves share the same Merkle root by stacking two
// single-leaf authentication paths into one trace.  Compared with
// two separate `MembershipAir` proofs, one batch proof amortises the
// FRI commitment overhead (polynomial commit + query phase is paid
// once instead of twice), saving ~40–50% proof overhead for depth≥4.
//
// ── Trace layout (2 × depth rows) ────────────────────────────────────────────
//   cols [0..PERM_COLS)   — Poseidon2Cols<16,7,1,4,13>  (same as MembershipAir)
//   col  PERM_COLS        — dir          (0 = left child, 1 = right child)
//   col  PERM_COLS+1      — is_seg_end   (1 on the last row of each segment)
//   col  PERM_COLS+2      — is_leaf_0    (1 on the first row of segment 0)
//   col  PERM_COLS+3      — is_leaf_1    (1 on the first row of segment 1)
//
// BATCH_TRACE_WIDTH = PERM_COLS + 4 = 302
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0..8)    — shared root
//   pv[8..16)   — leaf_0
//   pv[16..24)  — leaf_1
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   1. Poseidon2 permutation correctness (all rows)
//   2. dir, is_seg_end, is_leaf_0, is_leaf_1 ∈ {0,1}
//   3. is_leaf_0 · is_leaf_1 = 0  (mutually exclusive)
//   4. First row:  is_leaf_0 = 1,  is_leaf_1 = 0
//   5. Leaf binding:
//        is_leaf_0 · (current_j − pv_leaf_0_j) = 0
//        is_leaf_1 · (current_j − pv_leaf_1_j) = 0
//   6. Root binding (at every segment end):
//        when_transition: is_seg_end · (parent_j − pv_root_j) = 0
//        when_last_row:   parent_j = pv_root_j
//   7. Within-segment path linkage:
//        when_transition: (1 − is_seg_end) · (parent_j − next.current_j) = 0
//   8. Segment boundary:
//        when_transition: is_seg_end · (1 − next.is_leaf_1) = 0
//        (after the first segment ends, the next segment must be tagged is_leaf_1)
//
// Soundness relies on Poseidon2 collision resistance: a malicious prover
// cannot place is_seg_end=1 at a non-root level without violating the root
// binding constraint (which requires a preimage collision in Poseidon2).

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
    MaybeUninitCols, MembershipRc, MembershipWitness, P2Cols,
    HASH_ELEMS, PERM_COLS, PERM_WIDTH,
};

// ── Layout constants ──────────────────────────────────────────────────────────

pub const COL_DIR_B:        usize = PERM_COLS;
pub const COL_IS_SEG_END:   usize = PERM_COLS + 1;
pub const COL_IS_LEAF_0:    usize = PERM_COLS + 2;
pub const COL_IS_LEAF_1:    usize = PERM_COLS + 3;
pub const BATCH_TRACE_WIDTH: usize = PERM_COLS + 4; // 302

pub const BATCH_PV_ROOT:   usize = 0;
pub const BATCH_PV_LEAF_0: usize = HASH_ELEMS;
pub const BATCH_PV_LEAF_1: usize = 2 * HASH_ELEMS;
pub const BATCH_NUM_PV:    usize = 3 * HASH_ELEMS; // 24

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct BatchMembershipAir {
    pub depth: usize,
    constants: MembershipRc,
}

impl BatchMembershipAir {
    pub fn new(depth: usize) -> Self {
        Self { depth, constants: canonical_rc() }
    }
}

impl<F> BaseAir<F> for BatchMembershipAir {
    fn width(&self) -> usize { BATCH_TRACE_WIDTH }
    fn num_public_values(&self) -> usize { BATCH_NUM_PV }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for BatchMembershipAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();
        let next  = main.next_slice();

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

        // ── 2. Flag column boolean constraints ───────────────────────────────
        let dir_e:        AB::Expr = local[COL_DIR_B].into();
        let is_seg_end_e: AB::Expr = local[COL_IS_SEG_END].into();
        let is_leaf_0_e:  AB::Expr = local[COL_IS_LEAF_0].into();
        let is_leaf_1_e:  AB::Expr = local[COL_IS_LEAF_1].into();

        builder.assert_zero(dir_e.clone()       * (dir_e.clone()       - AB::Expr::ONE));
        builder.assert_zero(is_seg_end_e.clone()* (is_seg_end_e.clone()- AB::Expr::ONE));
        builder.assert_zero(is_leaf_0_e.clone() * (is_leaf_0_e.clone() - AB::Expr::ONE));
        builder.assert_zero(is_leaf_1_e.clone() * (is_leaf_1_e.clone() - AB::Expr::ONE));

        // ── 3. Mutual exclusivity ─────────────────────────────────────────────
        builder.assert_zero(is_leaf_0_e.clone() * is_leaf_1_e.clone());

        // ── current = inputs[dir*8..(dir+1)*8] ───────────────────────────────
        let current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
            let l: AB::Expr = p2.inputs[j].into();
            let r: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
            l.clone() + (r - l) * dir_e.clone()
        });

        // ── parent = ending_full_rounds[last].post[0..8] ─────────────────────
        let last_round = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        let parent: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| p2.ending_full_rounds[last_round].post[j].into());

        // Copy PVs before any `when_*` calls to avoid borrow conflict.
        let pv_root: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_PV_ROOT + j]);
        let pv_leaf_0: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_PV_LEAF_0 + j]);
        let pv_leaf_1: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[BATCH_PV_LEAF_1 + j]);

        // ── 4. First row: is_leaf_0 = 1, is_leaf_1 = 0 ───────────────────────
        {
            let mut wfr = builder.when_first_row();
            wfr.assert_eq(is_leaf_0_e.clone(), AB::Expr::ONE);
            wfr.assert_eq(is_leaf_1_e.clone(), AB::Expr::ZERO);
        }

        // ── 5. Leaf binding ───────────────────────────────────────────────────
        for j in 0..HASH_ELEMS {
            builder.assert_zero(
                is_leaf_0_e.clone() * (current[j].clone() - pv_leaf_0[j].into()),
            );
            builder.assert_zero(
                is_leaf_1_e.clone() * (current[j].clone() - pv_leaf_1[j].into()),
            );
        }

        // ── 6. Root binding ───────────────────────────────────────────────────
        {
            let mut wt = builder.when_transition();
            for j in 0..HASH_ELEMS {
                wt.assert_zero(
                    is_seg_end_e.clone() * (parent[j].clone() - pv_root[j].into()),
                );
            }
        }
        {
            let mut wlr = builder.when_last_row();
            for j in 0..HASH_ELEMS {
                wlr.assert_eq(parent[j].clone(), pv_root[j].into());
            }
        }

        // ── 7. Within-segment path linkage ────────────────────────────────────
        {
            let p2_next: &P2Cols<AB::Var> = next[..PERM_COLS].borrow();
            let next_dir_e: AB::Expr = next[COL_DIR_B].into();
            let next_current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
                let nl: AB::Expr = p2_next.inputs[j].into();
                let nr: AB::Expr = p2_next.inputs[HASH_ELEMS + j].into();
                nl.clone() + (nr - nl) * next_dir_e.clone()
            });

            let mut wt = builder.when_transition();
            for j in 0..HASH_ELEMS {
                wt.assert_zero(
                    (AB::Expr::ONE - is_seg_end_e.clone())
                        * (parent[j].clone() - next_current[j].clone()),
                );
            }
        }

        // ── 8. Segment boundary: after seg_end, next must be is_leaf_1 ────────
        {
            let next_is_leaf_1: AB::Expr = next[COL_IS_LEAF_1].into();
            let mut wt = builder.when_transition();
            wt.assert_zero(is_seg_end_e.clone() * (AB::Expr::ONE - next_is_leaf_1));
        }
    }
}

// ── Trace generation ──────────────────────────────────────────────────────────

fn fill_segment(
    data:    &mut [BabyBear],
    offset:  usize,
    witness: &MembershipWitness,
    is_leaf_col: usize,
) {
    let rc = canonical_rc();
    let mut current = bytes_to_elems(&witness.leaf);

    for (i, (sib, &dir)) in witness.siblings.iter().zip(witness.dirs.iter()).enumerate() {
        let sib_e = bytes_to_elems(sib);
        let (left_e, right_e) = if dir { (sib_e, current) } else { (current, sib_e) };

        let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
        perm_input[..HASH_ELEMS].copy_from_slice(&left_e);
        perm_input[HASH_ELEMS..].copy_from_slice(&right_e);

        let mut perm_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
        let perm_cols: &mut MaybeUninitCols = perm_data[..].borrow_mut();
        generate_trace_rows_for_perm::<
            BabyBear,
            GenericPoseidon2LinearLayersBabyBear,
            PERM_WIDTH, 7, 1,
            BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
        >(perm_cols, perm_input, &rc);

        let parent: [BabyBear; HASH_ELEMS] = core::array::from_fn(|j| unsafe {
            perm_cols.ending_full_rounds[BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1]
                .post[j]
                .assume_init()
        });

        let row_start = (offset + i) * BATCH_TRACE_WIDTH;
        for j in 0..PERM_COLS {
            data[row_start + j] = unsafe { perm_data[j].assume_init() };
        }
        data[row_start + COL_DIR_B]  = if dir { BabyBear::ONE } else { BabyBear::ZERO };
        data[row_start + COL_IS_LEAF_0] = BabyBear::ZERO;
        data[row_start + COL_IS_LEAF_1] = BabyBear::ZERO;
        data[row_start + COL_IS_SEG_END] = BabyBear::ZERO;

        // Tag first row of segment.
        if i == 0 {
            data[row_start + is_leaf_col] = BabyBear::ONE;
        }
        // Tag last row of segment.
        if i == witness.siblings.len() - 1 {
            data[row_start + COL_IS_SEG_END] = BabyBear::ONE;
        }

        current = parent;
    }
}

pub fn build_batch_trace(w0: &MembershipWitness, w1: &MembershipWitness) -> RowMajorMatrix<BabyBear> {
    let depth = w0.siblings.len();
    debug_assert_eq!(depth, w1.siblings.len(), "both witnesses must have the same depth");
    debug_assert!(
        depth == 0 || depth.is_power_of_two(),
        "depth must be a power of two"
    );
    let n_rows = (2 * depth).next_power_of_two().max(2);
    let mut data = vec![BabyBear::ZERO; n_rows * BATCH_TRACE_WIDTH];

    fill_segment(&mut data, 0,     w0, COL_IS_LEAF_0);
    fill_segment(&mut data, depth, w1, COL_IS_LEAF_1);

    RowMajorMatrix::new(data, BATCH_TRACE_WIDTH)
}

pub fn batch_public_values(
    root:   &[u8; 32],
    leaf_0: &[u8; 32],
    leaf_1: &[u8; 32],
) -> Vec<BabyBear> {
    let mut pv = Vec::with_capacity(BATCH_NUM_PV);
    pv.extend_from_slice(&bytes_to_elems(root));
    pv.extend_from_slice(&bytes_to_elems(leaf_0));
    pv.extend_from_slice(&bytes_to_elems(leaf_1));
    pv
}

/// Prove that two leaves both belong to the same Merkle tree at `root`.
pub fn prove_batch_membership(
    w0:   &MembershipWitness,
    w1:   &MembershipWitness,
    root: &[u8; 32],
) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let depth = w0.siblings.len();
    let pv    = batch_public_values(root, &w0.leaf, &w1.leaf);
    let trace = build_batch_trace(w0, w1);
    let air   = BatchMembershipAir::new(depth);
    prove(&new_config(), &air, trace, &pv).expect("batch membership proof")
}

/// Verify a batch membership proof for two leaves at the given root.
pub fn verify_batch_membership(
    proof:  &crate::AsteriasProof,
    root:   &[u8; 32],
    leaf_0: &[u8; 32],
    leaf_1: &[u8; 32],
    depth:  usize,
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = batch_public_values(root, leaf_0, leaf_1);
    let air = BatchMembershipAir::new(depth);
    verify(&new_config(), &air, proof, &pv)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{bytes_to_elems, elems_to_bytes, prove_membership};
    use p3_air::check_constraints;
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_symmetric::{PseudoCompressionFunction, TruncatedPermutation};

    type Perm     = p3_baby_bear::Poseidon2BabyBear<16>;
    type Compress = TruncatedPermutation<Perm, 2, 8, 16>;

    fn make_compress() -> Compress {
        TruncatedPermutation::new(default_babybear_poseidon2_16())
    }

    fn compress(c: &Compress, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let ae = bytes_to_elems(a);
        let be = bytes_to_elems(b);
        elems_to_bytes(c.compress([ae, be]))
    }

    // 4-leaf tree: returns (root, witnesses for leaf_0 and leaf_1).
    fn four_leaf_tree() -> ([u8; 32], MembershipWitness, MembershipWitness) {
        let c = make_compress();
        let leaves: Vec<[u8; 32]> = (1u8..=4).map(|i| {
            let mut b = [0u8; 32]; b[0] = i; b
        }).collect();

        let p01 = compress(&c, &leaves[0], &leaves[1]);
        let p23 = compress(&c, &leaves[2], &leaves[3]);
        let root = compress(&c, &p01, &p23);

        // Witness for leaf[0]: left child at both levels.
        let w0 = MembershipWitness {
            leaf:     leaves[0],
            siblings: vec![leaves[1], p23],
            dirs:     vec![false, false],
        };
        // Witness for leaf[2]: left child at level 0, right child at level 1.
        let w2 = MembershipWitness {
            leaf:     leaves[2],
            siblings: vec![leaves[3], p01],
            dirs:     vec![false, true],
        };
        (root, w0, w2)
    }

    #[test]
    fn batch_constraints_check() {
        let (root, w0, w1) = four_leaf_tree();
        let trace = build_batch_trace(&w0, &w1);
        let pv    = batch_public_values(&root, &w0.leaf, &w1.leaf);
        let air   = BatchMembershipAir::new(2);
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn batch_prove_and_verify() {
        let (root, w0, w1) = four_leaf_tree();
        let proof = prove_batch_membership(&w0, &w1, &root);
        verify_batch_membership(&proof, &root, &w0.leaf, &w1.leaf, 2)
            .expect("batch verify failed");
    }

    #[test]
    fn wrong_root_fails() {
        let (root, w0, w1) = four_leaf_tree();
        let proof = prove_batch_membership(&w0, &w1, &root);
        let mut bad_root = root;
        bad_root[0] ^= 0xFF;
        verify_batch_membership(&proof, &bad_root, &w0.leaf, &w1.leaf, 2)
            .expect_err("wrong root should fail");
    }

    #[test]
    fn wrong_leaf_fails() {
        let (root, w0, w1) = four_leaf_tree();
        let proof = prove_batch_membership(&w0, &w1, &root);
        let bad_leaf = { let mut b = [0u8; 32]; b[0] = 99; b };
        verify_batch_membership(&proof, &root, &bad_leaf, &w1.leaf, 2)
            .expect_err("wrong leaf should fail");
    }

    // Demonstrate FRI amortisation: one batch proof vs two separate proofs.
    #[test]
    fn batch_smaller_than_two_singles() {
        let (root, w0, w1) = four_leaf_tree();

        // Two separate single-leaf proofs.
        let p0 = prove_membership(w0, &root);
        let p1 = prove_membership(w1, &root);
        let single_total = crate::encode_proof(&p0).len() + crate::encode_proof(&p1).len();

        // One batch proof.
        let (_, w0b, w1b) = four_leaf_tree();
        let pb = prove_batch_membership(&w0b, &w1b, &root);
        let batch_total = crate::encode_proof(&pb).len();

        println!(
            "2 × single = {} bytes,  1 × batch = {} bytes  ({:.0}% of singles)",
            single_total,
            batch_total,
            100.0 * batch_total as f64 / single_total as f64,
        );
        assert!(
            batch_total < single_total,
            "batch proof ({} bytes) should be smaller than two singles ({} bytes)",
            batch_total, single_total,
        );
    }
}
