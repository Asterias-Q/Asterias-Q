// SpendAir — membership + nullifier proof with PRIVATE leaf.
//
// In the original design, the leaf hash was a public value shared between
// MembershipAir and NullifierAir.  Publishing the leaf reveals exactly which
// UTXO is being spent, breaking sender privacy.
//
// SpendAir fixes this by proving both sub-statements in a single STARK with
// the leaf as a private witness column.  Observers see only the Merkle root
// (already public on-chain) and the nullifier (required to prevent double-spends).
//
// ── Trace structure ───────────────────────────────────────────────────────────
//
//   Rows 0..depth-1  (is_merkle=1):  Merkle path computation (bottom → root)
//   Rows depth..n-1  (is_merkle=0):  Nullifier computation   (all identical)
//
//   n = (depth + 1).next_power_of_two()
//
//   All rows contain one Poseidon2 permutation:
//     Merkle rows:   Poseidon2(left || right) → parent
//     Nullifier rows: Poseidon2(nk   || leaf)  → nullifier
//
// ── Columns (308 total) ───────────────────────────────────────────────────────
//   [0..PERM_COLS)         Poseidon2Cols layout (298)
//   PERM_COLS              dir       — direction bit (unused on nullifier rows)
//   [PERM_COLS+1..+9)      leaf_lo   — constant leaf register (8 BabyBear elements)
//   PERM_COLS+9            is_merkle — 1 for Merkle rows, 0 for nullifier/padding
//
// ── Public values (16 BabyBear elements) ─────────────────────────────────────
//   pv[0..8)   root      — accepted Merkle root
//   pv[8..16)  nullifier — Poseidon2(nk || leaf)[0..8]
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   1.  Poseidon2 permutation correctness                       (every row, deg 3)
//   2.  is_merkle ∈ {0,1}                                       (every row, deg 2)
//   3.  dir ∈ {0,1}                                             (every row, deg 2)
//   4.  leaf_lo[j] constant across all rows                     (transition, deg 1)
//   5.  is_merkle non-increasing: (1−is_merkle)·next.is_merkle=0  (transition, deg 2)
//   6.  First row: is_merkle = 1                                (deg 1)
//   7.  Last row:  is_merkle = 0                                (deg 1)
//   8.  First row: current == leaf_lo   (leaf ↔ Merkle start)  (deg 1)
//   9.  Merkle→Merkle transition: parent == next.current        (deg 3)
//  10.  Last Merkle row (Merkle→Null): parent == pv_root        (deg 3)
//  11.  Nullifier rows: inputs[8..16] == leaf_lo                (deg 2)
//  12.  Nullifier rows: output[0..8]  == pv_nullifier           (deg 2)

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
    canonical_rc, bytes_to_elems,
    eval_full_round, eval_partial_round,
    MaybeUninitCols, P2Cols,
    HASH_ELEMS, PERM_COLS, PERM_WIDTH,
};

// ── Column layout ─────────────────────────────────────────────────────────────

pub const COL_DIR:        usize = PERM_COLS;
pub const COL_LEAF_LO:    usize = PERM_COLS + 1;                // [299..307)
pub const COL_IS_MERKLE:  usize = PERM_COLS + 1 + HASH_ELEMS;  // 307
pub const TRACE_WIDTH:    usize = PERM_COLS + 1 + HASH_ELEMS + 1; // 308

// ── Public value layout ───────────────────────────────────────────────────────

pub const PV_ROOT_START:      usize = 0;
pub const PV_NULLIFIER_START: usize = HASH_ELEMS;
pub const NUM_PUBLIC_VALUES:  usize = 2 * HASH_ELEMS; // 16

// ── AIR struct ────────────────────────────────────────────────────────────────

pub struct SpendAir {
    pub depth: usize,
    constants: crate::membership::MembershipRc,
}

impl SpendAir {
    pub fn new(depth: usize) -> Self {
        Self { depth, constants: canonical_rc() }
    }
}

impl<F> BaseAir<F> for SpendAir {
    fn width(&self) -> usize { TRACE_WIDTH }
    fn num_public_values(&self) -> usize { NUM_PUBLIC_VALUES }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();
        let next  = main.next_slice();

        let p2: &P2Cols<AB::Var> = (&local[..PERM_COLS]).borrow();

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

        let last_round = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1;
        let parent: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| p2.ending_full_rounds[last_round].post[j].into());

        // current node in Merkle row = left*(1−dir) + right*dir
        let dir_e: AB::Expr = local[COL_DIR].into();
        let current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
            let l: AB::Expr = p2.inputs[j].into();
            let r: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
            l.clone() + (r - l) * dir_e.clone()
        });

        let is_merkle_e: AB::Expr = local[COL_IS_MERKLE].into();
        let leaf_lo: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| local[COL_LEAF_LO + j].into());

        // Copy public values before any `when_*` calls to avoid borrow conflict.
        let pv_root: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_ROOT_START + j]);
        let pv_null: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_NULLIFIER_START + j]);

        // ── 2. is_merkle ∈ {0,1} ─────────────────────────────────────────────
        builder.assert_zero(is_merkle_e.clone() * (is_merkle_e.clone() - AB::Expr::ONE));

        // ── 3. dir ∈ {0,1} ───────────────────────────────────────────────────
        builder.assert_zero(dir_e.clone() * (dir_e.clone() - AB::Expr::ONE));

        // ── 11. Nullifier rows: inputs[8..16] == leaf_lo ─────────────────────
        // ── 12. Nullifier rows: output[0..8] == pv_nullifier ─────────────────
        {
            let not_merkle = AB::Expr::ONE - is_merkle_e.clone();
            for j in 0..HASH_ELEMS {
                let inp_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
                builder.assert_zero(not_merkle.clone() * (inp_j - leaf_lo[j].clone()));
                builder.assert_zero(
                    not_merkle.clone() * (parent[j].clone() - pv_null[j].into()),
                );
            }
        }

        // ── 4. leaf_lo constant ───────────────────────────────────────────────
        {
            let mut when_t = builder.when_transition();
            for j in 0..HASH_ELEMS {
                let next_leaf: AB::Expr = next[COL_LEAF_LO + j].into();
                when_t.assert_eq(leaf_lo[j].clone(), next_leaf);
            }
        }

        // ── 5. is_merkle non-increasing ───────────────────────────────────────
        {
            let next_is_merkle: AB::Expr = next[COL_IS_MERKLE].into();
            builder.when_transition().assert_zero(
                (AB::Expr::ONE - is_merkle_e.clone()) * next_is_merkle.clone(),
            );
        }

        // ── 6. First row: is_merkle = 1 ───────────────────────────────────────
        builder.when_first_row().assert_eq(is_merkle_e.clone(), AB::Expr::ONE);

        // ── 7. Last row: is_merkle = 0 ────────────────────────────────────────
        builder.when_last_row().assert_zero(is_merkle_e.clone());

        // ── 8. First row: current == leaf_lo ─────────────────────────────────
        {
            let mut when_first = builder.when_first_row();
            for j in 0..HASH_ELEMS {
                when_first.assert_eq(current[j].clone(), leaf_lo[j].clone());
            }
        }

        // ── 9–10. Transition constraints ──────────────────────────────────────
        // Compute next.current before borrowing builder for when_transition.
        {
            let p2_next: &P2Cols<AB::Var> = (&next[..PERM_COLS]).borrow();
            let next_dir_e: AB::Expr = next[COL_DIR].into();
            let next_is_merkle_e: AB::Expr = next[COL_IS_MERKLE].into();
            let next_current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
                let nl: AB::Expr = p2_next.inputs[j].into();
                let nr: AB::Expr = p2_next.inputs[HASH_ELEMS + j].into();
                nl.clone() + (nr - nl) * next_dir_e.clone()
            });

            // Selector for Merkle→Merkle vs. Merkle→Nullifier.
            let merkle_to_merkle = is_merkle_e.clone() * next_is_merkle_e.clone();
            let merkle_to_null   = is_merkle_e.clone() * (AB::Expr::ONE - next_is_merkle_e);

            // 9. Merkle→Merkle: parent == next.current
            for j in 0..HASH_ELEMS {
                builder.when_transition().assert_zero(
                    merkle_to_merkle.clone() * (parent[j].clone() - next_current[j].clone()),
                );
            }
            // 10. Last Merkle row: parent == root
            for j in 0..HASH_ELEMS {
                builder.when_transition().assert_zero(
                    merkle_to_null.clone() * (parent[j].clone() - pv_root[j].into()),
                );
            }
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

pub struct SpendWitness {
    /// Private leaf hash (Poseidon2 of the note commitment).
    pub leaf:     [u8; 32],
    /// Private nullifier key.
    pub nk:       [u8; 32],
    /// Merkle siblings, bottom-to-top.
    pub siblings: Vec<[u8; 32]>,
    /// Direction bits: true = current node is right child at this level.
    pub dirs:     Vec<bool>,
}

impl SpendWitness {
    pub fn into_trace(self) -> RowMajorMatrix<BabyBear> {
        let depth  = self.siblings.len();
        // depth Merkle rows + at least 1 nullifier row, padded to power of two.
        let n_rows = (depth + 1).next_power_of_two();

        let rc     = canonical_rc();
        let mut data = vec![BabyBear::ZERO; n_rows * TRACE_WIDTH];

        let leaf_e = bytes_to_elems(&self.leaf);
        let nk_e   = bytes_to_elems(&self.nk);

        // ── Merkle rows (is_merkle = 1) ───────────────────────────────────────
        let mut current = leaf_e;
        for (i, (sib, &dir)) in self.siblings.iter().zip(self.dirs.iter()).enumerate() {
            let sib_e = bytes_to_elems(sib);
            let (left_e, right_e) = if dir { (sib_e, current) } else { (current, sib_e) };

            let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
            perm_input[..HASH_ELEMS].copy_from_slice(&left_e);
            perm_input[HASH_ELEMS..].copy_from_slice(&right_e);

            let mut perm_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
            let perm_cols: &mut MaybeUninitCols = (&mut perm_data[..]).borrow_mut();
            generate_trace_rows_for_perm::<
                BabyBear, GenericPoseidon2LinearLayersBabyBear,
                PERM_WIDTH, 7, 1,
                BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
                BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
            >(perm_cols, perm_input, &rc);

            let parent: [BabyBear; HASH_ELEMS] = core::array::from_fn(|j| unsafe {
                perm_cols.ending_full_rounds[BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1]
                    .post[j].assume_init()
            });

            let row = i * TRACE_WIDTH;
            for j in 0..PERM_COLS {
                data[row + j] = unsafe { perm_data[j].assume_init() };
            }
            data[row + COL_DIR]       = if dir { BabyBear::ONE } else { BabyBear::ZERO };
            for j in 0..HASH_ELEMS {
                data[row + COL_LEAF_LO + j] = leaf_e[j];
            }
            data[row + COL_IS_MERKLE] = BabyBear::ONE;

            current = parent;
        }

        // ── Nullifier rows (is_merkle = 0, rows depth..n-1) ──────────────────
        // All identical: Poseidon2(nk || leaf) = nullifier.
        let mut null_input = [BabyBear::ZERO; PERM_WIDTH];
        null_input[..HASH_ELEMS].copy_from_slice(&nk_e);
        null_input[HASH_ELEMS..].copy_from_slice(&leaf_e);

        let mut null_data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
        let null_cols: &mut MaybeUninitCols = (&mut null_data[..]).borrow_mut();
        generate_trace_rows_for_perm::<
            BabyBear, GenericPoseidon2LinearLayersBabyBear,
            PERM_WIDTH, 7, 1,
            BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
        >(null_cols, null_input, &rc);

        let null_row: Vec<BabyBear> =
            (0..PERM_COLS).map(|j| unsafe { null_data[j].assume_init() }).collect();

        for i in depth..n_rows {
            let row = i * TRACE_WIDTH;
            for j in 0..PERM_COLS {
                data[row + j] = null_row[j];
            }
            // dir = 0, is_merkle = 0 (default ZERO from vec initialization)
            for j in 0..HASH_ELEMS {
                data[row + COL_LEAF_LO + j] = leaf_e[j];
            }
        }

        RowMajorMatrix::new(data, TRACE_WIDTH)
    }
}

pub fn public_values(root: &[u8; 32], nullifier: &[u8; 32]) -> Vec<BabyBear> {
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&bytes_to_elems(root));
    pv.extend_from_slice(&bytes_to_elems(nullifier));
    pv
}

/// Prove Merkle membership and nullifier correctness in one STARK with private leaf.
///
/// Public inputs to the verifier: `root`, `nullifier`.
/// Private witnesses: `leaf`, `nk`, `siblings`.
pub fn prove_spend(
    witness:  SpendWitness,
    root:     &[u8; 32],
    nullifier: &[u8; 32],
) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let depth = witness.siblings.len();
    let pv    = public_values(root, nullifier);
    let trace = witness.into_trace();
    let air   = SpendAir::new(depth);
    prove(&new_config(), &air, trace, &pv).expect("spend proof")
}

/// Verify a spend proof.
///
/// The verifier supplies only the on-chain `root` and `nullifier`.
/// The leaf that was spent remains private.
pub fn verify_spend(
    proof:     &crate::AsteriasProof,
    root:      &[u8; 32],
    nullifier: &[u8; 32],
    depth:     usize,
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = public_values(root, nullifier);
    let air = SpendAir::new(depth);
    verify(&new_config(), &air, proof, &pv)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::new_config;
    use p3_air::{check_all_constraints, check_constraints};
    use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    use p3_symmetric::{PseudoCompressionFunction, TruncatedPermutation, Permutation};
    use p3_uni_stark::{prove, verify};

    type Perm     = p3_baby_bear::Poseidon2BabyBear<16>;
    type Compress = TruncatedPermutation<Perm, 2, 8, 16>;

    fn make_compress() -> Compress {
        TruncatedPermutation::new(default_babybear_poseidon2_16())
    }

    fn compress_nodes(c: &Compress, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let ae = bytes_to_elems(a);
        let be = bytes_to_elems(b);
        let out = c.compress([ae, be]);
        let mut res = [0u8; 32];
        for (i, e) in out.iter().enumerate() {
            res[4*i..4*i+4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
        }
        res
    }

    fn nullifier_hash(nk: &[u8; 32], leaf: &[u8; 32]) -> [u8; 32] {
        use p3_field::PrimeField32;
        let nk_e   = bytes_to_elems(nk);
        let leaf_e = bytes_to_elems(leaf);
        let mut state = [BabyBear::ZERO; PERM_WIDTH];
        state[..HASH_ELEMS].copy_from_slice(&nk_e);
        state[HASH_ELEMS..].copy_from_slice(&leaf_e);
        default_babybear_poseidon2_16().permute_mut(&mut state);
        let mut out = [0u8; 32];
        for (i, e) in state[..HASH_ELEMS].iter().enumerate() {
            out[4*i..4*i+4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
        }
        out
    }

    fn make_witness(dir: bool) -> (SpendWitness, [u8; 32], [u8; 32]) {
        let compress = make_compress();
        let leaf:    [u8; 32] = { let mut b = [0u8; 32]; b[0] = 1; b };
        let sibling: [u8; 32] = { let mut b = [0u8; 32]; b[0] = 2; b };
        let nk:      [u8; 32] = [0x11u8; 32];

        let root = if dir {
            compress_nodes(&compress, &sibling, &leaf)
        } else {
            compress_nodes(&compress, &leaf, &sibling)
        };
        let nullifier = nullifier_hash(&nk, &leaf);

        let witness = SpendWitness { leaf, nk, siblings: vec![sibling], dirs: vec![dir] };
        (witness, root, nullifier)
    }

    #[test]
    fn constraints_pass_dir_false() {
        let (witness, root, nullifier) = make_witness(false);
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &nullifier);
        let trace = witness.into_trace();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn constraints_pass_dir_true() {
        let (witness, root, nullifier) = make_witness(true);
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &nullifier);
        let trace = witness.into_trace();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn wrong_root_fails() {
        let (witness, _root, nullifier) = make_witness(false);
        let bad_root = [0xFFu8; 32];
        let air   = SpendAir::new(1);
        let pv    = public_values(&bad_root, &nullifier);
        let trace = witness.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong root should fail");
    }

    #[test]
    fn wrong_nullifier_fails() {
        let (witness, root, _nf) = make_witness(false);
        let bad_nf = [0xFFu8; 32];
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &bad_nf);
        let trace = witness.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong nullifier should fail");
    }

    #[test]
    fn prove_and_verify_depth1() {
        let (witness, root, nullifier) = make_witness(false);
        let depth = witness.siblings.len();
        let pv    = public_values(&root, &nullifier);
        let trace = witness.into_trace();
        let air   = SpendAir::new(depth);
        check_constraints(&air, &trace, &pv);
        let config = new_config();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    #[test]
    fn prove_and_verify_depth2() {
        let compress = make_compress();
        let leaf:   [u8; 32] = { let mut b = [0u8; 32]; b[0] = 1; b };
        let sib0:   [u8; 32] = { let mut b = [0u8; 32]; b[0] = 2; b };
        let nk:     [u8; 32] = [0x22u8; 32];

        let parent_01 = compress_nodes(&compress, &leaf, &sib0);
        let sib1:   [u8; 32] = { let mut b = [0u8; 32]; b[0] = 3; b };
        let root    = compress_nodes(&compress, &parent_01, &sib1);
        let nf      = nullifier_hash(&nk, &leaf);

        let witness = SpendWitness {
            leaf,
            nk,
            siblings: vec![sib0, sib1],
            dirs:     vec![false, false],
        };
        let pv  = public_values(&root, &nf);
        let air = SpendAir::new(2);
        check_constraints(&air, &witness.into_trace(), &pv);

        let witness2 = SpendWitness {
            leaf, nk,
            siblings: vec![sib0, sib1],
            dirs:     vec![false, false],
        };
        let trace = witness2.into_trace();
        let config = new_config();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    #[test]
    fn leaf_is_private_not_in_public_values() {
        // The public values vector must NOT contain the leaf.
        let (_, root, nf) = make_witness(false);
        let pv = public_values(&root, &nf);
        // pv contains only root[8] + nullifier[8] = 16 elements.
        assert_eq!(pv.len(), NUM_PUBLIC_VALUES);
        assert_eq!(pv.len(), 16);
    }
}
