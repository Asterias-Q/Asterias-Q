#![allow(clippy::needless_range_loop)]
// SpendAir — membership + nullifier + value-commitment proof with PRIVATE leaf.
//
// In the original design, the leaf hash was a public value shared between
// MembershipAir and NullifierAir.  Publishing the leaf reveals exactly which
// UTXO is being spent, breaking sender privacy.
//
// SpendAir fixes this by proving all three sub-statements in a single STARK
// with the leaf as a private witness column.  Observers see only the Merkle
// root (already public on-chain), the nullifier (required to prevent
// double-spends), and the note value (required for conservation linkage).
//
// ── Trace structure ───────────────────────────────────────────────────────────
//
//   Rows 0..depth-1  (is_merkle=1):  Merkle path computation (bottom → root)
//   Rows depth..n-2  (is_merkle=0):  Nullifier computation (Poseidon2(nk||leaf))
//   Row  n-1         (is_merkle=0):  Value-commit row (last row)
//                                    proves leaf = Poseidon2([v_lo,v_hi,0×6,cmt_e])
//
//   n = (depth + 2).next_power_of_two()
//
// ── Columns (316 total) ───────────────────────────────────────────────────────
//   [0..PERM_COLS)         Poseidon2Cols layout (298)
//   PERM_COLS              dir       — direction bit
//   [PERM_COLS+1..+9)      leaf_lo   — constant private leaf (8 elements)
//   PERM_COLS+9            is_merkle — 1=Merkle, 0=nullifier/vcommit
//   [PERM_COLS+10..+18)    cmt_e     — constant commitment elements (8 elements)
//
// ── Public values (20 BabyBear elements) ─────────────────────────────────────
//   pv[0..8)   root      — accepted Merkle root
//   pv[8..16)  nullifier — Poseidon2(nk || leaf)[0..8]
//   pv[16]     v0        — value bits  0-15
//   pv[17]     v1        — value bits 16-31
//   pv[18]     v2        — value bits 32-47
//   pv[19]     v3        — value bits 48-63
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   1.  Poseidon2 permutation correctness                       (every row, deg 3)
//   2.  is_merkle ∈ {0,1}                                       (every row, deg 2)
//   3.  dir ∈ {0,1}                                             (every row, deg 2)
//   4.  leaf_lo constant across all rows                        (transition, deg 1)
//   5.  is_merkle non-increasing                                (transition, deg 2)
//   6.  First row: is_merkle = 1                                (deg 1)
//   7.  Last row:  is_merkle = 0                                (deg 1)
//   8.  First row: current == leaf_lo                           (deg 1)
//   9.  Merkle→Merkle transition: parent == next.current        (deg 3)
//  10.  Last Merkle row (Merkle→null): parent == pv_root        (deg 3)
//  11.  Nullifier rows (non-last): inputs[8..16] == leaf_lo     (transition, deg 2)
//  12.  Nullifier rows (non-last): output[0..8] == pv_null      (transition, deg 2)
//  13.  cmt_e constant across all rows                          (transition, deg 1)
//  14.  Last row (vcommit): inputs[0]    == pv_v0               (deg 2)
//  15.  Last row (vcommit): inputs[1]    == pv_v1               (deg 2)
//  16.  Last row (vcommit): inputs[2]    == pv_v2               (deg 2)
//  17.  Last row (vcommit): inputs[3]    == pv_v3               (deg 2)
//  18.  Last row (vcommit): inputs[4..8] == 0                   (deg 1)
//  19.  Last row (vcommit): inputs[8..16] == cmt_e              (deg 2)
//  20.  Last row (vcommit): output[0..8]  == leaf_lo            (deg 2)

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

pub const COL_DIR:        usize = PERM_COLS;                        // 298
pub const COL_LEAF_LO:    usize = PERM_COLS + 1;                    // 299..307
pub const COL_IS_MERKLE:  usize = PERM_COLS + 1 + HASH_ELEMS;      // 307
pub const COL_CMT_E:      usize = PERM_COLS + 1 + HASH_ELEMS + 1;  // 308..316
pub const TRACE_WIDTH:    usize = PERM_COLS + 2 + 2 * HASH_ELEMS;  // 316

// ── Public value layout ───────────────────────────────────────────────────────

pub const PV_ROOT_START:      usize = 0;
pub const PV_NULLIFIER_START: usize = HASH_ELEMS;             // 8
pub const PV_V0:              usize = 2 * HASH_ELEMS;         // 16  bits  0-15
pub const PV_V1:              usize = 2 * HASH_ELEMS + 1;     // 17  bits 16-31
pub const PV_V2:              usize = 2 * HASH_ELEMS + 2;     // 18  bits 32-47
pub const PV_V3:              usize = 2 * HASH_ELEMS + 3;     // 19  bits 48-63
pub const PV_NK_START:        usize = 2 * HASH_ELEMS + 4;     // 20  nk_bb[0..8]
pub const NUM_PUBLIC_VALUES:  usize = 3 * HASH_ELEMS + 4;     // 28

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

        let p2: &P2Cols<AB::Var> = local[..PERM_COLS].borrow();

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
        let cmt_e: [AB::Expr; HASH_ELEMS] =
            core::array::from_fn(|j| local[COL_CMT_E + j].into());

        // Extract all public values before any builder context borrows.
        let pv_root: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_ROOT_START + j]);
        let pv_null: [AB::PublicVar; HASH_ELEMS] =
            core::array::from_fn(|j| builder.public_values()[PV_NULLIFIER_START + j]);
        let pv_v0: AB::PublicVar = builder.public_values()[PV_V0];
        let pv_v1: AB::PublicVar = builder.public_values()[PV_V1];
        let pv_v2: AB::PublicVar = builder.public_values()[PV_V2];
        let pv_v3: AB::PublicVar = builder.public_values()[PV_V3];

        // ── 2. is_merkle ∈ {0,1} ─────────────────────────────────────────────
        builder.assert_zero(is_merkle_e.clone() * (is_merkle_e.clone() - AB::Expr::ONE));

        // ── 3. dir ∈ {0,1} ───────────────────────────────────────────────────
        builder.assert_zero(dir_e.clone() * (dir_e.clone() - AB::Expr::ONE));

        // ── 11-12. Nullifier rows (non-last): constrain inputs and output ─────
        // when_transition skips the last row (vcommit), so this only fires on
        // nullifier rows (and Merkle rows, where is_merkle silences it).
        {
            let not_merkle = AB::Expr::ONE - is_merkle_e.clone();
            let pv_nk: [AB::PublicVar; HASH_ELEMS] =
                core::array::from_fn(|j| builder.public_values()[PV_NK_START + j]);
            let mut when_t = builder.when_transition();
            for j in 0..HASH_ELEMS {
                // inputs[0..8] == nk_bb (the nullifier key, published as public value)
                let nk_j:  AB::Expr = p2.inputs[j].into();
                when_t.assert_zero(not_merkle.clone() * (nk_j - pv_nk[j].into()));
                // inputs[8..16] == leaf_lo
                let inp_j: AB::Expr = p2.inputs[HASH_ELEMS + j].into();
                when_t.assert_zero(not_merkle.clone() * (inp_j - leaf_lo[j].clone()));
                // output[0..8] == nullifier
                when_t.assert_zero(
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

        // ── 13. cmt_e constant ───────────────────────────────────────────────
        {
            let mut when_t = builder.when_transition();
            for j in 0..HASH_ELEMS {
                let next_cmt: AB::Expr = next[COL_CMT_E + j].into();
                when_t.assert_eq(cmt_e[j].clone(), next_cmt);
            }
        }

        // ── 5. is_merkle non-increasing ───────────────────────────────────────
        {
            let next_is_merkle: AB::Expr = next[COL_IS_MERKLE].into();
            builder.when_transition().assert_zero(
                (AB::Expr::ONE - is_merkle_e.clone()) * next_is_merkle,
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
        {
            let p2_next: &P2Cols<AB::Var> = next[..PERM_COLS].borrow();
            let next_dir_e: AB::Expr = next[COL_DIR].into();
            let next_is_merkle_e: AB::Expr = next[COL_IS_MERKLE].into();
            let next_current: [AB::Expr; HASH_ELEMS] = core::array::from_fn(|j| {
                let nl: AB::Expr = p2_next.inputs[j].into();
                let nr: AB::Expr = p2_next.inputs[HASH_ELEMS + j].into();
                nl.clone() + (nr - nl) * next_dir_e.clone()
            });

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

        // ── 14–20. Vcommit row (last row) constraints ─────────────────────────
        // Proves: leaf_lo = Poseidon2([v0,v1,v2,v3, 0,0,0,0, cmt_e[0..8]])[0..8]
        {
            let mut when_last = builder.when_last_row();
            when_last.assert_eq(p2.inputs[0].into(), pv_v0.into());
            when_last.assert_eq(p2.inputs[1].into(), pv_v1.into());
            when_last.assert_eq(p2.inputs[2].into(), pv_v2.into());
            when_last.assert_eq(p2.inputs[3].into(), pv_v3.into());
            for k in 4..HASH_ELEMS {
                when_last.assert_zero(p2.inputs[k].into());
            }
            for j in 0..HASH_ELEMS {
                when_last.assert_eq(p2.inputs[HASH_ELEMS + j].into(), cmt_e[j].clone());
            }
            for j in 0..HASH_ELEMS {
                when_last.assert_eq(parent[j].clone(), leaf_lo[j].clone());
            }
        }
    }
}

// ── Witness / trace generation ────────────────────────────────────────────────

pub struct SpendWitness {
    /// Private leaf hash (value-binding: Poseidon2([v_lo,v_hi,0×6,cmt_e])[0..8]).
    pub leaf:     [u8; 32],
    /// Private nullifier key.
    pub nk:       [u8; 32],
    /// Merkle siblings, bottom-to-top.
    pub siblings: Vec<[u8; 32]>,
    /// Direction bits: true = current node is right child at this level.
    pub dirs:     Vec<bool>,
    /// Note value (must match the leaf formula).
    pub value:    u64,
    /// First 32 bytes of the SHAKE256 note commitment (source for cmt_e elements).
    pub cmt_e:    [u8; 32],
}

fn leaf_e_from_witness(value: u64, cmt_e_bytes: &[u8; 32]) -> [BabyBear; HASH_ELEMS] {
    use p3_symmetric::Permutation;
    let cmt_e_bb = bytes_to_elems(cmt_e_bytes);
    let v0 = BabyBear::from_u64( value        & 0xFFFF);
    let v1 = BabyBear::from_u64((value >> 16) & 0xFFFF);
    let v2 = BabyBear::from_u64((value >> 32) & 0xFFFF);
    let v3 = BabyBear::from_u64((value >> 48) & 0xFFFF);
    let mut state = [BabyBear::ZERO; PERM_WIDTH];
    state[0] = v0;
    state[1] = v1;
    state[2] = v2;
    state[3] = v3;
    state[8..8 + HASH_ELEMS].copy_from_slice(&cmt_e_bb);
    p3_baby_bear::default_babybear_poseidon2_16().permute_mut(&mut state);
    core::array::from_fn(|j| state[j])
}

fn gen_perm_row(
    input: [BabyBear; PERM_WIDTH],
    rc: &crate::membership::MembershipRc,
) -> ([BabyBear; PERM_COLS], [BabyBear; HASH_ELEMS]) {
    let mut data = [MaybeUninit::<BabyBear>::uninit(); PERM_COLS];
    {
        let cols: &mut MaybeUninitCols = data[..].borrow_mut();
        generate_trace_rows_for_perm::<
            BabyBear, GenericPoseidon2LinearLayersBabyBear,
            PERM_WIDTH, 7, 1,
            BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
        >(cols, input, rc);
    }
    let output: [BabyBear; HASH_ELEMS] = {
        let cols: &MaybeUninitCols = data[..].borrow();
        core::array::from_fn(|j| unsafe {
            cols.ending_full_rounds[BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS - 1]
                .post[j].assume_init()
        })
    };
    let row_data: [BabyBear; PERM_COLS] =
        core::array::from_fn(|j| unsafe { data[j].assume_init() });
    (row_data, output)
}

impl SpendWitness {
    pub fn into_trace(self) -> RowMajorMatrix<BabyBear> {
        let depth  = self.siblings.len();
        // depth Merkle rows + ≥1 nullifier row + 1 vcommit row, padded to pow2.
        let n_rows = (depth + 2).next_power_of_two();

        let rc = canonical_rc();
        let mut data = vec![BabyBear::ZERO; n_rows * TRACE_WIDTH];

        let cmt_e_bb: [BabyBear; HASH_ELEMS] = bytes_to_elems(&self.cmt_e);
        let leaf_e = leaf_e_from_witness(self.value, &self.cmt_e);

        // ── Vcommit row input ─────────────────────────────────────────────────
        let v0_bb = BabyBear::from_u64( self.value        & 0xFFFF);
        let v1_bb = BabyBear::from_u64((self.value >> 16) & 0xFFFF);
        let v2_bb = BabyBear::from_u64((self.value >> 32) & 0xFFFF);
        let v3_bb = BabyBear::from_u64((self.value >> 48) & 0xFFFF);
        let mut vc_input = [BabyBear::ZERO; PERM_WIDTH];
        vc_input[0] = v0_bb;
        vc_input[1] = v1_bb;
        vc_input[2] = v2_bb;
        vc_input[3] = v3_bb;
        vc_input[8..8 + HASH_ELEMS].copy_from_slice(&cmt_e_bb);
        let (vc_row_data, _vc_out) = gen_perm_row(vc_input, &rc);

        // ── Merkle rows (0..depth) ────────────────────────────────────────────
        let mut current = leaf_e;
        for (i, (sib, &dir)) in self.siblings.iter().zip(self.dirs.iter()).enumerate() {
            let sib_e = bytes_to_elems(sib);
            let (left_e, right_e) = if dir { (sib_e, current) } else { (current, sib_e) };

            let mut perm_input = [BabyBear::ZERO; PERM_WIDTH];
            perm_input[..HASH_ELEMS].copy_from_slice(&left_e);
            perm_input[HASH_ELEMS..].copy_from_slice(&right_e);

            let (row_data, parent) = gen_perm_row(perm_input, &rc);

            let row = i * TRACE_WIDTH;
            data[row..row + PERM_COLS].copy_from_slice(&row_data);
            data[row + COL_DIR]       = if dir { BabyBear::ONE } else { BabyBear::ZERO };
            for j in 0..HASH_ELEMS {
                data[row + COL_LEAF_LO + j] = leaf_e[j];
            }
            data[row + COL_IS_MERKLE] = BabyBear::ONE;
            for j in 0..HASH_ELEMS {
                data[row + COL_CMT_E + j] = cmt_e_bb[j];
            }

            current = parent;
        }

        // ── Nullifier rows (depth..n-2) ───────────────────────────────────────
        let nk_e = bytes_to_elems(&self.nk);
        let mut null_input = [BabyBear::ZERO; PERM_WIDTH];
        null_input[..HASH_ELEMS].copy_from_slice(&nk_e);
        null_input[HASH_ELEMS..].copy_from_slice(&leaf_e);
        let (null_row_data, _null_out) = gen_perm_row(null_input, &rc);

        for i in depth..n_rows - 1 {
            let row = i * TRACE_WIDTH;
            data[row..row + PERM_COLS].copy_from_slice(&null_row_data);
            // dir=0, is_merkle=0 (default ZERO)
            for j in 0..HASH_ELEMS { data[row + COL_LEAF_LO + j] = leaf_e[j]; }
            for j in 0..HASH_ELEMS { data[row + COL_CMT_E + j] = cmt_e_bb[j]; }
        }

        // ── Vcommit row (n-1, last) ───────────────────────────────────────────
        {
            let row = (n_rows - 1) * TRACE_WIDTH;
            data[row..row + PERM_COLS].copy_from_slice(&vc_row_data);
            // dir=0, is_merkle=0 (default ZERO)
            for j in 0..HASH_ELEMS { data[row + COL_LEAF_LO + j] = leaf_e[j]; }
            for j in 0..HASH_ELEMS { data[row + COL_CMT_E + j] = cmt_e_bb[j]; }
        }

        RowMajorMatrix::new(data, TRACE_WIDTH)
    }
}

pub fn public_values(root: &[u8; 32], nullifier: &[u8; 32], value: u64, nk: &[u8; 32]) -> Vec<BabyBear> {
    let v0 = BabyBear::from_u64( value        & 0xFFFF);
    let v1 = BabyBear::from_u64((value >> 16) & 0xFFFF);
    let v2 = BabyBear::from_u64((value >> 32) & 0xFFFF);
    let v3 = BabyBear::from_u64((value >> 48) & 0xFFFF);
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&bytes_to_elems(root));
    pv.extend_from_slice(&bytes_to_elems(nullifier));
    pv.push(v0);
    pv.push(v1);
    pv.push(v2);
    pv.push(v3);
    pv.extend_from_slice(&bytes_to_elems(nk));
    pv
}

/// Prove Merkle membership, nullifier correctness, and value-leaf binding in
/// one STARK with private leaf.
///
/// Public inputs to the verifier: `root`, `nullifier`, `value`, `nk`.
/// `nk` is published so the chain verifier can link this spend proof to the
/// corresponding ownership proof via the nk_bb consistency check.
/// Private witnesses: `leaf`, `siblings`, `cmt_e`.
pub fn prove_spend(
    witness:   SpendWitness,
    root:      &[u8; 32],
    nullifier: &[u8; 32],
    value:     u64,
    nk:        &[u8; 32],
) -> crate::AsteriasProof {
    use crate::config::new_config;
    use p3_uni_stark::prove;
    let depth = witness.siblings.len();
    let pv    = public_values(root, nullifier, value, nk);
    let trace = witness.into_trace();
    let air   = SpendAir::new(depth);
    prove(&new_config(), &air, trace, &pv).expect("spend proof")
}

/// Verify a spend proof.
///
/// The verifier supplies the on-chain `root`, `nullifier`, tree `depth`,
/// the attested `value`, and the published `nk_bb`.  The leaf is private.
pub fn verify_spend(
    proof:     &crate::AsteriasProof,
    root:      &[u8; 32],
    nullifier: &[u8; 32],
    depth:     usize,
    value:     u64,
    nk:        &[u8; 32],
) -> Result<(), crate::VerificationError> {
    use crate::config::new_config;
    use p3_uni_stark::verify;
    let pv  = public_values(root, nullifier, value, nk);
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
    use asterias_ledger::tree::note_value_leaf;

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
        let compress   = make_compress();
        let value: u64 = 42_000;
        let cmt:   [u8; 64] = [0x42u8; 64];
        let cmt_e_src: [u8; 32] = cmt[..32].try_into().unwrap();
        let leaf = note_value_leaf(value, &cmt);
        let sibling: [u8; 32] = { let mut b = [0u8; 32]; b[0] = 2; b };
        let nk:      [u8; 32] = [0x11u8; 32];

        let root = if dir {
            compress_nodes(&compress, &sibling, &leaf)
        } else {
            compress_nodes(&compress, &leaf, &sibling)
        };
        let nullifier = nullifier_hash(&nk, &leaf);

        let witness = SpendWitness {
            leaf,
            nk,
            siblings: vec![sibling],
            dirs:     vec![dir],
            value,
            cmt_e:    cmt_e_src,
        };
        (witness, root, nullifier)
    }

    #[test]
    fn constraints_pass_dir_false() {
        let (witness, root, nullifier) = make_witness(false);
        let nk    = witness.nk;
        let value = witness.value;
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &nullifier, value, &nk);
        let trace = witness.into_trace();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn constraints_pass_dir_true() {
        let (witness, root, nullifier) = make_witness(true);
        let nk    = witness.nk;
        let value = witness.value;
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &nullifier, value, &nk);
        let trace = witness.into_trace();
        check_constraints(&air, &trace, &pv);
    }

    #[test]
    fn wrong_root_fails() {
        let (witness, _root, nullifier) = make_witness(false);
        let nk       = witness.nk;
        let value    = witness.value;
        let bad_root = [0xFFu8; 32];
        let air   = SpendAir::new(1);
        let pv    = public_values(&bad_root, &nullifier, value, &nk);
        let trace = witness.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong root should fail");
    }

    #[test]
    fn wrong_nullifier_fails() {
        let (witness, root, _nf) = make_witness(false);
        let nk     = witness.nk;
        let value  = witness.value;
        let bad_nf = [0xFFu8; 32];
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &bad_nf, value, &nk);
        let trace = witness.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong nullifier should fail");
    }

    #[test]
    fn wrong_value_fails() {
        let (witness, root, nullifier) = make_witness(false);
        let nk        = witness.nk;
        let bad_value = witness.value + 1;
        let air   = SpendAir::new(1);
        let pv    = public_values(&root, &nullifier, bad_value, &nk);
        let trace = witness.into_trace();
        let report = check_all_constraints(&air, &trace, &pv, Some(1));
        assert!(!report.failures.is_empty(), "wrong value should fail");
    }

    #[test]
    fn prove_and_verify_depth1() {
        let (witness, root, nullifier) = make_witness(false);
        let depth = witness.siblings.len();
        let nk    = witness.nk;
        let value = witness.value;
        let pv    = public_values(&root, &nullifier, value, &nk);
        let trace = witness.into_trace();
        let air   = SpendAir::new(depth);
        check_constraints(&air, &trace, &pv);
        let config = new_config();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    #[test]
    fn prove_and_verify_depth2() {
        let compress   = make_compress();
        let value: u64 = 99_000;
        let cmt:   [u8; 64] = [0x11u8; 64];
        let cmt_e_src: [u8; 32] = cmt[..32].try_into().unwrap();
        let leaf    = note_value_leaf(value, &cmt);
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
            value,
            cmt_e:    cmt_e_src,
        };
        let pv  = public_values(&root, &nf, value, &nk);
        let air = SpendAir::new(2);
        check_constraints(&air, &witness.into_trace(), &pv);

        let witness2 = SpendWitness {
            leaf, nk,
            siblings: vec![sib0, sib1],
            dirs:     vec![false, false],
            value,
            cmt_e:    cmt_e_src,
        };
        let trace = witness2.into_trace();
        let config = new_config();
        let proof  = prove(&config, &air, trace, &pv).expect("prove failed");
        verify(&config, &air, &proof, &pv).expect("verify failed");
    }

    #[test]
    fn leaf_is_private_not_in_public_values() {
        let (witness, root, nf) = make_witness(false);
        let nk    = witness.nk;
        let value = witness.value;
        let pv    = public_values(&root, &nf, value, &nk);
        // pv contains root[8] + nullifier[8] + v0..v3 + nk_bb[8] = 28 elements.
        assert_eq!(pv.len(), NUM_PUBLIC_VALUES);
        assert_eq!(pv.len(), 28);
        // The leaf (32 bytes) must NOT appear verbatim in pv bytes.
        let pv_bytes: Vec<u8> = pv.iter()
            .flat_map(|e| e.as_canonical_u32().to_le_bytes())
            .collect();
        let leaf_in_pv = pv_bytes.windows(32).any(|w| w == witness.leaf);
        assert!(!leaf_in_pv, "leaf must not appear verbatim in public values");
    }
}
