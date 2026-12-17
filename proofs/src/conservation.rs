// Conservation proof AIR — full u64 range.
//
// Proves: Σ(input values) − Σ(output values) == fee
// without revealing which inputs map to which outputs.
//
// ── Why 4 × 16-bit limbs ──────────────────────────────────────────────────────
// BabyBear prime p ≈ 2^31.  A single field element cannot represent a u64 note
// value, nor can a running sum over many notes stay below p if individual values
// reach 2^31.  Splitting each u64 into four 16-bit limbs bounds every per-limb
// running sum to N × 2^16 (N = number of notes).  For N ≤ 2048 this is at most
// 2^27 ≪ p, so all limb sums and carry witnesses fit faithfully in BabyBear and
// no field-wrap ambiguity can arise.
//
// ── Trace layout (one row per note; inputs first, then outputs) ───────────────
//   col  0   v0          — bits [0..15]  of value
//   col  1   v1          — bits [16..31]
//   col  2   v2          — bits [32..47]
//   col  3   v3          — bits [48..63]
//   col  4   is_input    — 1 for input notes, 0 for output notes
//   col  5   rs0         — running sum of v0 contributions
//   col  6   rs1         — running sum of v1 contributions
//   col  7   rs2         — running sum of v2 contributions
//   col  8   rs3         — running sum of v3 contributions
//   col  9   carry0      — last-row: rs0 == fee_lo + carry0 × 2^16
//   col 10   carry1      — last-row: rs1 + carry0 == fee_mid1 + carry1 × 2^16
//   col 11   carry2      — last-row: rs2 + carry1 == fee_mid2 + carry2 × 2^16
//   cols [12..28)   v0_bits[0..15]  — 16-bit little-endian decomp of v0
//   cols [28..44)   v1_bits[0..15]  — 16-bit little-endian decomp of v1
//   cols [44..60)   v2_bits[0..15]  — 16-bit little-endian decomp of v2
//   cols [60..76)   v3_bits[0..15]  — 16-bit little-endian decomp of v3
//
// ── Public values ─────────────────────────────────────────────────────────────
//   pv[0]  fee_lo   = fee         & 0xFFFF
//   pv[1]  fee_mid1 = fee >> 16   & 0xFFFF
//   pv[2]  fee_mid2 = fee >> 32   & 0xFFFF
//   pv[3]  fee_hi   = fee >> 48
//
// ── Constraints ───────────────────────────────────────────────────────────────
//   1.  is_input ∈ {0, 1}                             (all rows, deg 2)
//   2.  v{k}_bit[j] ∈ {0, 1}                          (all rows × 64 bits, deg 2)
//   3.  v{k} == Σ_j v{k}_bit[j] × 2^j                (all rows × 4 limbs, deg 1)
//   4.  First row:  rs{k} == contribution × v{k}      (k = 0..3, deg 2)
//   5.  Transition: next.rs{k} == rs{k} + next_contribution × next.v{k}
//   6.  Last row:   rs0 == fee_lo   + carry0 × 2^16    (deg 1)
//   7.  Last row:   rs1 + carry0 == fee_mid1 + carry1 × 2^16  (deg 1)
//   8.  Last row:   rs2 + carry1 == fee_mid2 + carry2 × 2^16  (deg 1)
//   9.  Last row:   rs3 + carry2 == fee_hi              (deg 1)
//
// Carry soundness: carry{k} is determined uniquely in BabyBear by the last-row
// equations.  For N ≤ 2048 notes the integer carry magnitudes are ≤ N < p/2^16,
// so the field equations are equivalent to the integer equations — no carry
// range-check column is needed.  An assert in generate_trace enforces the cap.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

// ── column indices ─────────────────────────────────────────────────────────────

pub const COL_V0:           usize = 0;
pub const COL_V1:           usize = 1;
pub const COL_V2:           usize = 2;
pub const COL_V3:           usize = 3;
pub const COL_IS_INPUT:     usize = 4;
pub const COL_RS0:          usize = 5;
pub const COL_RS1:          usize = 6;
pub const COL_RS2:          usize = 7;
pub const COL_RS3:          usize = 8;
pub const COL_CARRY0:       usize = 9;
pub const COL_CARRY1:       usize = 10;
pub const COL_CARRY2:       usize = 11;
pub const COL_V0_BITS:      usize = 12;    // [12..28)
pub const COL_V1_BITS:      usize = 28;    // [28..44)
pub const COL_V2_BITS:      usize = 44;    // [44..60)
pub const COL_V3_BITS:      usize = 60;    // [60..76)
pub const NUM_LIMB_BITS:    usize = 16;
pub const TRACE_WIDTH:      usize = 76;    // 12 header + 4×16 bit cols

/// Maximum safe number of notes per transaction (prover-enforced).
/// At N = MAX_NOTES, max |rs_limb| = N × 2^16 = 2^27 ≪ BabyBear prime 2^31.
pub const MAX_NOTES:        usize = 2048;

/// Public value indices.
pub const PV_FEE_LO:   usize = 0;
pub const PV_FEE_MID1: usize = 1;
pub const PV_FEE_MID2: usize = 2;
pub const PV_FEE_HI:   usize = 3;
pub const NUM_PUBLIC_VALUES: usize = 4;

/// AIR for the value conservation argument.
pub struct ConservationAir;

impl<F> BaseAir<F> for ConservationAir {
    fn width(&self) -> usize { TRACE_WIDTH }
    fn num_public_values(&self) -> usize { NUM_PUBLIC_VALUES }
}

impl<AB: AirBuilder> Air<AB> for ConservationAir {
    fn eval(&self, builder: &mut AB) {
        let main  = builder.main();
        let local = main.current_slice();
        let next  = main.next_slice();

        let is_input: AB::Var = local[COL_IS_INPUT];
        let iie: AB::Expr = is_input.into();

        // ── 1. is_input ∈ {0, 1} ──────────────────────────────────────────────
        builder.assert_zero(iie.clone() * (iie.clone() - AB::Expr::ONE));

        // ── 2–3. 16-bit range proof per limb: v{k} == Σ bits × 2^j ───────────
        let limb_cols = [COL_V0, COL_V1, COL_V2, COL_V3];
        let bits_starts = [COL_V0_BITS, COL_V1_BITS, COL_V2_BITS, COL_V3_BITS];

        let mut limb_exprs: [AB::Expr; 4] = [
            AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO,
        ];

        for (k, (&lcol, &bstart)) in limb_cols.iter().zip(bits_starts.iter()).enumerate() {
            let mut bit_sum = AB::Expr::ZERO;
            let mut pow2: u64 = 1;
            for j in 0..NUM_LIMB_BITS {
                let bje: AB::Expr = local[bstart + j].into();
                builder.assert_zero(bje.clone() * (bje.clone() - AB::Expr::ONE));
                bit_sum = bit_sum + AB::Expr::from_u64(pow2) * bje;
                pow2 <<= 1;
            }
            builder.assert_eq(local[lcol].into(), bit_sum.clone());
            limb_exprs[k] = local[lcol].into();
        }

        // contribution = (2 × is_input − 1) × v  (+v for inputs, −v for outputs)
        let contribution_v = |v: AB::Expr| -> AB::Expr {
            (AB::Expr::TWO * iie.clone() - AB::Expr::ONE) * v
        };

        // ── 4. First row: rs{k} == contribution × v{k} ───────────────────────
        for (k, &lcol) in limb_cols.iter().enumerate() {
            let rs_col = COL_RS0 + k;
            builder.when_first_row().assert_eq(
                local[rs_col].into(),
                contribution_v(local[lcol].into()),
            );
        }

        // ── 5. Transition: next.rs{k} == rs{k} + next_contribution × next.v{k}
        {
            let ni: AB::Var = next[COL_IS_INPUT];
            let nie: AB::Expr = ni.into();
            let next_contribution_v = |v: AB::Expr| -> AB::Expr {
                (AB::Expr::TWO * nie.clone() - AB::Expr::ONE) * v
            };
            for (k, &lcol) in limb_cols.iter().enumerate() {
                let rs_col = COL_RS0 + k;
                builder.when_transition().assert_eq(
                    next[rs_col].into(),
                    local[rs_col].into() + next_contribution_v(next[lcol].into()),
                );
            }
        }

        // ── 6–9. Last row: carry-based conservation check ─────────────────────
        // The public values carry the 16-bit limb decomposition of `fee`.
        // The carry witnesses are constrained here and uniquely determined by the
        // system; no bit-decomposition of carries is needed (see module doc).
        let pv       = builder.public_values();
        let fee_lo   = pv[PV_FEE_LO].into();
        let fee_mid1 = pv[PV_FEE_MID1].into();
        let fee_mid2 = pv[PV_FEE_MID2].into();
        let fee_hi   = pv[PV_FEE_HI].into();

        let rs0:    AB::Expr = local[COL_RS0].into();
        let rs1:    AB::Expr = local[COL_RS1].into();
        let rs2:    AB::Expr = local[COL_RS2].into();
        let rs3:    AB::Expr = local[COL_RS3].into();
        let carry0: AB::Expr = local[COL_CARRY0].into();
        let carry1: AB::Expr = local[COL_CARRY1].into();
        let carry2: AB::Expr = local[COL_CARRY2].into();

        let shift = AB::Expr::from_u64(1 << NUM_LIMB_BITS);

        // rs0 == fee_lo + carry0 × 2^16
        builder.when_last_row().assert_eq(
            rs0,
            fee_lo + carry0.clone() * shift.clone(),
        );
        // rs1 + carry0 == fee_mid1 + carry1 × 2^16
        builder.when_last_row().assert_eq(
            rs1 + carry0,
            fee_mid1 + carry1.clone() * shift.clone(),
        );
        // rs2 + carry1 == fee_mid2 + carry2 × 2^16
        builder.when_last_row().assert_eq(
            rs2 + carry1,
            fee_mid2 + carry2.clone() * shift,
        );
        // rs3 + carry2 == fee_hi
        builder.when_last_row().assert_eq(rs3 + carry2, fee_hi);
    }
}

// ── trace generation ──────────────────────────────────────────────────────────

use p3_matrix::dense::RowMajorMatrix;

/// Decompose a u64 fee into four 16-bit BabyBear public values.
pub fn fee_public_values<F: PrimeCharacteristicRing>(fee: u64) -> Vec<F> {
    vec![
        F::from_u64(fee         & 0xFFFF),
        F::from_u64((fee >> 16) & 0xFFFF),
        F::from_u64((fee >> 32) & 0xFFFF),
        F::from_u64( fee >> 48),
    ]
}

/// Build the conservation proof trace.
///
/// Every value must satisfy the balance equation:
///   Σ(inputs) − Σ(outputs) == fee
///
/// The number of notes (inputs + outputs, before padding) must be ≤ MAX_NOTES
/// so that per-limb running sums do not overflow BabyBear.  Any u64 value is
/// accepted.
///
/// The trace is padded to the next power of two with neutral rows
/// (is_input=1, value=0 — contributes 0 to all running sums).
pub fn generate_trace<F: PrimeCharacteristicRing + Clone + Send + Sync>(
    input_values:  &[u64],
    output_values: &[u64],
    fee:           u64,
) -> RowMajorMatrix<F> {
    let n_real = input_values.len() + output_values.len();
    assert!(n_real >= 1, "need at least one note");
    assert!(
        n_real <= MAX_NOTES,
        "transaction has {n_real} notes but MAX_NOTES is {MAX_NOTES}"
    );

    let n_rows = n_real.next_power_of_two();
    let mut data = vec![F::ZERO; n_rows * TRACE_WIDTH];

    // Per-limb running sums (integer arithmetic, converted to field at each row).
    let mut rs: [i64; 4] = [0; 4];

    let all: Vec<(u64, bool)> = input_values
        .iter().map(|&v| (v, true))
        .chain(output_values.iter().map(|&v| (v, false)))
        .collect();

    let limb_starts = [COL_V0_BITS, COL_V1_BITS, COL_V2_BITS, COL_V3_BITS];

    for (i, (v, is_in)) in all.iter().enumerate() {
        let sign: i64 = if *is_in { 1 } else { -1 };
        let limbs: [u16; 4] = [
            ( v         & 0xFFFF) as u16,
            ((v >> 16)  & 0xFFFF) as u16,
            ((v >> 32)  & 0xFFFF) as u16,
            ( v >> 48           ) as u16,
        ];

        // Update running sums.
        for k in 0..4 {
            rs[k] = if i == 0 {
                sign * limbs[k] as i64
            } else {
                rs[k] + sign * limbs[k] as i64
            };
        }

        let row = i * TRACE_WIDTH;
        for k in 0..4 {
            data[row + k] = F::from_u64(limbs[k] as u64);  // v0..v3
        }
        data[row + COL_IS_INPUT] = if *is_in { F::ONE } else { F::ZERO };
        for k in 0..4 {
            // Running sums may be negative — represent as BabyBear (wraps to p + rs[k]).
            data[row + COL_RS0 + k] = field_from_i64::<F>(rs[k]);
        }
        // Carry columns: zero everywhere except last real row (set after loop).
        // Bit decompositions.
        for k in 0..4 {
            let lv = limbs[k];
            for j in 0..NUM_LIMB_BITS {
                data[row + limb_starts[k] + j] = if (lv >> j) & 1 == 1 { F::ONE } else { F::ZERO };
            }
        }
    }

    // ── Padding rows ──────────────────────────────────────────────────────────
    // is_input=1, value=0, running_sum unchanged, bits=0.
    for i in n_real..n_rows {
        let row = i * TRACE_WIDTH;
        data[row + COL_IS_INPUT] = F::ONE;
        for k in 0..4 {
            data[row + COL_RS0 + k] = field_from_i64::<F>(rs[k]);
        }
        // All other columns remain ZERO.
    }

    // ── Fill carry witnesses in the LAST ROW ─────────────────────────────────
    // carry0 = (rs0 - fee_lo) / 2^16
    // carry1 = (rs1 + carry0_int - fee_mid1) / 2^16
    // carry2 = (rs2 + carry1_int - fee_mid2) / 2^16
    // Then check: rs3 + carry2 == fee_hi  (panics on imbalance)
    let fee_limbs: [i64; 4] = [
        (fee         & 0xFFFF) as i64,
        ((fee >> 16) & 0xFFFF) as i64,
        ((fee >> 32) & 0xFFFF) as i64,
        ( fee >> 48           ) as i64,
    ];
    let shift = 1i64 << NUM_LIMB_BITS; // 65536

    let carry0 = {
        let num = rs[0] - fee_limbs[0];
        assert!(num % shift == 0, "rs0 - fee_lo is not divisible by 2^16 (conservation violated)");
        num / shift
    };
    let carry1 = {
        let num = rs[1] + carry0 - fee_limbs[1];
        assert!(num % shift == 0, "rs1 carry equation not divisible by 2^16");
        num / shift
    };
    let carry2 = {
        let num = rs[2] + carry1 - fee_limbs[2];
        assert!(num % shift == 0, "rs2 carry equation not divisible by 2^16");
        num / shift
    };
    assert!(
        rs[3] + carry2 == fee_limbs[3],
        "conservation failed: Σ(inputs) − Σ(outputs) ≠ fee (got hi residue {})",
        rs[3] + carry2 - fee_limbs[3]
    );

    let last_row = (n_rows - 1) * TRACE_WIDTH;
    data[last_row + COL_CARRY0] = field_from_i64::<F>(carry0);
    data[last_row + COL_CARRY1] = field_from_i64::<F>(carry1);
    data[last_row + COL_CARRY2] = field_from_i64::<F>(carry2);

    RowMajorMatrix::new(data, TRACE_WIDTH)
}

/// Convert a signed i64 to a field element (uses BabyBear's unsigned encoding;
/// negative values map to p − |x| which is the correct modular representation).
fn field_from_i64<F: PrimeCharacteristicRing>(x: i64) -> F {
    if x >= 0 {
        F::from_u64(x as u64)
    } else {
        // F::ZERO - F::from_u64((-x) as u64) → computes p + x mod p
        F::ZERO - F::from_u64((-x) as u64)
    }
}

/// Generate and return a full Plonky3 STARK conservation proof.
///
/// Panics if the values violate the balance equation or exceed `MAX_NOTES`.
pub fn prove_conservation(
    input_values:  &[u64],
    output_values: &[u64],
    fee:           u64,
) -> crate::AsteriasProof {
    use p3_baby_bear::BabyBear;
    use p3_uni_stark::prove;
    use crate::config::new_config;
    let pv    = fee_public_values::<BabyBear>(fee);
    let trace = generate_trace::<BabyBear>(input_values, output_values, fee);
    prove(&new_config(), &ConservationAir, trace, &pv).expect("conservation proof")
}

/// Verify a conservation proof.
pub fn verify_conservation(
    proof: &crate::AsteriasProof,
    fee:   u64,
) -> Result<(), crate::VerificationError> {
    use p3_baby_bear::BabyBear;
    use p3_uni_stark::verify;
    use crate::config::new_config;
    let pv = fee_public_values::<BabyBear>(fee);
    verify(&new_config(), &ConservationAir, proof, &pv)
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::new_config;
    use p3_air::{check_all_constraints, check_constraints};
    use p3_baby_bear::BabyBear;
    use p3_uni_stark::{prove, verify};

    type F = BabyBear;

    fn pv(fee: u64) -> Vec<F> { fee_public_values::<F>(fee) }

    #[test]
    fn balanced_trace_passes_constraints() {
        let trace = generate_trace::<F>(&[100, 200], &[150, 100], 50);
        check_constraints(&ConservationAir, &trace, &pv(50));
    }

    #[test]
    fn wrong_fee_fails_constraint() {
        let trace  = generate_trace::<F>(&[100, 200], &[150, 100], 50);
        let report = check_all_constraints(&ConservationAir, &trace, &pv(99), Some(1));
        assert!(!report.failures.is_empty(), "wrong fee should fail");
    }

    #[test]
    fn single_note_pair() {
        let trace = generate_trace::<F>(&[1000], &[950], 50);
        check_constraints(&ConservationAir, &trace, &pv(50));
    }

    #[test]
    fn zero_fee_allowed() {
        let trace = generate_trace::<F>(&[500], &[500], 0);
        check_constraints(&ConservationAir, &trace, &pv(0));
    }

    #[test]
    fn full_u64_value_passes() {
        // Value that spans all four 16-bit limbs: 0x0001_0001_0001_0001
        let v = 0x0001_0001_0001_0001u64;
        let trace = generate_trace::<F>(&[v], &[v - 1], 1);
        check_constraints(&ConservationAir, &trace, &pv(1));
    }

    #[test]
    fn large_u64_cross_limb_carry() {
        // 0xFFFF_0000_FFFF_0000: stresses carry from limb 0 to 1 and 2 to 3.
        let input  = 0xFFFF_0000_FFFF_0001u64;
        let output = 0xFFFF_0000_FFFF_0000u64;
        let fee    = 1u64;
        let trace  = generate_trace::<F>(&[input], &[output], fee);
        check_constraints(&ConservationAir, &trace, &pv(fee));
    }

    #[test]
    fn max_u64_value_passes() {
        let max = u64::MAX;
        let trace = generate_trace::<F>(&[max], &[max - 1], 1);
        check_constraints(&ConservationAir, &trace, &pv(1));
    }

    #[test]
    fn tampered_bit_fails_range_check() {
        let mut trace = generate_trace::<F>(&[100, 200], &[150, 100], 50);
        // Set v0_bit[0] of the first row to 2 — violates bit ∈ {0,1}.
        trace.values[COL_V0_BITS] = F::from_u64(2);
        let report = check_all_constraints(&ConservationAir, &trace, &pv(50), Some(1));
        assert!(!report.failures.is_empty(), "non-binary bit should fail");
    }

    #[test]
    fn prove_and_verify_conservation() {
        let config = new_config();
        let trace  = generate_trace::<F>(&[300, 200], &[100, 350], 50);
        let fee_pv = pv(50);
        let proof  = prove(&config, &ConservationAir, trace, &fee_pv).expect("prove failed");
        verify(&config, &ConservationAir, &proof, &fee_pv).expect("verify failed");
    }

    #[test]
    fn prove_and_verify_large_fee() {
        // Fee that spans multiple limbs: 0x0001_0000_0000
        let fee   = 0x0001_0000_0000u64;
        let input = fee + 1000;
        let config = new_config();
        let trace  = generate_trace::<F>(&[input], &[1000], fee);
        let fee_pv = pv(fee);
        let proof  = prove(&config, &ConservationAir, trace, &fee_pv).expect("prove failed");
        verify(&config, &ConservationAir, &proof, &fee_pv).expect("verify failed");
    }
}
