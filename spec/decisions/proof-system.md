# Proof System Decision

**Status:** Decided — Plonky3, with Winterfell as documented fallback  
**Date:** 2026-12-04  
**Blocking:** circuit work in `proofs/`

---

## Candidates evaluated

### Plonky3

- **Type:** FRI-based STARK, AIR constraint system
- **Field:** BabyBear (default), Goldilocks, Mersenne31 — switchable
- **Recursion:** First-class; designed for recursive aggregation from day one
- **Rust crate:** `plonky3` family, MIT license
- **Maintenance:** Active; large community; used in SP1 (Succinct), OpenVM, others
- **Proof size:** Competitive; aggregation well-characterized in deployed systems
- **Stability:** API changes between minor versions; not yet 1.0

### Winterfell

- **Type:** FRI-based STARK, AIR constraint system
- **Field:** Goldilocks (64-bit)
- **Recursion:** Supported; used in Miden VM
- **Rust crate:** `winterfell`, MIT license
- **Maintenance:** Moderate; originated at Meta (Polygon Miden team now primary)
- **Proof size:** Comparable to Plonky3
- **Stability:** More stable API; better for prototyping if churn is a concern

### Stwo

- **Type:** Circle STARK (Mersenne31 field, novel construction)
- **Field:** Mersenne31 — fastest field arithmetic on modern x86/ARM
- **Recursion:** In development; not production-ready as of evaluation
- **Rust crate:** `stwo-prover`, Apache 2.0 license
- **Maintenance:** Active; StarkWare (Starknet backend)
- **Proof size:** Competitive; Circle STARK overhead under study
- **Stability:** API unstable; specification still maturing

---

## Decision: Plonky3

**Chosen for `proofs/`.**

### Rationale

1. **Recursion is load-bearing.** §5 targets 100 KB aggregate proofs and §3 requires recursive aggregation. Plonky3's recursion support is production-tested in deployed zkVMs; Stwo's is not ready; Winterfell's is functional but less actively developed in that direction.

2. **Ecosystem depth.** SP1 and OpenVM expose real Plonky3 circuit patterns for STARK-based hash verification, range proofs, and Merkle inclusion — directly relevant to our membership and conservation circuits.

3. **Field flexibility.** BabyBear is the default but Mersenne31 is available. If Circle STARK performance becomes compelling we can adopt Stwo without redesigning the AIR constraint layer.

4. **Active security attention.** More deployed systems means faster bug discovery and fix turnaround, which matters before audit.

### Known risk: SHAKE256 in-circuit

SHAKE256 is not algebraically native to BabyBear. Options (do not resolve silently):

- **External commitments only:** SHAKE256 for note commitments and key derivation lives outside the circuit; the prover commits to values and the circuit verifies algebraic constraints. Feasible for Asterias-Q's threat model.
- **Proof-friendly hash for internal commitments:** Poseidon or Rescue-Prime over BabyBear for the in-circuit Merkle tree. External note commitments remain SHAKE256.
- **SHAKE256 gadget:** Expensive. Estimate ~50k–200k constraints per evaluation; must benchmark before committing.

**Recommended path:** use Poseidon/Rescue-Prime for the in-circuit Merkle tree; keep SHAKE256 for all external-facing commitments (notes, nullifiers, key derivation). Document the boundary explicitly in `proofs/` and `crypto/`.

### Fallback: Winterfell

If Plonky3 API churn becomes a blocking cost before the first milestone, switch to Winterfell for the prototype. The AIR constraint approach is compatible; the main migration cost is rewriting the prover/verifier wiring, not the circuit semantics.

Stwo is not a recommended fallback for milestone 1 due to recursion immaturity.

---

## Open questions (record answers in this file)

- [ ] Confirm Plonky3 Poseidon hash gadget is available or document which we write
- [ ] Benchmark SHAKE256 gadget cost as a data point even if we don't use it
- [ ] Confirm Fiat-Shamir in QROM holds for chosen Plonky3 configuration (see §2 requirements)
- [ ] Pin exact Plonky3 crate versions once `proofs/` work starts; record here

---

## References

- Plonky3: https://github.com/Plonky3/Plonky3
- Winterfell: https://github.com/facebook/winterfell
- Stwo: https://github.com/starkware-libs/stwo
- SP1 (Plonky3 usage reference): https://github.com/succinctlabs/sp1
