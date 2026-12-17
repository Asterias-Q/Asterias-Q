# Asterias-Q Session Log

---

## Session 1 — 2026-12-04

**Spec version at session start:** v0.1
**Spec version at session end:** v0.2

### What we did

- Reviewed the full `asterias-q.md` spec for implementation readiness
- Identified and closed seven gaps:
  - Defined `unique_note_identity` in §4 note pseudocode (now `C`, the commitment)
  - Annotated `rho`, `owner_commitment`, and `value` encoding in pseudocode
  - Added ML-KEM AEAD binding requirement to §3 architecture table
  - Added key derivation hierarchy (§3): `spend_key`, `nullifier_key`, `viewing_key`, `kem_seed` via domain-separated SHAKE256
  - Added balance arithmetic field specification to §4
  - Added benchmark hardware baseline to §5 (8-core x86-64 / mid-range ARMv8)
  - Added emission schedule subsection to §6 (smooth decay vs. step halvings, tail threshold requirements)
  - Added contracts scope boundary to §8 (`contracts/` empty through milestones 1–3)
  - Updated spec version and date in header

### Implementation planning

- Identified proof system selection as the highest-leverage first decision
- Shortlisted: **Plonky3** (recommended), Winterfell, Stwo
- Outlined parallel work streams once workspace exists: `crypto/`, `ledger/`, `wallet/`
- Agreed circuit work is blocked on proof system choice

### Next session

- [x] Scaffold Rust workspace (directory structure from §9)
- [ ] Proof system decision: Plonky3 vs. Winterfell vs. Stwo memo
- [ ] Begin `crypto/` crate: SHAKE256 commitment, ML-KEM-1024, AES-256-GCM, nullifier PRF

---

## Session 2 — 2026-12-04

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

- Scaffolded full Rust workspace at `Asterias-Q/` (all 9 crates from §9)
- Moved spec files to `spec/`; created `spec/decisions/` for proof system memo
- Workspace Cargo.toml: resolver 2, shared package metadata, workspace-level dependencies
- `rust-toolchain.toml` pinned to `stable`
- `crypto/` crate: implemented three modules with real code and 9 unit tests:
  - `commitment`: domain-separated SHAKE256 (`commit(domain, data) -> Commitment [64 bytes]`)
  - `keys`: full key derivation hierarchy (`MasterSeed -> spend_key / nullifier_key / viewing_key / kem_seed` via domain-separated SHAKE256); all keys `Zeroize`
  - `nullifier`: PRF derivation (`derive(nullifier_key, commitment) -> Nullifier [32 bytes]`)
  - `kem` and `aead`: type-safe stubs with `todo!()`, correct signatures
- All other crates (`proofs`, `ledger`, `consensus`, `network`, `wallet`, `node`, `tests`, `benchmarks`): compiling stubs with correct module structure
- `contracts/` directory kept intentionally empty per §8 scope boundary
- `cargo check` clean; `cargo test -p asterias-crypto` → 9/9 passed

### Decisions / notes

- `ml-kem` dependency left commented out in `crypto/Cargo.toml` pending version confirmation against crates.io; `kem.rs` stubs compile without it
- Key derivation input order: `SHAKE256(domain || seed)` — domain first for consistent domain separation across all PRFs
- Commitment output 64 bytes (512-bit), nullifier output 32 bytes — both candidate values, not finalized

---

## Session 3 — 2026-12-04 (continued)

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

- Wrote `spec/decisions/proof-system.md`: decided **Plonky3** (Winterfell fallback, Stwo future)
  - Key open issue documented: SHAKE256 is not proof-friendly; recommendation is Poseidon/Rescue-Prime for in-circuit Merkle tree, SHAKE256 stays for all external commitments
- Implemented `crypto/src/aead.rs`: full AES-256-GCM with AAD binding (5 tests)
- Confirmed `ml-kem = "0.3.4"` on crates.io; added with `getrandom` + `hazmat` features
- Implemented `crypto/src/kem.rs`:
  - `generate_keypair(kem_seed)` → deterministic via SHAKE256→64-byte ML-KEM seed → `DecapsulationKey::from_seed()`
  - `encapsulate(ek)` / `decapsulate(dk, ct)` with `SharedKey([u8; 32])` wrapper
  - 4 tests including implicit-rejection test
  - Used `unsafe { mem::transmute }` to construct `Seed = Array<u8, U64>` — safe due to `repr(transparent)`
- Implemented `ledger/src/note.rs`:
  - `Note { version, value: u64, owner_commitment, rho, randomness }` from §4 pseudocode
  - `note.commitment()` → `SHAKE256(DOMAIN_NOTE || canonical_encode(note))`
  - `canonical_encode()` → `[version(1) || value_le(8) || owner_commitment(32) || rho(32) || randomness(32)]`
  - `owner_commitment(spend_key, rho)` helper → `H("asterias-q:owner" || spend_key || rho)[..32]`
  - 6 tests
- Full workspace: `cargo test --workspace` → **24/24 passed, 0 failed**

### Decisions / notes

- Proof system: **Plonky3** locked. Circuit work in `proofs/` can begin.
- KEM-to-AEAD key derivation path: `kem_seed → ML-KEM keypair → shared_secret(32 bytes)` → use as `AeadKey` directly (or run through KDF — open question)
- `ledger::note` canonical encoding is version-tagged; changing field order is a breaking change

### Next session (Session 4 items — now completed)

- [x] `ledger::tree`: append-only Merkle tree with SHAKE256 internal nodes
- [x] `ledger::nullifier_set`: in-memory set with insertion-order Vec + HashSet
- [x] `ledger::transaction`: `Transaction` struct with `validate_structure()` checks
- [x] Begin `proofs/` crate: Plonky3 wired, first AIR live with working tests
- [x] Resolve KEM→AEAD key derivation: direct 32-byte shared secret → AES key (safe; key never reused per encapsulation)
- [x] `crypto/encrypt`: end-to-end `encrypt_for_recipient` / `decrypt_for_recipient`

---

## Session 4 — 2026-12-04 (continued)

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**ledger/ crate — 3 new modules, 24 total tests:**
- `tree.rs`: append-only binary Merkle tree, SHAKE256 nodes/leaves (64 bytes), depth=32, `insert()` returns leaf index, `prove(idx)` returns `MerkleProof` with `verify(&root)` — 8 tests
- `nullifier_set.rs`: `NullifierSet` with `HashSet` for O(1) lookup + `Vec` for insertion-order serialization — 5 tests
- `transaction.rs`: `Transaction` public data struct, `validate_structure()` catches no-inputs, no-outputs, count mismatch, intra-tx double-spend — 5 tests; uses `thiserror` for `TransactionError`

**crypto/ crate — 1 new module, 23 total tests:**
- `encrypt.rs`: `encrypt_for_recipient` / `decrypt_for_recipient` via KEM-then-Encrypt; nonce=0 is safe because each encapsulation yields a unique AES key — 5 tests including implicit-rejection, wrong-aad, tampered-KEM-ct tests

**proofs/ crate — Plonky3 wired, 3 tests:**
- Switched `rust-toolchain.toml` to `channel = "nightly"` (Plonky3 requires `maybe_uninit_slice` unstable feature)
- Added all 12 p3-* crates at `0.9.0-rc.2` to workspace and proofs/Cargo.toml
- `membership.rs`: `MembershipAir { depth }` implementing `BaseAir<F>` + `Air<AB: AirBuilder>`, direction bit constraint `dir*(dir-1)==0` live and tested with `check_constraints` / `check_all_constraints`
- `ownership.rs`, `conservation.rs`: documented stubs with open questions

**Full workspace:** `cargo +nightly test --workspace` → **50/50 passed, 0 failed**

### Decisions / notes

- Nightly toolchain required for Plonky3 — documented here
- KEM→AEAD path: shared secret bytes used directly as AES-256-GCM key; nonce fixed to zero because key is fresh per encapsulation (KEM-then-Encrypt paradigm)
- `EncryptedNote` in `ledger::transaction` mirrors `crypto::encrypt::EncryptedNote` structure — may consolidate later
- Merkle tree uses `DOMAIN_EMPTY` for the empty leaf preimage; empty root is precomputed at tree creation

### Next session

- [ ] `proofs::membership`: implement Poseidon2 hash constraint (use `p3-poseidon2` AIR gadget)
- [ ] `proofs::membership`: add public input binding (leaf commitment + accepted root)
- [ ] `proofs::membership`: generate a full proof (wire `StarkConfig` with BabyBear + Poseidon2 + FRI)
- [ ] `ledger::state`: basic `LedgerState { tree, nullifiers }` + apply transaction
- [ ] Wire crypto and ledger: `wallet::discovery` scan incoming notes

---

## Session 5 — 2026-12-04 (continued)

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`proofs/src/config.rs` — STARK config live:**
- Type aliases: `Val=BabyBear`, `Perm=Poseidon2BabyBear<16>`, `AsteriasHash=PaddingFreeSponge<Perm,16,8,8>`, `AsteriasCompress=TruncatedPermutation<Perm,2,8,16>`, `ValMmcs`, `Challenge=BinomialExtensionField<Val,4>`, `ChallengeMmcs`, `Challenger=DuplexChallenger<Val,Perm,16,8>`, `Dft=Radix2DitParallel<Val>`, `Pcs=TwoAdicFriPcs`, `AsteriasConfig=StarkConfig<Pcs,Challenge,Challenger>`
- `new_config()` uses `default_babybear_poseidon2_16()` — no external randomness required
- FRI params: `log_blowup=1`, `log_final_poly_len=0`, `max_log_arity=1`, `num_queries=100`
- **`prove_and_verify_trivial_air` test passes**: full Plonky3 prove/verify pipeline confirmed end-to-end

**`ledger/src/note.rs`:**
- Added `Note::from_bytes(&[u8]) -> Option<Note>` — inverse of `canonical_encode()`
- Checks length (105 bytes) and version tag
- 2 new tests: `from_bytes_roundtrip`, `from_bytes_rejects_wrong_length`

**`ledger/src/state.rs` — new module:**
- `LedgerState { tree: MerkleTree, nullifiers: NullifierSet }`
- `apply(&mut self, tx: &Transaction) -> Result<(), ApplyError>`:
  - `validate_structure()` first (structural check)
  - Pre-check all nullifiers unspent before mutating state
  - Insert output commitments into tree, record nullifiers atomically
- `ApplyError::Structure` and `ApplyError::DoubleSpend`
- `note_count()` / `root()` accessor helpers
- 6 tests including double-spend rejection and root-change verification

**`crypto/src/kem.rs`:**
- Added `ek_to_bytes(ek: &Ek) -> Vec<u8>` using `KeyExport::to_bytes().as_slice().to_vec()`

**`wallet/src/discovery.rs` — new module:**
- `scan_transaction(dk: &Dk, ek: &Ek, tx: &Transaction) -> Vec<ScannedNote>`
- For each encrypted output: decrypts with KEM-then-Encrypt, decodes as `Note::from_bytes`, verifies commitment matches published output commitment
- AAD convention: `commitment || ek_bytes` (matches sender's AAD construction)
- `ScannedNote { note, output_index, leaf_index: Option<u64> }`
- 4 tests: owner discovers own note, wrong key finds nothing, multi-output scan, tampered commitment rejected

**Full workspace:** `cargo +nightly test --workspace` → **64/64 passed, 0 failed**

### Decisions / notes

- `default_babybear_poseidon2_16()` from p3-baby-bear provides standard Poseidon2 round constants derived from the Grain LFSR — no trusted setup or external randomness required; this is the right choice for a trustless system
- Production FRI security parameters need the p3-security analyzer run before mainnet; current params are development targets
- `scan_transaction` takes `&Ek` (not `&[u8]`) and computes ek_bytes internally to avoid API leakage of the serialization detail

### Next session

- [ ] `proofs::membership`: add Poseidon2 hash constraint in-circuit (p3-poseidon2 AIR gadget)
- [ ] `proofs::membership`: add public input binding (leaf, root)
- [ ] `proofs::membership`: generate a full STARK proof with `AsteriasConfig`
- [ ] `proofs::ownership`: implement note ownership circuit (spend_key + rho → owner_commitment)
- [ ] `proofs::conservation`: implement value conservation circuit (Σ_in = Σ_out + fee)
- [ ] `wallet::proving`: wire AIRs → proof for transaction builder

---

## Session 6 — 2026-12-05

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`ledger/src/tree.rs` — rewritten to use Poseidon2:**
- Switched combine function from SHAKE256 to `TruncatedPermutation<Poseidon2BabyBear<16>, 2, 8, 16>`
- `NODE_LEN` reduced from 64 → 32 bytes (8 BabyBear elements × 4 bytes each)
- `commitment_to_leaf(c: &[u8; 64])` splits 64-byte SHAKE256 note commitment into two 32-byte halves, compresses with Poseidon2 — SHAKE256 boundary preserved at the leaf level
- `MerkleTree` stores `compress: Compress`; `MerkleProof` stores `compress: Compress` for self-contained `root()` / `verify()`
- `insert(&[u8; 64])` takes SHAKE256 commitments; `insert_leaf(&NodeHash)` takes pre-computed leaves
- 10 tests (8 original + `commitment_to_leaf_is_deterministic`, `different_commitments_different_leaves`)

**`proofs/src/conservation.rs` — fully implemented:**
- Running sum accumulator: `contribution = (2·is_input − 1) · value` (+v for inputs, -v for outputs)
- Public value: fee = running sum at last row
- `generate_trace<F>(input_values, output_values, fee)` with power-of-two padding (pad rows use `is_input=1, value=0`)
- 5 tests including full end-to-end `prove_and_verify_conservation` with inputs [300, 200], outputs [100, 350], fee=50

**`proofs/src/membership.rs` — structural constraints + full proof:**
- Redesigned trace: cols [0..8) = left hash, [8..16) = right hash, col 16 = direction bit, [17..25) = parent hash (TRACE_WIDTH=25)
- Public values: pv[0..8) = leaf, pv[8..16) = root (16 field elements total)
- Constraints implemented:
  - Direction bit ∈ {0, 1}
  - `current = left*(1-dir) + right*dir` (selector gadget)
  - First row: `current == pv[leaf]`
  - Transition: `parent[i] == current[i+1]` (chain binds path)
  - Last row: `parent == pv[root]`
- `MembershipWitness { leaf, siblings, dirs }` with `into_trace(&compress)` method
- Padding rows hold the last parent in left+parent columns so transition and last-row constraints remain consistent
- 5 tests: 3 direction-bit tests (ported), `prove_and_verify_membership_path` (2-level 4-leaf tree, full STARK proof), `tampered_leaf_fails_verification`
- **NOTE:** Poseidon2 hash correctness is not yet constrained in-circuit; parent column is structurally chained but preimage relationship not yet enforced (TODO next session)

**`wallet/src/discovery.rs` — bugfix:**
- Fixed 3 test helpers still using `[0u8; 64] as NodeHash` after `NodeHash` changed to `[u8; 32]`

**Full workspace:** `cargo test --workspace` → **73/73 passed, 0 failed**

### Decisions / notes

- SHAKE256 / Poseidon2 boundary: external commitments (note, keys, nullifiers) remain SHAKE256; internal Merkle tree uses Poseidon2 so roots can be STARK-proven without a SHAKE256 gadget
- `membership.rs` has explicit `TODO: Poseidon2 hash correctness constraint` comment; the structural path-binding is complete but hash preimage not yet enforced
- Conservation proof is complete and sound: arithmetic only, no hash gadget needed

### Next session

- [ ] `proofs::membership`: implement Poseidon2 hash correctness in-circuit (21 rounds, x^7 S-box, MDS matrix as AIR rows or auxiliary columns)
- [ ] `proofs::ownership`: implement note ownership circuit (`owner_commitment = H(spend_key || rho)`)
- [ ] `proofs::conservation`: add u64 range proof (bit decomposition; current circuit is limited to values < BabyBear prime ≈ 2^31)
- [ ] `wallet::proving`: wire all three AIRs → transaction proof builder

---

## Session 7 — 2026-12-06

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`proofs/src/membership.rs` — Poseidon2 hash correctness in-circuit:**
- Added `p3-poseidon2-air = "0.9.0-rc.2"` to workspace and proofs `Cargo.toml`
- Increased `log_blowup` from 1 → 2 in `config.rs` (required for degree-3 Poseidon2 x^7 S-box constraints with REGISTERS=1)
- Rewrote `membership.rs` with Poseidon2 hash correctness fully constrained in-circuit:
  - **New TRACE_WIDTH = 299**: cols [0..298) = `Poseidon2Cols<16, 7, 1, 4, 13>` layout (one full permutation per row), col 298 = direction bit
  - **Poseidon2 columns**: `inputs[0..8]` = left hash, `inputs[8..16]` = right hash, `ending_full_rounds[3].post[0..8]` = parent hash
  - Re-implemented `eval_sbox`, `eval_full_round`, `eval_partial_round` inline (p3-poseidon2-air's versions are `pub(crate)`)
  - Used `RoundConstants::new(BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, ...)` for canonical BabyBear-16 constants
  - `Air<AB: AirBuilder<F = BabyBear>>` implementation with all 5 constraint categories
  - Trace generation uses `generate_trace_rows_for_perm` for Poseidon2 columns + manually appends direction bit
  - Parent = permutation output = `ending_full_rounds[3].post[0..8]` (matches `TruncatedPermutation<Perm, 2, 8, 16>` semantics used in `ledger::tree`)
  - `MembershipAir::new(depth)` constructor (replaces struct literal `MembershipAir { depth }`)
  - Depth must be a power of two (no padding support; documented; depth=32 and all test depths satisfy this)
- Rewrote tests: direction-bit tests now use real valid traces; `prove_and_verify_membership_path` proves the hash preimage relationship
- `max_constraint_degree` override returns `Some(3)` for correct quotient polynomial sizing

**Full workspace:** `cargo +nightly test --workspace` → **73/73 passed, 0 failed**

### Decisions / notes

- The hash preimage relationship `parent = Poseidon2(left, right)[0..8]` is now fully enforced in-circuit: a prover cannot cheat by supplying an invalid parent hash
- `p3-poseidon2-air` and `ledger::tree` use the same BabyBear-16 canonical round constants (Grain LFSR) — the AIR constraint matches the native hash function used to build the tree
- `log_blowup = 2` is now the STARK config (rate = 1/4); this affects all three AIRs (membership, conservation, ownership)
- Depth must be a power of two; non-power-of-two padding with an enforced hash constraint requires a fixed-point that doesn't exist for general inputs

### Next session

- [ ] `proofs::ownership`: implement note ownership circuit (`owner_commitment = H(spend_key || rho)`)
- [ ] `proofs::conservation`: add u64 range proof (bit decomposition; values currently limited to BabyBear prime ≈ 2^31)
- [ ] `wallet::proving`: wire all three AIRs → transaction proof builder

---

## Session 8 — 2026-12-07

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`ledger/src/note.rs` — `owner_commitment` changed from SHAKE256 to Poseidon2:**
- Previous implementation: `SHAKE256("asterias-q:owner" || spend_key || rho)`, circuit-incompatible
- New implementation: `Poseidon2BabyBear<16>(spend_key_elems || rho_elems).permute_mut()[0..8]` encoded as 8 × u32-LE bytes
- Same `from_u64(u32_le_bytes as u64)` byte→field encoding used by `ledger::tree` and the ownership AIR
- All 6 existing `note` tests still pass; all 4 wallet discovery tests still pass (no value-specific assertions on `owner_commitment`)

**`proofs/src/ownership.rs` — fully implemented:**
- **TRACE_WIDTH = 298 = PERM_COLS** (no direction bit; pure Poseidon2 permutation layout)
- **Public values (16):**
  - `pv[0..8)` = `owner_commitment` (Poseidon2 output)
  - `pv[8..16)` = `rho` (second half of permutation input)
- **Constraints (every row):**
  1. Poseidon2 permutation correctness — 21 rounds, x^7 S-box, 1 register (same helpers as membership)
  2. `inputs[8+j] == pv_rho[j]` for j in 0..8 (rho binding)
  3. `ending_full_rounds[3].post[j] == pv_owner[j]` for j in 0..8 (output binding)
- **No transition constraints** — 2-row trace (minimum power-of-two for FRI); both rows hold the same permutation
- `OwnershipAir::new()` / `Default`, `OwnershipWitness { spend_key, rho }`, `public_values(sk, rho)`
- `public_values()` uses `default_babybear_poseidon2_16().permute_mut()` (same as `ledger::note::owner_commitment`) so the STARK prove/verify test validates cross-method agreement
- `into_trace()` uses `generate_trace_rows_for_perm` with `GenericPoseidon2LinearLayersBabyBear`
- Inline `eval_sbox`, `eval_full_round`, `eval_partial_round` (p3-poseidon2-air pub(crate) workaround, same as membership)
- **4 tests:** `correct_witness_passes`, `wrong_spend_key_fails`, `wrong_rho_fails`, `prove_and_verify_ownership`

**Full workspace:** `cargo +nightly test --workspace` → **77/77 passed, 0 failed**

### Decisions / notes

- `owner_commitment` moving to Poseidon2 is consistent with the SHAKE256 boundary: external on-chain data (note commitment C, nullifiers) stays SHAKE256; internal note fields verifiable in-circuit use Poseidon2
- spend_key is never revealed — it appears only in `inputs[0..8]` of the trace, which is the prover's private witness

### Next session

- [ ] `proofs::conservation`: add u64 range proof (bit decomposition; values currently limited to BabyBear prime ≈ 2^31)
- [ ] `wallet::proving`: wire all three AIRs → transaction proof builder

---

## Session 9 — 2026-12-07

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`proofs/src/conservation.rs` — 31-bit range proof via bit decomposition:**
- TRACE_WIDTH extended from 3 → 34 (3 existing columns + 31 bit columns)
- Added constants `COL_BITS_START = 3`, `NUM_BITS = 31`
- Two new constraint categories per row:
  - `bit[j] ∈ {0, 1}` for j in 0..31 (degree 2, 31 × assert_zero)
  - `value == Σ bit[j] × 2^j` (degree 1, 1 × assert_eq)
- Prevents value-wrap attack: a prover cannot encode value = p−1 with is_input=0 to contribute +1; range proof forces value ∈ [0, 2^31)
- Running-sum overflow note: total absolute accumulator must stay < BabyBear prime; callers enforce a per-tx cap (future work: multi-limb arithmetic)
- `generate_trace` asserts v < 2^31 and fills bit columns from the u64 value
- Added `prove_conservation(input_values, output_values, fee) -> AsteriasProof` helper (non-test)
- 2 new tests: `max_31bit_value_passes`, `tampered_bit_fails_range_check`

**`proofs/src/lib.rs`, `membership.rs`, `ownership.rs` — prove helpers:**
- `proofs::AsteriasProof = p3_uni_stark::Proof<AsteriasConfig>` type alias exported
- `prove_membership(witness, root) -> AsteriasProof` added to `membership.rs`
- `prove_ownership(spend_key, rho) -> (AsteriasProof, [u8; 32])` added to `ownership.rs`

**`wallet/src/proving.rs` — transaction proof builder:**
- `SpendInfo { note, spend_key, merkle_proof }` input type
- `TransactionProof { membership_proofs, ownership_proofs, conservation_proof }` output type
- `prove_transaction(inputs, output_values, fee) -> TransactionProof`
  - Derives direction bits from `merkle_proof.leaf_index`: `dir[l] = (leaf_index >> l) & 1 == 1`
  - Calls `prove_membership` + `prove_ownership` per input, `prove_conservation` once
- 2 tests: `prove_single_input_output`, `prove_two_inputs_two_outputs`
- `wallet/Cargo.toml` now depends on `asterias-proofs`

**Full workspace:** `cargo +nightly test --workspace` → **83/83 passed, 0 failed**

### Decisions / notes

- 31-bit range proof (not full u64): BabyBear prime ≈ 2^31 means the natural bit-decomposition yields [0, 2^31). Full u64 requires either multi-limb arithmetic or a range-check lookup table. This eliminates the field-wrap attack while keeping constraint degree ≤ 2.
- `prove_transaction` panics on invalid witness (prover bug); no `Result` return type (acceptable for internal wallet code)
- Direction bit convention: `dir = (leaf_index >> level) & 1 == 1` matches `ledger::tree::MerkleProof::root()` which uses `i % 2 == 1` for right-child

### Next session

- [x] `proofs::conservation`: full u64 range proof (session 10)
- [x] Serialization: encode `TransactionProof` into `Transaction.proof: Vec<u8>` (session 10)
- [x] Proof verification: `verify_transaction(tx, proof_bundle)` (session 10)

---

## Session 10 — 2026-12-07

**Spec version at session start:** v0.2
**Spec version at session end:** v0.2

### What we did

**`proofs`: verify helpers for all three AIRs:**
- `verify_membership(proof, leaf, root, depth) -> Result<(), VerificationError>` in `membership.rs`
- `verify_ownership(proof, spend_key, rho) -> Result<(), VerificationError>` in `ownership.rs`
- `verify_conservation(proof, fee) -> Result<(), VerificationError>` in `conservation.rs`
- `proofs/src/lib.rs`: `pub type VerificationError = p3_uni_stark::VerificationError<p3_uni_stark::PcsError<AsteriasConfig>>` — concrete alias resolving the generic PCS error parameter

**`wallet/src/proving.rs` — `verify_transaction` and serialization:**
- `TransactionVerifyError { MembershipCount, OwnershipCount, Membership{index}, Ownership{index}, Conservation }` via thiserror
- `verify_transaction(inputs, fee, bundle) -> Result<(), TransactionVerifyError>` — per-input membership + ownership, then conservation
- `SpendInfo` gains `nullifier_key: [u8; 32]` (required for nullifier derivation in `build_transaction`)
- `SpendInfo` derives `Clone`
- `TransactionProof` derives `Serialize` / `Deserialize`; `.encode() -> Vec<u8>` and `.decode(&[u8]) -> Result<_, ProofDecodeError>` methods added
- `build_transaction(inputs, output_commitments, encrypted_notes, bundle, fee) -> Transaction` — derives nullifiers via `crypto::nullifier::derive`, encodes proof bundle into `Transaction.proof`
- `encode_decode_roundtrip` test: prove → encode → postcard bytes → decode → verify

**`proofs/src/conservation.rs` — full u64 range proof (4-limb 16-bit):**
- TRACE_WIDTH: 34 → 76 (4 value limbs v0..v3, is_input, 4 running sums rs0..rs3, 3 carry witnesses carry0..carry2, 64 bit cols)
- Each u64 split into four 16-bit limbs; running sums accumulated per-limb
- Last-row carry check: `rs0 = fee_lo + carry0×2^16`, `rs1+carry0 = fee_mid1+carry1×2^16`, `rs2+carry1 = fee_mid2+carry2×2^16`, `rs3+carry2 = fee_hi`
- Carry soundness: for N ≤ MAX_NOTES=2048, each `|rs_limb| ≤ 2^27 ≪ BabyBear prime 2^31`; no carry range-check columns needed
- PV expands to 4 BabyBear elements (16-bit limbs of fee); `prove_conservation` / `verify_conservation` signatures unchanged
- 9 tests: covers u64::MAX, cross-limb carry (0xFFFF_0000_FFFF_0001), large multi-limb fees

**`wallet/src/disclosure.rs` — fully implemented:**
- `NoteDisclosure { note, commitment }` struct
- `disclose_note(note) -> NoteDisclosure` — computes commitment locally
- `verify_disclosure(d) -> bool` — checks note ↔ commitment consistency; caller cross-references on-chain
- 4 tests: correct_disclosure_passes, tampered_value_fails, tampered_commitment_fails, deterministic

**Proof serialization infrastructure:**
- `serde` + `postcard` added to workspace Cargo.toml and proofs/wallet Cargo.tomls
- `encode_proof(proof) -> Vec<u8>` and `decode_proof(bytes) -> Result<AsteriasProof, postcard::Error>` in `proofs/src/lib.rs`
- Uses postcard (compact, deterministic binary; same format as p3-uni-stark's own tests)

**`tests/src/lib.rs` — end-to-end integration tests:**
- `single_input_single_output_lifecycle`: MasterSeed derivation → note creation → Merkle insertion → prove → build_transaction → validate_structure → decode+verify proof → apply to LedgerState → double-spend rejected
- `two_input_two_output_lifecycle`: two wallets, two inputs, two outputs, 50-fee; full multi-note prove/verify/apply cycle

**Full workspace:** `cargo test --workspace` → **98/98 passed, 0 failed**

### Decisions / notes

- Carry soundness argument for conservation range proof: for N ≤ 2048 notes with 16-bit limbs, `|rs_limb| ≤ N × 2^16 = 2^27`. BabyBear prime ≈ 2^31. So `2^27 < p/2`, meaning the BabyBear elements faithfully represent the integer sums, and the field-arithmetic carry equations are equivalent to the integer equations. No carry range-check is needed for N ≤ 2048.
- `verify_transaction` is a wallet-side self-check: `rho` appears as a public value in the ownership proof, so ledger nodes can't verify ownership without decrypting the note. Ledger nodes verify membership and conservation only.
- `build_transaction` accepts `inputs: &[SpendInfo]` with `nullifier_key` — the full spend authority for a note. The nullifier is `SHAKE256("asterias-q:nullifier" || nk || C)` consistent with `crypto::nullifier::derive`.
- Proof encoding uses postcard: compact, deterministic binary, no schema needed. A `Transaction.proof` field contains one `TransactionProof` per transaction.

### Next session

- [ ] `wallet::recovery`: blocked on network layer (needs block scanning interface)
- [ ] Benchmarks: fill in `benchmarks/benches/crypto.rs` with real measurements
- [ ] Session log: nothing remaining for milestone 1 proof layer

---

## Session 11 — 2026-12-08

### Work completed

**`wallet/src/recovery.rs` — fully implemented:**
- `OwnedNote { note, commitment, leaf_index, nullifier, spent }` — recovered note with chain context
- `WalletState { notes }` with `spendable()` iterator and `balance()` helper
- `recover_wallet(dk, ek, nullifier_key, txns) -> WalletState` — scans transactions in chain order:
  - Calls `scan_transaction` on each tx to find received notes
  - Tracks all revealed nullifiers from `tx.nullifiers`
  - Assigns leaf indices via running counter matching `LedgerState::apply` insertion order
  - After scan: marks notes as spent where nullifier appears on-chain
- 5 tests: recovers_single_unspent_note, marks_spent_note_correctly, multiple_notes_across_transactions, leaf_indices_with_multi_output_transactions, foreign_transactions_ignored

**`node/src/main.rs` — local demo CLI:**
- Full 7-step milestone-1 shielded payment flow:
  1. Generate Alice and Bob wallets from master seeds
  2. Genesis coinbase: encrypt note for Alice, build tx with sentinel nullifier
  3. Apply genesis to `LedgerState`
  4. Alice proves shielded transfer to Bob (900 tokens, fee 100) — three real STARK proofs
  5. Apply Alice's spend transaction
  6. Bob scans chain via `recover_wallet`, recovers 900-token note at leaf index 1; Alice's note marked spent
  7. Double-spend rejection: re-applying Alice's tx returns `ApplyError::DoubleSpend`
- Proof bundle size: 318 013 bytes (3 proofs: membership + ownership + conservation)
- `cargo run -p asterias-node` completes successfully, all assertions pass
- Added `asterias-proofs` to `node/Cargo.toml`

**`benchmarks/benches/crypto.rs` — fixed two API mismatches:**
- `aead::encrypt` returns `Result<Vec<u8>, _>` — added `.unwrap()` and fixed arg order `(key, nonce, plaintext, aad)`
- `encrypt_for_recipient` takes 3 args — added `aad` argument
- All 12 crypto benchmarks smoke-test passing; all 10 proof benchmarks smoke-test passing

**Full workspace:** `cargo test --workspace` → **103/103 passed, 0 failed**

### Decisions / notes

- `recover_wallet` accepts `impl Iterator<Item = &Transaction>` — no network layer required. The network layer will later wrap this by streaming blocks; the wallet logic is already network-agnostic.
- Genesis coinbase uses sentinel nullifier `[0u8; 32]` with empty proof. This is a known simplification for the demo; a real genesis block would have a protocol-defined issuance mechanism.
- Leaf index tracking in recovery matches `LedgerState::apply` exactly: each output commitment in a transaction occupies consecutive leaves in insertion order.

### Next session

- [ ] Milestone 2: local blockchain with issuance, block structure, reorgs
- [ ] `consensus/` and `network/` crates: block struct, chain, fork-choice
- [ ] Property tests for ledger: replay, reorg, canonical vectors

---

## Session 12 — 2026-12-08

### Work completed

**`consensus/` crate — fully implemented:**
- `block.rs`: `BlockHeader { version, height, prev_hash, tx_root, timestamp, nonce }`, `Block { header, transactions }`, `block_hash`/`tx_hash`/`compute_tx_root` (all SHAKE256), `genesis_block(timestamp)`
- `chain.rs`: `Chain { blocks, state }` with `apply_block` (pre-validates entire block before mutating — atomic commit without Clone), `from_blocks` (genesis replay for reorg), `height()`, `tip_hash()`, `ledger()`
- `fork_choice.rs`: `select_chain(&[Chain])` — longest-chain wins, deterministic tiebreak on tip hash
- `emission.rs`: `block_reward(height)` — 50 tokens, halvings every 210_000 blocks, zero after 64 halvings; total supply ≈ 21M tokens
- `pow.rs`: `check_pow(hash, difficulty)` — leading zero bits; `mine(header, difficulty)` nonce search; difficulty=0 for tests
- 29 unit tests

**`network/` crate — fully implemented:**
- `message.rs`: `PeerId([u8;32])`, `Message` enum (BlockAnnounce/Request/Response, TxAnnounce/Request/Response, StatusUpdate)
- `peer.rs`: `PeerStore` — tracks connected peers by tip height; `best_peer()`, `update_tip()`
- `propagation.rs`: `Node { id, chain, peers, mempool, orphans }` — `mine_block(ts)`, `handle(sender, msg) -> Vec<(PeerId, Message)>` (announce → request → response flow), `submit_tx`
- `sync.rs`: `sync_from(behind, ahead)` — sequential block download filling a height gap
- 12 unit tests

**Integration tests — `network_propagation` module:**
- `block_propagates_via_messages`: announce → request → response delivers block to peer
- `sync_three_blocks`: sequential sync fills 3-block gap
- `diverge_then_sync`: two nodes diverge, behind node adopts longer chain via `Chain::from_blocks`
- `duplicate_block_ignored`: same block delivered twice doesn't corrupt height

**Chain reorg integration tests (also added this session):**
- `fork_choice_selects_longer_chain`, `replay_produces_identical_state`
- `reorg_replaces_state_with_winning_fork`: fork A's nullifiers absent from canonical chain
- `double_spend_across_blocks_rejected`

**Full workspace:** `cargo test --workspace` → **148/148 passed, 0 failed**
(29 consensus + 23 crypto + 34 ledger + 12 network + 21 proofs + 17 wallet + 10 integration)

### Decisions / notes

- `Chain::apply_block` pre-validates all transactions before mutating state. `LedgerState` doesn't implement Clone; instead we walk all transactions checking nullifiers against the current state, then apply for real only after all checks pass. This keeps the chain in a consistent state on any error.
- `pow::mine` with difficulty=0 is instantaneous (nonce=0 always passes). For tests this means block construction is cheap. Real PoW (RandomX) is a later milestone.
- `sync_from` does sequential block fetch by index — works because `Chain::blocks()` is an ordered slice. A real implementation would pipeline requests across peers.
- `Node::orphans` stores blocks received before their parent; not yet resolved (tracked for future work).

### Next session

- [ ] Canonical test vectors: deterministic SHAKE256 commitment vectors checked against fixed expected bytes
- [ ] CLI: integrate PoW mining into `cargo run -p asterias-node` multi-node demo
- [ ] Recursive aggregation / proof aggregation experiment (Milestone 3 research)

---

## Session 13 — 2026-12-08

### Work completed

**`tests/src/vectors.rs` — 8 canonical test vectors:**
- Hard-coded expected bytes computed from reference implementation on 2026-12-08 (darwin 24.6.0)
- `vec_spend_key`, `vec_nullifier_key`, `vec_viewing_key`, `vec_kem_seed` — MasterSeed([0x42;32])
- `vec_note_commitment_shake256` — `commit(DOMAIN_NOTE, [0xAB;105])`
- `vec_nullifier` — `derive([0x11;32], [0x22;64])`
- `vec_genesis_block_hash` — `genesis_block(0)`, hash = `1f53a7f6…`
- `vec_note_commitment_full` — `Note::new(1_000, owner_commitment([0xAA;32],[0xBB;32]), [0xBB;32], [0xCC;32])`
- `hex` crate (v0.4.3) added to workspace deps

**`node/src/main.rs` — two-node network demo:**
- `demo_two_node_network()`: Miner + Observer nodes connected via peer store
- Miner mines 3 blocks with PoW difficulty=8 (first byte = 0x00): nonces 426, 93, 164
- Propagated via announce → request → response message exchange
- Convergence assertion: both nodes end at height 3, same tip hash
- `asterias-network` added to `node/Cargo.toml`

**Full workspace:** `cargo test --workspace` → **156/156 passed, 0 failed**
(29 consensus + 23 crypto + 34 ledger + 12 network + 21 proofs + 17 wallet + 18 integration)

### Next session

- [ ] Milestone 3: recursive proof aggregation research / experiment
- [ ] Property tests: randomised chain construction with proptest
- [ ] Difficulty adjustment algorithm

---
