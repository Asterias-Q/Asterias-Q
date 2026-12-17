# Asterias-Q — Post-Quantum Privacy Cryptocurrency

**Status:** Research and engineering specification, v0.2. Not a production protocol or audited implementation.
**Updated:** 2026-12-04

## 1. Mission

Build an independent, permissionless Layer 1 privacy cryptocurrency that aims to surpass Monero in long-term cryptographic security, effective privacy, scalability, and programmable settlement. Asterias.AI may be its first application, but the currency must not depend on a centralized operator or proprietary service.

Design as though elliptic-curve discrete logarithms are already broken. Mandatory shielded transfers from genesis; no transparent fallback, trusted setup, privileged administrator, or centralized sequencer. Never claim superiority until independently validated against comparable workloads and threat models.

## 2. Threat model and security requirements

- Classical and quantum adversaries, including harvest-now/decrypt-later attacks on historical transactions.
- Malicious senders, recipients, miners, aggregators, wallet servers and network peers.
- Counterfeit issuance, double spends, proof forgery, replay, malformed ciphertexts, consensus divergence, censorship and denial of service.
- Timing, fee, transaction shape, IP address and wallet synchronization metadata leakage. Ledger privacy is not equivalent to network anonymity.
- Target at least 128-bit concrete post-quantum security for each essential primitive and composed protocol; document quantum query, memory and multi-target assumptions explicitly.
- No dependence on ECC for ownership, transaction validity or recipient confidentiality. Audit transitive dependencies and recursive proof layers too.
- Cryptographic agility with versioned primitives, public upgrade procedures and downgrade prevention. Upgrades cannot restore previously exposed historical confidentiality.

## 3. Architecture

Use a shielded note-based UTXO ledger with a global Merkle commitment tree, deterministic secret-derived nullifiers and transparent zero-knowledge validity proofs. Full-pool membership replaces decoy-based rings. Effective anonymity must be measured, not inferred from the theoretical tree size.

| Component | Candidate design |
|---|---|
| Ownership | Hash-based secret knowledge inside ZK proof |
| Note commitments | Domain-separated salted hash commitments |
| Nullifiers | Secret-keyed PRF bound to unique note identity |
| Recipient encryption | ML-KEM-1024 key encapsulation → shared secret → AES-256-GCM AEAD; ciphertext bound to note commitment and recipient public key to prevent malleability; investigate dual-KEM combiner (e.g., ML-KEM + HQC) for independent-assumption PQ hybrid |
| Symmetric encryption | AES-256-GCM candidate, with rigorously specified nonce management |
| Hashing | SHAKE256 reference candidate; benchmark proof-friendly alternatives |
| External signatures | SLH-DSA-SHAKE-256s candidate where needed |
| Proofs | Transparent, zero-knowledge FRI/STARK-family system |
| Scaling | Recursive proof aggregation and authenticated state synchronization |
| Consensus | CPU-oriented proof of work; RandomX candidate, not a committed selection |
| Contracts | Restricted private state transitions, added after payment layer validation |

### Key derivation hierarchy

All keys derive from a 32-byte master seed via domain-separated SHAKE256. This is a candidate structure; derivation paths, encoding and sub-key sizes are not finalized.

| Key | Derivation (candidate) | Purpose |
|---|---|---|
| `spend_key` (sk) | SHAKE256(seed \|\| "asterias-q:spend") | Authorizes spending inside ZK proof; never transmitted |
| `nullifier_key` (nk) | SHAKE256(seed \|\| "asterias-q:nullifier") | Derives nullifiers; separable from spend authority |
| `viewing_key` (vk) | SHAKE256(seed \|\| "asterias-q:viewing") | Scans for incoming notes without spend capability |
| `kem_seed` (ks) | SHAKE256(seed \|\| "asterias-q:kem") | Deterministically generates ML-KEM-1024 keypair for note receipt |

Separation of `nullifier_key` from `spend_key` enables node-assisted nullifier derivation without full spend authority. `viewing_key` grants incoming-only visibility by default; specify whether outgoing visibility requires a separate sub-key. Define HD path for multi-account wallets, address format, and BIP-39-compatible seed backup. `kem_seed` must be re-randomized per address if address reuse is to be discouraged.

Do not assume a standardized primitive automatically provides the desired concrete security level for every use. Assess hash output lengths, collision resistance under quantum algorithms, entropy, proof soundness, Fiat–Shamir in the quantum random oracle model, recursion composition and implementation side channels. A 512-bit commitment digest and 256-bit spend secrets are initial candidates, not finalized parameters. Any PQ hybrid must use a reviewed robust combiner and genuinely independent assumptions; do not invent a second cryptosystem.

## 4. Shielded transaction model

Conceptual note fields (not a wire specification):

```text
Note = { value, owner_commitment, rho, randomness, version }
C    = H(domain || canonical_encode(Note))
N    = PRF(nullifier_key, unique_note_identity)

// rho:                  freshly sampled 256-bit random value at note creation time
// owner_commitment:     H("asterias-q:owner" || spend_key || rho)
//                       binds ownership to a specific note without revealing spend_key
// unique_note_identity: C  (the commitment uniquely identifies each note by construction,
//                       since rho is random and all fields are domain-separated)
// value:                unsigned 64-bit integer; unit is the base coin denomination
```

The proof must bind the ownership and nullifier keys to the committed note so the same note cannot produce multiple valid nullifiers. Specify uniqueness, domain separation, canonical serialization, range checks and collision handling. Prove that:

1. Every input commitment belongs to an accepted historical tree root.
2. The spender controls the corresponding ownership secret.
3. Each public nullifier is correctly and uniquely derived.
4. Every amount is within range and input values equal output values plus fees, without field wraparound or overflow.
5. Outputs are correctly formed and the proof is bound to the entire canonical transaction, including chain ID, protocol version, ciphertexts, fee and relevant public inputs.
6. Any private contract condition is satisfied (future phase).

**Balance arithmetic field:** Conservation (input values = output values + fee) is enforced over the non-negative integers, not a finite field. Range proofs must constrain each note value to [0, 2^64) and the total supply to the agreed emission schedule. The choice of STARK prime field affects circuit encoding of these integer constraints; document the encoding and confirm no wraparound is possible at the chosen field size before finalizing circuit parameters.

Public transaction data: accepted root, nullifiers, output commitments, encrypted recipient note payloads, proof, fee and version. Consensus rejects repeated nullifiers within or across transactions and validates state transitions atomically. Specify reorg handling and root retention. Ensure recipient wallets can detect, decrypt and validate notes, recover from backup and authenticate payment details. Evaluate ciphertext scanning costs and whether discovery metadata creates address-linkage risks.

Coinbase issuance must be separately constrained by consensus. No hidden inflation path may bypass conservation. Evaluate issuance auditing without exposing private balances.

## 5. Efficiency requirements and benchmark gates

All numbers below are aspirational targets, not measured performance. Compare against current Monero releases and research using equivalent security levels, transaction shapes, hardware, and workloads.

| Metric | Initial target | Stretch target |
|---|---|---|
| Individual proof size | 50–100 KB | 10–50 KB |
| Local proof generation | <=5 seconds on consumer desktop | 1–5 seconds on mobile |
| Individual verification | <=50 ms | <=20 ms |
| Sustained throughput | 10 TPS | 100+ TPS with aggregation |
| Block interval | 60 seconds candidate | 30 seconds if validated |
| Aggregate proof | 100 KB illustrative target | Optimize after measurements |
| Trusted setup | None | None |

**Benchmark hardware baseline:** Local proof generation targets assume a modern x86-64 desktop (8-core, 2024 vintage, no GPU acceleration). Mobile targets assume a mid-range ARMv8 device (2023 vintage, 4 cores, 4 GB RAM). Report all benchmarks with hardware specification, OS, Rust toolchain version and compilation flags. GPU-accelerated proving may be explored separately but is not required for the initial prototype.

A secure 150 KB prototype is preferable to a smaller proof with weaker assumptions. Define security before optimization. Benchmark complete transaction size separately from proof size. Report p50/p95 timings, peak RAM, CPU, power, wallet scanning, initial sync, propagation, aggregate proving latency and resource requirements on low-end devices. Include malformed-proof DoS tests.

### Storage model (decimal units, 365 days)

At 50 KB per proof and one transaction every five seconds (0.2 TPS), raw proof growth is 864 MB/day or 315.36 GB/year; at 10 TPS it is 15.768 TB/year. With an illustrative additional 5 KB per transaction, 10 TPS generates 17.3448 TB/year unaggregated. If 600 transactions per 60-second block can be replaced by a single 100 KB aggregate proof, annual proof data becomes 52.56 GB and remaining transaction data 1.5768 TB, totaling 1.62936 TB/year (~90.6% reduction). This excludes other overhead and assumes sustained throughput, actual aggregation feasibility, and no need to retain individual proofs permanently.

Aggregation must bind ordered transactions and their public data to the verified state transition, preserve data availability, permit independent verification, and not require exposing private witnesses to aggregators. Measure transient mempool bandwidth and prover costs separately. Specify archival versus pruned node responsibilities and wallet recovery guarantees. Reject architectures that make ordinary independent validation impractical.

## 6. Consensus and monetary policy

Provisional assumptions: permissionless CPU-oriented PoW, no premine or founder allocation, declining initial emission toward 18.4 million coins plus perpetual tail emission. Earlier concept used 0.6 coins per 120-second block (157,680 coins/year); if the interval becomes 60 seconds, use 0.3 coins per block to preserve that annual tail rate, subject to economic review. Specify exact emission function, difficulty adjustment, fork choice, timestamp rules, reorg limits/assumptions, block weight, fees and mining incentives. Evaluate mining centralization, botnets, quantum mining advantage and propagation at target load. No claim that RandomX is inherently quantum-proof.

### Emission schedule

The curve shape is not finalized. Two candidate approaches:

- **Smooth exponential decay:** emission decays continuously, asymptotically approaching tail emission. Avoids block-reward cliffs that create miner-incentive discontinuities; requires a closed-form supply formula easy to verify on-chain.
- **Step halvings:** emission halves at fixed block intervals. Simpler to specify but creates reward cliffs and complicates fee-market modeling around halving events.

Tail emission begins when the schedule reaches the perpetual rate of 0.3 coins per 60-second block. Specify the exact block height or cumulative-supply threshold at which the tail begins, whether the transition is a step or smooth, and the formula for computing emission at any block height from genesis. Confirm that total pre-tail issuance plus infinite tail geometric series sums to the intended total supply ceiling. The emission formula must be consensus-critical and encoded in the chain rather than in tooling.

## 7. Network and wallet privacy

Design separately from ledger proofs: transaction relay privacy, encrypted peer connections, resistance to eclipse and Sybil attacks, wallet synchronization without revealing owned outputs, uniform transaction formats where practical, secure randomness, local proof generation and optional selective disclosure. Evaluate privacy versus bandwidth, latency and denial-of-service tradeoffs. Do not promise absolute anonymity.

## 8. Private programmable settlement (phase 2)

After simple payments are validated, implement narrowly scoped private multisignature, timelocks, refunds, oracle-authorized settlements and atomic swaps. Asterias.AI prediction-market escrow should not give an oracle unilateral custody. Specify dispute and timeout behavior, oracle trust, censorship and public metadata leakage. Avoid a general-purpose VM until security and performance justify it. No contract may bypass monetary conservation.

**Scope boundary:** The `contracts/` directory in the repository is reserved but intentionally empty through milestones 1–3. No contract logic, escrow, or oracle code should be written until the payment layer has passed independent audit. Agents must not silently add contract functionality to payment-layer modules.

## 9. Engineering repository

```text
asterias-q/
  spec/         # threat model, protocol, consensus, wire formats, decisions
  crypto/       # commitments, PRFs, KEM, AEAD, key derivation
  proofs/       # membership, ownership, conservation, recursion
  ledger/       # notes, tree, nullifiers, transactions, state
  consensus/    # PoW, difficulty, emission, fork choice
  network/      # transport, propagation, sync
  wallet/       # discovery, recovery, proving, selective disclosure
  contracts/    # later: escrow, multisig, oracle, timelock
  node/         # runnable node and RPC
  tests/        # vectors, properties, fuzzing, adversarial cases
  benchmarks/   # reproducible workloads and raw measurements
```

Rust is the preferred implementation language. Use audited libraries where available, pin dependencies and toolchains, document licenses and generate reproducible builds. Do not hand-roll standardized cryptographic primitives. Keep a reference implementation distinct from optimized code if necessary.

## 10. Agent work orders

Agents should work in parallel on separate modules or research branches, with shared protocol decisions reviewed before implementation. Do not silently change cryptographic parameters, security targets or public interfaces.

| Agent | Deliverable | Acceptance gate |
|---|---|---|
| Cryptography / research | Compare transparent PQ proof systems, hashes, KEMs, concrete security and current Monero architecture | Primary-source citations, explicit assumptions, parameter rationale and open questions |
| Proof engineering | Minimal shielded transfer circuit and recursive aggregation experiment | Valid transfers pass; forged ownership, invalid balances and incorrect nullifiers fail; reproducible benchmarks |
| Ledger | Deterministic tree, nullifier database, transaction encoding and state transition | Property tests, replay/double-spend rejection, reorg tests, canonical vectors |
| Wallet | PQ note encryption, scanning, key derivation and recovery | Sender/recipient interoperability, malformed ciphertext rejection, recovery tests, privacy analysis |
| Consensus / networking | Local and multi-node testnet design | Deterministic consensus, fork and adversarial propagation tests, resource measurements |
| Security reviewer | Independent review of all modules and threat model | Findings ranked by severity; no unresolved critical/high findings before public launch |
| Integration / performance | Reproducible CLI demo, CI and comparative benchmark suite | Clean build, documented commands, raw results and clear pass/fail report |

### First milestone: executable shielded payment prototype

Deliver a Rust workspace and local CLI demonstrating note creation, encrypted recipient delivery, spending via a real zero-knowledge proof, recipient recovery, verification, and double-spend rejection. Use synthetic test funds only. Include deterministic test vectors, negative tests for altered ciphertext/public inputs, wrong ownership, inflated output, duplicated nullifiers and arithmetic overflow. If a real proof backend is unavailable, label the scaffold explicitly and do not substitute a mock proof while claiming security. No mainnet, real funds, or public security claims at this stage.

### Subsequent milestones

1. Real proof backend and reproducible security/performance baseline.
2. Local blockchain and multi-node devnet with issuance, reorgs and networking.
3. Recursive aggregation, state sync, pruning and data availability experiments.
4. Public testnet, mobile wallet and independent audits.
5. Private escrow experiments and additional review.
6. Mainnet only after explicit launch review, documented security assumptions and independent audits.

## 11. Research starting points (verify current status and licenses)

- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 205 (SLH-DSA): https://csrc.nist.gov/pubs/fips/205/final
- Plonky3: https://github.com/Plonky3/Plonky3
- RandomX: https://github.com/tevador/RandomX
- Open Quantum Safe: https://github.com/open-quantum-safe/liboqs
- Monero research and source: https://github.com/monero-project/monero
- Investigate TzEL, Qnero, FCMP++, Jamtis and LaBRADOR using current primary publications and code. Do not treat previously discussed proof-size figures as directly comparable or validated benchmarks.

## 12. Instructions for every agent

Read this document first. State your assigned scope, dependencies, design assumptions and acceptance criteria. Produce concrete code, tests or research evidence rather than unsupported promises. Record decisions and unresolved issues in `spec/`. Report exact commands, files changed, test outcomes, benchmark hardware and limitations. Distinguish targets from measured results. Do not introduce trusted setup, ECC dependencies or centralized custody without flagging a conflict with requirements. Escalate security uncertainty rather than weakening checks to achieve performance targets.

**Success criterion:** a demonstrably secure, efficient, independently verifiable, mandatory-private post-quantum settlement protocol. Superiority to Monero is a research hypothesis to establish, not an assumed fact.
