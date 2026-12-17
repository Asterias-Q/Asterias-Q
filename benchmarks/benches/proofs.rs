// STARK proof benchmarks.
//
// Each benchmark measures wall time for a single Plonky3 proof generation
// or verification over the Asterias-Q BabyBear STARK config.
//
// Run with:
//   cargo bench -p asterias-benchmarks --bench proofs
//
// Note: these are single-threaded debug builds by default.  For representative
// numbers compile in release mode:
//   cargo bench -p asterias-benchmarks --bench proofs --profile release
//
// Hardware baseline: spec §5 (8-core x86-64 / mid-range ARMv8).

use criterion::{Criterion, criterion_group, criterion_main};

use asterias_ledger::{note, note::Note, tree::MerkleTree};
use asterias_proofs::{
    conservation::{prove_conservation, verify_conservation},
    membership::{prove_membership, verify_membership, MembershipWitness},
    ownership::{prove_ownership, verify_ownership},
};
use asterias_wallet::proving::{SpendInfo, prove_transaction, verify_transaction};

// ── shared fixtures ───────────────────────────────────────────────────────────

fn sample_note() -> (Note, [u8; 32], [u8; 32]) {
    let sk  = [0x11u8; 32];
    let rho = [0x22u8; 32];
    let oc  = note::owner_commitment(&sk, &rho);
    (Note::new(1_000, oc, rho, [0x33u8; 32]), sk, rho)
}

fn sample_tree_and_witness() -> (MembershipWitness, [u8; 32]) {
    let (note, _, _) = sample_note();
    let mut tree = MerkleTree::new();
    let idx = tree.insert(&note.commitment().0);
    let mp  = tree.prove(idx).unwrap();
    let root = mp.root();
    let dirs: Vec<bool> = (0..mp.siblings.len()).map(|l| (mp.leaf_index >> l) & 1 == 1).collect();
    let w = MembershipWitness { leaf: mp.leaf, siblings: mp.siblings, dirs };
    (w, root)
}

// ── individual AIR benchmarks ─────────────────────────────────────────────────

fn bench_prove_membership(c: &mut Criterion) {
    c.bench_function("prove_membership (depth 32)", |b| {
        b.iter(|| {
            let (w, root) = sample_tree_and_witness();
            prove_membership(w, &root)
        });
    });
}

fn bench_verify_membership(c: &mut Criterion) {
    let (w, root) = sample_tree_and_witness();
    let depth = w.siblings.len();
    let leaf  = w.leaf;
    let proof = prove_membership(w, &root);
    c.bench_function("verify_membership (depth 32)", |b| {
        b.iter(|| verify_membership(&proof, &leaf, &root, depth).unwrap());
    });
}

fn bench_prove_ownership(c: &mut Criterion) {
    let sk  = [0x11u8; 32];
    let rho = [0x22u8; 32];
    c.bench_function("prove_ownership", |b| {
        b.iter(|| prove_ownership(&sk, &rho));
    });
}

fn bench_verify_ownership(c: &mut Criterion) {
    let sk    = [0x11u8; 32];
    let rho   = [0x22u8; 32];
    let (proof, _) = prove_ownership(&sk, &rho);
    c.bench_function("verify_ownership", |b| {
        b.iter(|| verify_ownership(&proof, &sk, &rho).unwrap());
    });
}

fn bench_prove_conservation(c: &mut Criterion) {
    c.bench_function("prove_conservation (2 inputs, 2 outputs)", |b| {
        b.iter(|| prove_conservation(&[600, 400], &[500, 450], 50));
    });
}

fn bench_verify_conservation(c: &mut Criterion) {
    let proof = prove_conservation(&[600, 400], &[500, 450], 50);
    c.bench_function("verify_conservation (2 inputs, 2 outputs)", |b| {
        b.iter(|| verify_conservation(&proof, 50).unwrap());
    });
}

// ── end-to-end transaction benchmarks ────────────────────────────────────────

fn bench_prove_transaction(c: &mut Criterion) {
    let (note, sk, rho) = sample_note();
    let _ = rho;
    let nk = [0xFFu8; 32];
    let mut tree = MerkleTree::new();
    let idx = tree.insert(&note.commitment().0);
    let mp  = tree.prove(idx).unwrap();
    let inputs = vec![SpendInfo { note, spend_key: sk, nullifier_key: nk, merkle_proof: mp }];

    c.bench_function("prove_transaction (1 input, 1 output)", |b| {
        b.iter(|| prove_transaction(&inputs, &[999], 1));
    });
}

fn bench_verify_transaction(c: &mut Criterion) {
    let (note, sk, _rho) = sample_note();
    let nk = [0xFFu8; 32];
    let mut tree = MerkleTree::new();
    let idx = tree.insert(&note.commitment().0);
    let mp  = tree.prove(idx).unwrap();
    let inputs = vec![SpendInfo { note, spend_key: sk, nullifier_key: nk, merkle_proof: mp }];

    let bundle = prove_transaction(&inputs, &[999], 1);

    c.bench_function("verify_transaction (1 input, 1 output)", |b| {
        b.iter(|| verify_transaction(&inputs, 1, &bundle).unwrap());
    });
}

fn bench_encode_decode_proof(c: &mut Criterion) {
    let (note, sk, _rho) = sample_note();
    let nk = [0xFFu8; 32];
    let mut tree = MerkleTree::new();
    let idx = tree.insert(&note.commitment().0);
    let mp  = tree.prove(idx).unwrap();
    let inputs = vec![SpendInfo { note, spend_key: sk, nullifier_key: nk, merkle_proof: mp }];
    let bundle = prove_transaction(&inputs, &[999], 1);
    let bytes  = bundle.encode();

    c.bench_function("TransactionProof::encode (3 proofs)", |b| {
        b.iter(|| {
            let b2 = prove_transaction(&inputs, &[999], 1);
            b2.encode()
        });
    });
    c.bench_function("TransactionProof::decode (3 proofs)", |b| {
        b.iter(|| asterias_wallet::proving::TransactionProof::decode(&bytes).unwrap());
    });

}

criterion_group!(
    benches,
    bench_prove_membership,
    bench_verify_membership,
    bench_prove_ownership,
    bench_verify_ownership,
    bench_prove_conservation,
    bench_verify_conservation,
    bench_prove_transaction,
    bench_verify_transaction,
    bench_encode_decode_proof,
);
criterion_main!(benches);
