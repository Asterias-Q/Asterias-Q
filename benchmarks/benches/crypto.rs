use criterion::{Criterion, criterion_group, criterion_main};

use asterias_crypto::{
    aead::{self, AeadKey},
    commitment::{self, DOMAIN_NOTE},
    encrypt,
    kem,
    keys::MasterSeed,
    nullifier,
};

fn bench_commitment(c: &mut Criterion) {
    // Approximate a note's canonical encoding: 1 + 8 + 32 + 32 + 32 = 105 bytes.
    let data = [0xABu8; 105];
    c.bench_function("SHAKE256 note commitment (105 bytes)", |b| {
        b.iter(|| commitment::commit(DOMAIN_NOTE, &data));
    });
}

fn bench_key_derivation(c: &mut Criterion) {
    let seed = MasterSeed::from_bytes([0x42u8; 32]);
    c.bench_function("spend_key derivation (SHAKE256)", |b| {
        b.iter(|| seed.spend_key());
    });
    c.bench_function("nullifier_key derivation (SHAKE256)", |b| {
        b.iter(|| seed.nullifier_key());
    });
    c.bench_function("viewing_key derivation (SHAKE256)", |b| {
        b.iter(|| seed.viewing_key());
    });
    c.bench_function("kem_seed derivation (SHAKE256)", |b| {
        b.iter(|| seed.kem_seed());
    });
}

fn bench_nullifier(c: &mut Criterion) {
    let nk   = [0x11u8; 32];
    let leaf = [0x22u8; 32]; // leaf_hash (Poseidon2 of commitment halves)
    c.bench_function("nullifier derivation (Poseidon2)", |b| {
        b.iter(|| nullifier::derive(&nk, &leaf));
    });
}

fn bench_kem(c: &mut Criterion) {
    let kem_seed = [0x33u8; 32];
    let (dk, ek) = kem::generate_keypair(&kem_seed);

    c.bench_function("ML-KEM-1024 keygen (from seed)", |b| {
        b.iter(|| kem::generate_keypair(&kem_seed));
    });

    c.bench_function("ML-KEM-1024 encapsulate", |b| {
        b.iter(|| kem::encapsulate(&ek));
    });

    let (ct, _) = kem::encapsulate(&ek);
    c.bench_function("ML-KEM-1024 decapsulate", |b| {
        b.iter(|| kem::decapsulate(&dk, &ct));
    });
}

fn bench_aead(c: &mut Criterion) {
    let key   = AeadKey([0x44u8; 32]);
    let nonce = [0x55u8; 12];
    let aad   = b"asterias-q:note:v0";
    let msg   = [0x66u8; 105]; // note-sized plaintext

    let ciphertext = aead::encrypt(&key, &nonce, &msg, aad).unwrap();

    c.bench_function("AES-256-GCM encrypt (105-byte note)", |b| {
        b.iter(|| aead::encrypt(&key, &nonce, &msg, aad).unwrap());
    });
    c.bench_function("AES-256-GCM decrypt (105-byte note)", |b| {
        b.iter(|| aead::decrypt(&key, &nonce, &ciphertext, aad).unwrap());
    });
}

fn bench_encrypt_for_recipient(c: &mut Criterion) {
    let kem_seed = [0x77u8; 32];
    let (_, ek)  = kem::generate_keypair(&kem_seed);
    let note_bytes = [0x88u8; 105];

    c.bench_function("encrypt_for_recipient (KEM + AES-GCM)", |b| {
        b.iter(|| encrypt::encrypt_for_recipient(&ek, &note_bytes, b"bench-aad").unwrap());
    });
}

criterion_group!(
    benches,
    bench_commitment,
    bench_key_derivation,
    bench_nullifier,
    bench_kem,
    bench_aead,
    bench_encrypt_for_recipient,
);
criterion_main!(benches);
