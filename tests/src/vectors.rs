// Canonical test vectors for Asterias-Q.
//
// Each vector tests a deterministic cryptographic operation against a fixed
// expected output.  Failures here mean a spec-breaking change has been made
// to a core primitive — treat them as hard stops, not warnings.
//
// Vector derivation: computed by running the reference implementation against
// the stated inputs on 2026-12-08.  Hardware: Apple M-series (darwin 24.6.0).
//
// All inputs and expected outputs are hex-encoded for readability.

fn from_hex_32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("bad hex");
    bytes.try_into().expect("wrong length")
}

fn from_hex_64(s: &str) -> [u8; 64] {
    let bytes = hex::decode(s).expect("bad hex");
    bytes.try_into().expect("wrong length")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ── Key derivation ────────────────────────────────────────────────────────────

#[test]
fn vec_spend_key() {
    use asterias_crypto::keys::MasterSeed;
    let seed = MasterSeed::from_bytes([0x42u8; 32]);
    let got = seed.spend_key().0;
    let exp = from_hex_32("32a053a792bb7fc0effb3f20237b553f0e89df0500dd3d2da76beebe40a2facb");
    assert_eq!(to_hex(&got), to_hex(&exp), "spend_key vector mismatch");
}

#[test]
fn vec_nullifier_key() {
    use asterias_crypto::keys::MasterSeed;
    let seed = MasterSeed::from_bytes([0x42u8; 32]);
    let got = seed.nullifier_key().0;
    let exp = from_hex_32("750a43ec7cdc7d49d19eafa750722151597737f8da75e75ded49263ea9f04210");
    assert_eq!(to_hex(&got), to_hex(&exp), "nullifier_key vector mismatch");
}

#[test]
fn vec_viewing_key() {
    use asterias_crypto::keys::MasterSeed;
    let seed = MasterSeed::from_bytes([0x42u8; 32]);
    let got = seed.viewing_key().0;
    let exp = from_hex_32("d15ae2f6fc37c4427c8206ed1c1785350bb66dbf1ed839dfd1a9405cfa55826d");
    assert_eq!(to_hex(&got), to_hex(&exp), "viewing_key vector mismatch");
}

#[test]
fn vec_kem_seed() {
    use asterias_crypto::keys::MasterSeed;
    let seed = MasterSeed::from_bytes([0x42u8; 32]);
    let got = seed.kem_seed().0;
    let exp = from_hex_32("986ab33e3e41c0db1ff794abe85f85381ad0c63276969fe8731f85169f4d0c81");
    assert_eq!(to_hex(&got), to_hex(&exp), "kem_seed vector mismatch");
}

// ── SHAKE256 commitment ───────────────────────────────────────────────────────

#[test]
fn vec_note_commitment_shake256() {
    use asterias_crypto::commitment::{commit, DOMAIN_NOTE};
    // 105-byte payload (approximate note canonical encoding size).
    let data = [0xABu8; 105];
    let got  = commit(DOMAIN_NOTE, &data).0;
    let exp  = from_hex_64(
        "6102cbc79b9c76394c7a8865faa30ab1a053ba428c1712fdad2d333a3cff9099\
         c970fffa29e435c5b51ad2f573b6f263c90ec77df38a0030aee274b5da567635",
    );
    assert_eq!(to_hex(&got), to_hex(&exp), "SHAKE256 commitment vector mismatch");
}

// ── Nullifier derivation ──────────────────────────────────────────────────────

#[test]
fn vec_nullifier() {
    use asterias_crypto::nullifier;
    // Input: nk = [0x11; 32], leaf = [0x22; 32] (Poseidon2-derived leaf hash).
    // Derivation: Poseidon2BabyBear-16(nk_elems || leaf_elems)[0..8] as LE u32 bytes.
    let nk   = [0x11u8; 32];
    let leaf = [0x22u8; 32];
    let got  = nullifier::derive(&nk, &leaf).0;
    // Expected value pinned from first run on 2026-12-09.
    let exp  = from_hex_32("ae96e0368fbc471774af981f4829c94455c42027afcc5b1f02baca3def98b872");
    assert_eq!(to_hex(&got), to_hex(&exp), "nullifier vector mismatch");
}

// ── Block hash ────────────────────────────────────────────────────────────────

#[test]
fn vec_genesis_block_hash() {
    use asterias_consensus::block::{block_hash, genesis_block};
    let g   = genesis_block(0);
    let got = block_hash(&g.header);
    let exp = from_hex_32("1f53a7f64394f46946615dec6fab2c253caadd1e61e3f213083852e1914db391");
    assert_eq!(to_hex(&got), to_hex(&exp), "genesis block hash vector mismatch");
}

// ── Note commitment (Poseidon2 owner_commitment + SHAKE256 outer) ─────────────

#[test]
fn vec_note_commitment_full() {
    use asterias_ledger::note::{self, Note};
    let sk  = [0xAAu8; 32];
    let rho = [0xBBu8; 32];
    let oc  = note::owner_commitment(&sk, &rho);
    let n   = Note::new(1_000, oc, rho, [0xCCu8; 32]);
    let got = n.commitment().0;
    let exp = from_hex_64(
        "fc5a6333dd89d7578c23b970236cef2d39c054fe62e77c4e8bb3b4aae43a87f9\
         3f827081fc34569af9dac2afd3509b898c55f66d3193967bc46c000976beae39",
    );
    assert_eq!(to_hex(&got), to_hex(&exp), "note commitment vector mismatch");
}
