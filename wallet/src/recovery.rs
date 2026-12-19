// Wallet recovery: re-scan a sequence of transactions to rebuild the
// spendable note set without network access.
//
// Call `recover_wallet` with every transaction from genesis in order.
// It returns a `WalletState` containing all notes owned by the wallet,
// each tagged with its Merkle leaf index and whether it has been spent.

use std::collections::HashSet;

use asterias_crypto::{
    kem::{Dk, Ek},
    keys::nk_from_note_spend_key,
    nullifier,
};
use asterias_ledger::{note::Note, transaction::Transaction, tree::note_value_leaf};

use crate::discovery::scan_transaction;

/// A note owned by this wallet, as recovered by scanning the chain.
#[derive(Debug, Clone)]
pub struct OwnedNote {
    pub note:        Note,
    /// Raw 64-byte commitment (matches the on-chain output_commitment).
    pub commitment:  [u8; 64],
    /// Leaf index in the global commitment tree (insertion order from genesis).
    pub leaf_index:  u64,
    /// Derived nullifier: SHAKE256("asterias-q:nullifier" || nk || leaf_hash).
    pub nullifier:   [u8; 32],
    /// True if this note's nullifier appears in a later transaction.
    pub spent:       bool,
    /// Note-specific spend key: SHAKE256("asterias-q:note-spend-key:v0" || K || rho)
    /// where K is the KEM shared secret from the sender's encapsulation.
    /// Used in the ownership proof: owner_commitment(spend_key, rho) == note.owner_commitment.
    pub spend_key:   [u8; 32],
}

/// The recovered view of a wallet after scanning a chain segment.
#[derive(Debug, Default)]
pub struct WalletState {
    /// All notes received by this wallet, in leaf-index order.
    pub notes: Vec<OwnedNote>,
}

impl WalletState {
    /// Notes that have not been spent.
    pub fn spendable(&self) -> impl Iterator<Item = &OwnedNote> {
        self.notes.iter().filter(|n| !n.spent)
    }

    /// Sum of all unspent note values.
    pub fn balance(&self) -> u64 {
        self.spendable().map(|n| n.note.value).sum()
    }
}

/// Scan `transactions` (in chain order, genesis first) and return the wallet
/// state for the holder of `(dk, ek)`.
///
/// Nullifiers are derived per-note using the note-specific spend key:
///   nk_per_note = Poseidon2(note_spend_key || D_NK)[0..8]
///   nullifier   = Poseidon2(nk_per_note || leaf)[0..8]
///
/// Leaf indices are assigned by counting output commitments from the first
/// transaction; this matches `LedgerState::apply` insertion order exactly.
pub fn recover_wallet<'a>(
    dk:           &Dk,
    ek:           &Ek,
    transactions: impl Iterator<Item = &'a Transaction>,
) -> WalletState {
    let mut notes: Vec<OwnedNote> = Vec::new();
    let mut spent_on_chain: HashSet<[u8; 32]> = HashSet::new();
    let mut next_leaf: u64 = 0;

    for tx in transactions {
        // Collect all nullifiers revealed by this transaction.
        for &nf in &tx.nullifiers {
            spent_on_chain.insert(nf);
        }

        // Try to decrypt each output.
        let found = scan_transaction(dk, ek, tx);
        for scanned in found {
            let commitment  = tx.output_commitments[scanned.output_index];
            let leaf_index  = next_leaf + scanned.output_index as u64;
            let leaf        = note_value_leaf(scanned.note.value, &commitment);
            // Derive nk from the note-specific spend key (links to ownership proof).
            let nk_per_note = nk_from_note_spend_key(&scanned.note_spend_key);
            let nf          = nullifier::derive(&nk_per_note, &leaf);
            notes.push(OwnedNote {
                note:       scanned.note,
                commitment,
                leaf_index,
                nullifier:  nf.0,
                spent:      false,
                spend_key:  scanned.note_spend_key,
            });
        }

        next_leaf += tx.output_commitments.len() as u64;
    }

    // Mark notes whose nullifier appeared on-chain.
    for note in &mut notes {
        if spent_on_chain.contains(&note.nullifier) {
            note.spent = true;
        }
    }

    WalletState { notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_crypto::{
        encrypt::{encapsulate_for_note, derive_note_spend_key, encrypt_for_recipient,
                  encrypt_note_body},
        kem::{self, generate_keypair},
        keys::{MasterSeed, nk_from_note_spend_key},
    };
    use asterias_ledger::{
        note::{self, Note},
        transaction::{EncryptedNote as LedgerEnc, Transaction},
    };

    // ── helpers ──────────────────────────────────────────────────────────────

    fn make_seed(byte: u8) -> MasterSeed {
        MasterSeed::from_bytes([byte; 32])
    }

    fn make_note(value: u64, sk: [u8; 32], rho: [u8; 32]) -> Note {
        Note::new(value, note::owner_commitment(&sk, &rho), rho, [0x33u8; 32])
    }

    fn encrypt_note(ek: &kem::Ek, note: &Note, commitment: &[u8; 64]) -> LedgerEnc {
        let ek_b = kem::ek_to_bytes(ek);
        let mut aad = Vec::with_capacity(64 + ek_b.len());
        aad.extend_from_slice(commitment);
        aad.extend_from_slice(&ek_b);
        let enc = encrypt_for_recipient(ek, &note.canonical_encode(), &aad).unwrap();
        LedgerEnc {
            kem_ciphertext:  enc.kem_ciphertext,
            nonce:           [0u8; 12],
            aead_ciphertext: enc.aead_ciphertext,
        }
    }

    // Like encrypt_note but also returns the note_spend_key so the caller can
    // compute the matching per-note nullifier without going through scan_transaction.
    fn encrypt_note_capturing_sk(
        ek: &kem::Ek,
        note: &Note,
        commitment: &[u8; 64],
    ) -> (LedgerEnc, [u8; 32]) {
        let ek_b = kem::ek_to_bytes(ek);
        let mut aad = Vec::with_capacity(64 + ek_b.len());
        aad.extend_from_slice(commitment);
        aad.extend_from_slice(&ek_b);
        let (kem_ct, shared_secret) = encapsulate_for_note(ek);
        let note_spend_key = derive_note_spend_key(&shared_secret, &note.rho);
        let aead_ct = encrypt_note_body(&shared_secret, &note.canonical_encode(), &aad).unwrap();
        let enc = LedgerEnc {
            kem_ciphertext:  kem_ct,
            nonce:           [0u8; 12],
            aead_ciphertext: aead_ct,
        };
        (enc, note_spend_key)
    }

    fn coinbase_tx(ek: &kem::Ek, note: &Note, dummy_nf: [u8; 32]) -> Transaction {
        let commitment = note.commitment().0;
        let enc = encrypt_note(ek, note, &commitment);
        Transaction::new(
            [0u8; 32],
            vec![dummy_nf],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        )
    }

    fn spend_tx(
        nullifier: [u8; 32],
        output_ek: &kem::Ek,
        output_note: &Note,
    ) -> Transaction {
        let commitment = output_note.commitment().0;
        let enc = encrypt_note(output_ek, output_note, &commitment);
        Transaction::new(
            [0u8; 32],
            vec![nullifier],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        )
    }

    // ── tests ─────────────────────────────────────────────────────────────────

    #[test]
    fn recovers_single_unspent_note() {
        let seed  = make_seed(0xAA);
        let sk    = seed.spend_key().0;
        let ks    = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);
        let rho   = [0x11u8; 32];
        let note  = make_note(1_000, sk, rho);

        let tx = coinbase_tx(&ek, &note, [0xFFu8; 32]);
        let state = recover_wallet(&dk, &ek, [tx].iter());

        assert_eq!(state.notes.len(), 1);
        assert_eq!(state.notes[0].note.value, 1_000);
        assert_eq!(state.notes[0].leaf_index, 0);
        assert!(!state.notes[0].spent);
        assert_eq!(state.balance(), 1_000);
    }

    #[test]
    fn marks_spent_note_correctly() {
        let seed  = make_seed(0xAA);
        let sk    = seed.spend_key().0;
        let ks    = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);
        let rho   = [0x11u8; 32];
        let note  = make_note(500, sk, rho);
        let commitment = note.commitment().0;

        // Encrypt capturing the note_spend_key so we can derive the matching nullifier.
        let (enc, note_spend_key) = encrypt_note_capturing_sk(&ek, &note, &commitment);
        let tx1 = Transaction::new(
            [0u8; 32],
            vec![[0xFFu8; 32]],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        );

        // Compute nullifier the same way recover_wallet will (per-note nk via Poseidon2).
        let leaf = asterias_ledger::tree::note_value_leaf(note.value, &commitment);
        let nk_per_note = nk_from_note_spend_key(&note_spend_key);
        let nf = nullifier::derive(&nk_per_note, &leaf);

        // Tx 2: Alice spends the note (output goes to some other key).
        let seed2 = make_seed(0xBB);
        let (_, ek2) = generate_keypair(&seed2.kem_seed().0);
        let rho2  = [0x22u8; 32];
        let note2 = make_note(490, seed2.spend_key().0, rho2);
        let tx2   = spend_tx(nf.0, &ek2, &note2);

        let state = recover_wallet(&dk, &ek, [tx1, tx2].iter());

        // Alice sees her original note as spent; nothing else received.
        assert_eq!(state.notes.len(), 1);
        assert!(state.notes[0].spent);
        assert_eq!(state.balance(), 0);
    }

    #[test]
    fn multiple_notes_across_transactions() {
        let seed = make_seed(0xAA);
        let sk   = seed.spend_key().0;
        let ks   = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);

        let note1 = make_note(100, sk, [0x01u8; 32]);
        let note2 = make_note(200, sk, [0x02u8; 32]);
        let note3 = make_note(300, sk, [0x03u8; 32]);

        let tx1 = coinbase_tx(&ek, &note1, [0x01u8; 32]);
        let tx2 = coinbase_tx(&ek, &note2, [0x02u8; 32]);
        let tx3 = coinbase_tx(&ek, &note3, [0x03u8; 32]);

        let state = recover_wallet(&dk, &ek, [tx1, tx2, tx3].iter());

        assert_eq!(state.notes.len(), 3);
        // Leaf indices should be 0, 1, 2 (one output per tx).
        assert_eq!(state.notes[0].leaf_index, 0);
        assert_eq!(state.notes[1].leaf_index, 1);
        assert_eq!(state.notes[2].leaf_index, 2);
        assert_eq!(state.balance(), 600);
    }

    #[test]
    fn leaf_indices_with_multi_output_transactions() {
        let seed = make_seed(0xAA);
        let sk   = seed.spend_key().0;
        let ks   = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);

        let note_a = make_note(100, sk, [0x0Au8; 32]);
        let note_b = make_note(200, sk, [0x0Bu8; 32]);

        let commit_a = note_a.commitment().0;
        let commit_b = note_b.commitment().0;
        let enc_a = encrypt_note(&ek, &note_a, &commit_a);
        let enc_b = encrypt_note(&ek, &note_b, &commit_b);

        // Single tx with two outputs for this wallet.
        let tx = Transaction::new(
            [0u8; 32],
            vec![[0xFFu8; 32]],
            vec![commit_a, commit_b],
            vec![enc_a, enc_b],
            vec![],
            0,
        );

        let state = recover_wallet(&dk, &ek, [tx].iter());

        assert_eq!(state.notes.len(), 2);
        assert_eq!(state.notes[0].leaf_index, 0);
        assert_eq!(state.notes[1].leaf_index, 1);
        assert_eq!(state.balance(), 300);
    }

    #[test]
    fn foreign_transactions_ignored() {
        let seed_alice = make_seed(0xAA);
        let (dk_alice, ek_alice) = generate_keypair(&seed_alice.kem_seed().0);

        let seed_bob = make_seed(0xBB);
        let (_, ek_bob) = generate_keypair(&seed_bob.kem_seed().0);

        // Bob receives a note; Alice scans.
        let note_bob = make_note(999, seed_bob.spend_key().0, [0x01u8; 32]);
        let tx = coinbase_tx(&ek_bob, &note_bob, [0xFFu8; 32]);

        let state = recover_wallet(&dk_alice, &ek_alice, [tx].iter());
        assert!(state.notes.is_empty());
        assert_eq!(state.balance(), 0);
    }
}
