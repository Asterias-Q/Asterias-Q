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
        encrypt::{encapsulate_for_note, derive_note_spend_key, encrypt_note_body},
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

    // Build a correctly-formed note for `ek`: derives note_spend_key from the
    // KEM shared secret so oc = owner_commitment(note_spend_key, rho).
    // Returns (note, encrypted_form, note_spend_key).
    fn make_encrypted_note(
        ek: &kem::Ek,
        value: u64,
        rho: [u8; 32],
    ) -> (Note, LedgerEnc, [u8; 32]) {
        let ek_b = kem::ek_to_bytes(ek);
        let (kem_ct, shared_secret) = encapsulate_for_note(ek);
        let note_spend_key = derive_note_spend_key(&shared_secret, &rho);
        let oc   = note::owner_commitment(&note_spend_key, &rho);
        let note = Note::new(value, oc, rho, [0x33u8; 32]);
        let commitment = note.commitment().0;
        let mut aad = Vec::with_capacity(64 + ek_b.len());
        aad.extend_from_slice(&commitment);
        aad.extend_from_slice(&ek_b);
        let aead_ct = encrypt_note_body(&shared_secret, &note.canonical_encode(), &aad).unwrap();
        let enc = LedgerEnc {
            kem_ciphertext:  kem_ct,
            nonce:           [0u8; 12],
            aead_ciphertext: aead_ct,
        };
        (note, enc, note_spend_key)
    }

    fn coinbase_tx(
        ek: &kem::Ek,
        value: u64,
        rho: [u8; 32],
        dummy_nf: [u8; 32],
    ) -> (Transaction, [u8; 32]) {
        let (note, enc, nsk) = make_encrypted_note(ek, value, rho);
        let commitment = note.commitment().0;
        let tx = Transaction::new(
            [0u8; 32],
            vec![dummy_nf],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        );
        (tx, nsk)
    }

    fn spend_tx(
        nullifier:  [u8; 32],
        output_ek:  &kem::Ek,
        value:      u64,
        rho:        [u8; 32],
    ) -> Transaction {
        let (note, enc, _) = make_encrypted_note(output_ek, value, rho);
        let commitment = note.commitment().0;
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
        let ks    = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);

        let (tx, _) = coinbase_tx(&ek, 1_000, [0x11u8; 32], [0xFFu8; 32]);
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
        let ks    = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);
        let rho   = [0x11u8; 32];

        // Build a correctly-formed note, capturing note_spend_key to derive nullifier.
        let (note, enc, note_spend_key) = make_encrypted_note(&ek, 500, rho);
        let commitment = note.commitment().0;
        let tx1 = Transaction::new(
            [0u8; 32],
            vec![[0xFFu8; 32]],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        );

        // Compute nullifier the same way recover_wallet will.
        let leaf        = asterias_ledger::tree::note_value_leaf(note.value, &commitment);
        let nk_per_note = nk_from_note_spend_key(&note_spend_key);
        let nf          = nullifier::derive(&nk_per_note, &leaf);

        // Tx 2: Alice spends the note (output goes to Bob — doesn't matter here).
        let seed2 = make_seed(0xBB);
        let (_, ek2) = generate_keypair(&seed2.kem_seed().0);
        let tx2   = spend_tx(nf.0, &ek2, 490, [0x22u8; 32]);

        let state = recover_wallet(&dk, &ek, [tx1, tx2].iter());

        assert_eq!(state.notes.len(), 1);
        assert!(state.notes[0].spent);
        assert_eq!(state.balance(), 0);
    }

    #[test]
    fn multiple_notes_across_transactions() {
        let seed = make_seed(0xAA);
        let ks   = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);

        let (tx1, _) = coinbase_tx(&ek, 100, [0x01u8; 32], [0x01u8; 32]);
        let (tx2, _) = coinbase_tx(&ek, 200, [0x02u8; 32], [0x02u8; 32]);
        let (tx3, _) = coinbase_tx(&ek, 300, [0x03u8; 32], [0x03u8; 32]);

        let state = recover_wallet(&dk, &ek, [tx1, tx2, tx3].iter());

        assert_eq!(state.notes.len(), 3);
        assert_eq!(state.notes[0].leaf_index, 0);
        assert_eq!(state.notes[1].leaf_index, 1);
        assert_eq!(state.notes[2].leaf_index, 2);
        assert_eq!(state.balance(), 600);
    }

    #[test]
    fn leaf_indices_with_multi_output_transactions() {
        let seed = make_seed(0xAA);
        let ks   = seed.kem_seed().0;
        let (dk, ek) = generate_keypair(&ks);

        let (note_a, enc_a, _) = make_encrypted_note(&ek, 100, [0x0Au8; 32]);
        let (note_b, enc_b, _) = make_encrypted_note(&ek, 200, [0x0Bu8; 32]);
        let commit_a = note_a.commitment().0;
        let commit_b = note_b.commitment().0;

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
        let (tx, _) = coinbase_tx(&ek_bob, 999, [0x01u8; 32], [0xFFu8; 32]);

        let state = recover_wallet(&dk_alice, &ek_alice, [tx].iter());
        assert!(state.notes.is_empty());
        assert_eq!(state.balance(), 0);
    }
}
