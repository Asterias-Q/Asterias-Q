// Incoming note discovery.
//
// Scans the encrypted outputs of transactions to find notes owned by the
// wallet holder.  For each encrypted output the wallet attempts decryption
// using the holder's ML-KEM decapsulation key.  On success the plaintext
// (a `Note::canonical_encode()` byte string) is decoded into a `Note` and
// the note's commitment is verified against the published output commitment.
//
// AAD convention (must match the sender):
//   aad = output_commitment (64 bytes) || ek_bytes (encapsulation key serialized)
// The encapsulation key bytes are not stored in the transaction; the recipient
// is expected to know their own key.  This is the same AAD the sender computed
// when calling `encrypt_for_recipient`.

use asterias_crypto::{
    encrypt,
    kem::{self, Dk, Ek},
};

use asterias_ledger::{
    note::Note,
    transaction::Transaction,
};

/// A note found during wallet scanning.
#[derive(Debug, Clone)]
pub struct ScannedNote {
    /// The note (private fields — plaintext).
    pub note: Note,
    /// The index of this note's commitment in `tx.output_commitments`.
    pub output_index: usize,
    /// Leaf index assigned by the ledger tree (not known at discovery time;
    /// filled in by the caller after inserting into LedgerState).
    pub leaf_index: Option<u64>,
    /// Note-specific spend key derived from the KEM shared secret and rho.
    /// Required to build a valid spend proof (owner_commitment check in ZK circuit).
    pub note_spend_key: [u8; 32],
}

/// Try to decrypt all outputs of `tx` using `dk`.
///
/// `ek` is the encapsulation key corresponding to `dk`; its serialization is
/// bound into the AAD (must match what the sender computed).
///
/// Returns one `ScannedNote` for each output that decrypts and decodes
/// successfully and whose commitment matches the published output commitment.
pub fn scan_transaction(
    dk: &Dk,
    ek: &Ek,
    tx: &Transaction,
) -> Vec<ScannedNote> {
    let ek_bytes = kem::ek_to_bytes(ek);
    let mut found = Vec::new();

    for (i, enc) in tx.encrypted_notes.iter().enumerate() {
        let published_commitment = &tx.output_commitments[i];

        // Build the AAD the sender used: commitment || ek_bytes.
        let aad = build_aad(published_commitment, &ek_bytes);

        let (plaintext, shared_secret) = match encrypt::decrypt_note_for_recipient(
            dk, &enc.kem_ciphertext, &enc.aead_ciphertext, &aad,
        ) {
            Ok(pair) => pair,
            Err(_)   => continue,
        };

        let note = match Note::from_bytes(&plaintext) {
            Some(n) => n,
            None    => continue,
        };

        // Verify commitment matches what was published.
        if note.commitment().0.as_slice() != published_commitment.as_slice() {
            continue;
        }

        let note_spend_key = encrypt::derive_note_spend_key(&shared_secret, &note.rho);

        found.push(ScannedNote {
            note,
            output_index: i,
            leaf_index:   None,
            note_spend_key,
        });
    }

    found
}

fn build_aad(commitment: &[u8; 64], ek_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + ek_bytes.len());
    aad.extend_from_slice(commitment);
    aad.extend_from_slice(ek_bytes);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_crypto::{
        encrypt::encrypt_for_recipient,
        kem::{self, generate_keypair, Ek},
    };
    use asterias_ledger::{
        note::{self, Note},
        transaction::{EncryptedNote as LedgerEncNote, Transaction},
        tree::NodeHash,
    };

    fn make_note(value: u64) -> Note {
        Note::new(
            value,
            note::owner_commitment(&[0x42u8; 32], &[0x11u8; 32]),
            [0x11u8; 32],
            [0x22u8; 32],
        )
    }

    fn encrypt_note_for(ek: &Ek, note: &Note, commitment: &[u8; 64]) -> LedgerEncNote {
        let ek_b = kem::ek_to_bytes(ek);
        let mut aad = Vec::with_capacity(64 + ek_b.len());
        aad.extend_from_slice(commitment);
        aad.extend_from_slice(&ek_b);

        let plaintext = note.canonical_encode();
        let enc = encrypt_for_recipient(ek, &plaintext, &aad).unwrap();
        LedgerEncNote {
            kem_ciphertext:  enc.kem_ciphertext,
            nonce:           [0u8; 12],
            aead_ciphertext: enc.aead_ciphertext,
        }
    }

    fn make_tx_with_note(ek: &Ek, note: &Note) -> Transaction {
        let commitment: [u8; 64] = note.commitment().0;
        let enc = encrypt_note_for(ek, note, &commitment);
        Transaction::new(
            [0u8; 32],
            vec![[0xDEu8; 32]],
            vec![commitment],
            vec![enc],
            vec![],
            0,
        )
    }

    #[test]
    fn owner_discovers_own_note() {
        let (dk, ek) = generate_keypair(&[0xAA_u8; 32]);
        let note = make_note(1_000_000);
        let tx = make_tx_with_note(&ek, &note);
        let found = scan_transaction(&dk, &ek, &tx);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].note.value, 1_000_000);
        assert_eq!(found[0].output_index, 0);
    }

    #[test]
    fn wrong_key_finds_nothing() {
        // Alice's note encrypted to ek_alice; Bob's dk cannot decrypt it.
        let (_, ek_alice) = generate_keypair(&[0xAA_u8; 32]);
        let (dk_bob, _)   = generate_keypair(&[0xBB_u8; 32]);
        let note = make_note(500);
        let tx = make_tx_with_note(&ek_alice, &note);
        // Bob scans using Alice's ek (same AAD as the sender used), but his
        // dk decapsulates to the wrong shared secret → AEAD failure.
        let found = scan_transaction(&dk_bob, &ek_alice, &tx);
        assert!(found.is_empty());
    }

    #[test]
    fn discovers_own_note_among_multiple_outputs() {
        let (dk_alice, ek_alice) = generate_keypair(&[0xAA_u8; 32]);
        let (_, ek_bob)          = generate_keypair(&[0xBB_u8; 32]);

        let note_alice = make_note(100);
        let note_bob   = Note::new(200, [0x01u8; 32], [0x03u8; 32], [0x04u8; 32]);

        let commit_alice: [u8; 64] = note_alice.commitment().0;
        let commit_bob:   [u8; 64] = note_bob.commitment().0;

        let enc_alice = encrypt_note_for(&ek_alice, &note_alice, &commit_alice);
        let enc_bob   = encrypt_note_for(&ek_bob,   &note_bob,   &commit_bob);

        let tx = Transaction::new(
            [0u8; 32],
            vec![[0xDEu8; 32]],
            vec![commit_alice, commit_bob],
            vec![enc_alice, enc_bob],
            vec![],
            0,
        );

        let found = scan_transaction(&dk_alice, &ek_alice, &tx);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].note.value, 100);
        assert_eq!(found[0].output_index, 0);
    }

    #[test]
    fn tampered_commitment_not_returned() {
        let (dk, ek) = generate_keypair(&[0xAA_u8; 32]);
        let note = make_note(999);
        let real_commitment: [u8; 64] = note.commitment().0;
        let enc = encrypt_note_for(&ek, &note, &real_commitment);

        // Publish a *wrong* commitment so the commitment-check fails.
        let mut wrong_commitment = real_commitment;
        wrong_commitment[0] ^= 0xFF;

        let tx = Transaction::new(
            [0u8; 32],
            vec![[0xDEu8; 32]],
            vec![wrong_commitment],
            vec![enc],
            vec![],
            0,
        );

        // Even though decryption succeeds, the note commitment won't match.
        let found = scan_transaction(&dk, &ek, &tx);
        assert!(found.is_empty());
    }
}
