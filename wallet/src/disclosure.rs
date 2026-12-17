// Selective disclosure of a note's plaintext to a third party.
//
// Asterias-Q's shielded ledger stores only note commitments on-chain.
// A disclosure package lets a wallet owner prove to a verifier that a
// note with specific fields (value, owner_commitment, rho) was included
// in the ledger, without requiring the verifier to scan encrypted outputs.
//
// ── What the verifier learns ──────────────────────────────────────────────
//   • The plaintext note fields (value, owner_commitment, rho, randomness).
//   • That those fields hash to the stated commitment via SHAKE256.
//
// ── What the verifier must do independently ───────────────────────────────
//   • Look up `commitment` in the on-chain Merkle tree to confirm inclusion.
//   • `verify_disclosure` only checks note ↔ commitment consistency; it does
//     NOT prove ledger membership.  Combine with a membership STARK proof or
//     a trusted ledger query for a full proof of inclusion.
//
// ── Privacy note ─────────────────────────────────────────────────────────
//   The disclosed note reveals value and owner_commitment.  owner_commitment
//   is H(spend_key || rho) and cannot be reversed without the spend_key, but
//   it does link this note to others with the same owner_commitment.  Callers
//   should disclose only to trusted parties under a confidentiality agreement.

use asterias_crypto::commitment::Commitment;
use asterias_ledger::note::Note;

/// A note plaintext bundled with its on-chain commitment for third-party
/// verification.
#[derive(Debug, Clone)]
pub struct NoteDisclosure {
    /// The plaintext note fields (value, owner_commitment, rho, randomness).
    pub note: Note,
    /// C = SHAKE256(DOMAIN_NOTE || canonical_encode(note)).
    /// The verifier compares this against the ledger's Merkle tree.
    pub commitment: Commitment,
}

/// Produce a disclosure package for `note`.
///
/// The commitment is computed from the note; this call does not touch the
/// network.  The caller is responsible for sharing the result only with
/// intended recipients.
pub fn disclose_note(note: &Note) -> NoteDisclosure {
    let commitment = note.commitment();
    NoteDisclosure { note: note.clone(), commitment }
}

/// Verify that `disclosure.note` hashes to `disclosure.commitment`.
///
/// Returns `true` only if the note is internally consistent.  This check
/// is a necessary but not sufficient condition for ledger inclusion — the
/// verifier must also confirm that `commitment` appears in the on-chain tree.
pub fn verify_disclosure(disclosure: &NoteDisclosure) -> bool {
    disclosure.note.commitment() == disclosure.commitment
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_ledger::note::{self, Note};

    fn sample_note() -> (Note, [u8; 32]) {
        let spend_key = [0x11u8; 32];
        let rho       = [0x22u8; 32];
        let owner_c   = note::owner_commitment(&spend_key, &rho);
        let n = Note::new(500, owner_c, rho, [0x33u8; 32]);
        (n, spend_key)
    }

    #[test]
    fn correct_disclosure_passes() {
        let (note, _) = sample_note();
        let d = disclose_note(&note);
        assert!(verify_disclosure(&d));
    }

    #[test]
    fn tampered_value_fails() {
        let (note, _) = sample_note();
        let d = disclose_note(&note);
        // Replace note with a different value — commitment no longer matches.
        let tampered = NoteDisclosure {
            note: Note::new(999, note.owner_commitment, note.rho, note.randomness),
            commitment: d.commitment,
        };
        assert!(!verify_disclosure(&tampered));
    }

    #[test]
    fn tampered_commitment_fails() {
        let (note, _) = sample_note();
        let d = disclose_note(&note);
        // Flip the first byte of the commitment.
        let mut bad_bytes = d.commitment.0;
        bad_bytes[0] ^= 0xFF;
        let tampered = NoteDisclosure {
            note: d.note,
            commitment: Commitment(bad_bytes),
        };
        assert!(!verify_disclosure(&tampered));
    }

    #[test]
    fn disclosure_is_deterministic() {
        let (note, _) = sample_note();
        let d1 = disclose_note(&note);
        let d2 = disclose_note(&note);
        assert_eq!(d1.commitment.0, d2.commitment.0);
    }
}
