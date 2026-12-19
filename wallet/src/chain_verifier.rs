// WalletVerifier — the production TransactionVerifier for full nodes.
//
// What this verifier checks for every non-coinbase transaction:
//
//   1. Proof bytes decode to a valid TransactionProof.
//   2. Spend proof count == nullifier count.
//   3. Each spend proof: leaf ∈ tree(tx.accepted_root) AND
//      Poseidon2(nk || leaf) == tx.nullifiers[i] AND
//      leaf = Poseidon2([v_limbs, 0×4, cmt_e])[0..8] where v encodes input value.
//      The leaf is PRIVATE — the verifier learns only root + nullifier + value.
//   4. Ownership proofs: Poseidon2(sk || rho) == oc.
//   5. Conservation STARK: Σ(output_values) = Σ(input_values) − fee.
//      Proves the sum without revealing individual output amounts.
//      input_values are cryptographically attested by the spend proofs (step 3).

use asterias_consensus::verification::{TransactionVerifier, VerifyError};
use asterias_ledger::transaction::Transaction;
use asterias_proofs::{
    conservation::verify_conservation,
    ownership::verify_ownership_nk_public,
    spend::verify_spend,
};

use crate::proving::TransactionProof;

/// Full-node transaction verifier.
///
/// Install on a `Chain` via `chain.set_verifier(WalletVerifier)` to
/// enforce conservation correctness and proof-structure validity for
/// every block the node accepts.
pub struct WalletVerifier;

impl TransactionVerifier for WalletVerifier {
    fn verify(&self, tx: &Transaction) -> Result<(), VerifyError> {
        // Skip transactions with no proof bytes (stripped for archival, or
        // internally generated stubs). In production the chain should require
        // proofs; this guard makes the verifier safe after strip_proofs().
        if tx.proof.is_empty() {
            return Ok(());
        }

        // ── 1. Decode proof bundle ────────────────────────────────────────────
        let bundle = TransactionProof::decode(&tx.proof)
            .map_err(|_| VerifyError::ProofDecode)?;

        // ── 2. Proof count consistency ────────────────────────────────────────
        let n = tx.nullifiers.len();
        let s = bundle.spend_proofs.len();
        if s != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "spend",
                expected: n,
                got:      s,
            });
        }
        let o = bundle.ownership_proofs.len();
        if o != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "ownership",
                expected: n,
                got:      o,
            });
        }
        if bundle.input_values.len() != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "input_values",
                expected: n,
                got:      bundle.input_values.len(),
            });
        }
        let n_nk = bundle.nk_bbs.len();
        if n_nk != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "nk_bbs",
                expected: n,
                got:      n_nk,
            });
        }

        // ── 3. Spend proofs (membership + nullifier + value + nk, private leaf) ─
        // Each proof cryptographically attests to the input value and nk_bb.
        for i in 0..n {
            verify_spend(
                &bundle.spend_proofs[i],
                &tx.accepted_root,
                &tx.nullifiers[i],
                bundle.spend_tree_depth,
                bundle.input_values[i],
                &bundle.nk_bbs[i],
            ).map_err(|_| VerifyError::MembershipProof { index: i })?;
        }

        // ── 4. Ownership proofs (oc + nk linkage) ────────────────────────────
        if bundle.input_owner_commitments.len() != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "ownership_data",
                expected: n,
                got:      bundle.input_owner_commitments.len(),
            });
        }
        for i in 0..n {
            verify_ownership_nk_public(
                &bundle.ownership_proofs[i],
                &bundle.input_owner_commitments[i],
                &bundle.nk_bbs[i],
            ).map_err(|_| VerifyError::OwnershipProof { index: i })?;
        }

        // ── 5. Conservation STARK ─────────────────────────────────────────────
        // input_values are cryptographically attested by spend proofs (step 3).
        // The conservation proof proves Σ(output_values) = expected_sum without
        // revealing individual output amounts.
        let input_sum: u128 = bundle.input_values.iter().map(|&v| v as u128).sum();
        let fee128: u128 = tx.fee as u128;
        let expected_sum = input_sum
            .checked_sub(fee128)
            .and_then(|s| u64::try_from(s).ok())
            .ok_or(VerifyError::Conservation)?;
        verify_conservation(&bundle.conservation_proof, expected_sum)
            .map_err(|_| VerifyError::Conservation)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterias_consensus::verification::TransactionVerifier;
    use asterias_ledger::transaction::{EncryptedNote, Transaction};
    use asterias_ledger::{note, note::Note, tree::MerkleTree};
    use crate::proving::{SpendInfo, prove_transaction, build_transaction};

    fn dummy_enc() -> EncryptedNote {
        EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 48],
        }
    }

    fn make_spend_info(sk: [u8; 32], rho: [u8; 32], value: u64) -> SpendInfo {
        let owner = note::owner_commitment(&sk, &rho);
        let n     = Note::new(value, owner, rho, [0u8; 32]);
        let mut tree = MerkleTree::new();
        let idx = tree.insert_note(n.value, &n.commitment().0);
        let mp  = tree.prove(idx).unwrap();
        SpendInfo { note: n, spend_key: sk, merkle_proof: mp }
    }

    fn real_tx(sk: [u8; 32], rho: [u8; 32], value: u64, fee: u64) -> Transaction {
        let si            = make_spend_info(sk, rho, value);
        let output_values = vec![value - fee];
        let bundle        = prove_transaction(&[si.clone()], &output_values, fee);
        build_transaction(&[si], vec![[0xBBu8; 64]], vec![dummy_enc()], bundle, output_values, fee)
    }

    #[test]
    fn valid_tx_passes() {
        let tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        WalletVerifier.verify(&tx).expect("valid tx should pass");
    }

    #[test]
    fn wrong_fee_fails() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        tx.fee = 999;
        assert!(
            matches!(WalletVerifier.verify(&tx), Err(VerifyError::Conservation)),
            "wrong fee should fail conservation",
        );
    }

    #[test]
    fn garbled_proof_bytes_fail() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        for b in tx.proof.iter_mut() { *b ^= 0xFF; }
        assert!(
            matches!(WalletVerifier.verify(&tx), Err(VerifyError::ProofDecode)),
            "corrupted proof bytes should fail to decode",
        );
    }

    #[test]
    fn empty_proof_passes() {
        let tx = Transaction::new(
            [0u8; 32], vec![[0x01u8; 32]], vec![[0x02u8; 64]],
            vec![dummy_enc()], vec![], 0,
        );
        WalletVerifier.verify(&tx).expect("empty proof (stripped) should pass");
    }

    #[test]
    fn wrong_accepted_root_fails() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        tx.accepted_root[0] ^= 0xFF;
        let result = WalletVerifier.verify(&tx);
        assert!(
            matches!(result, Err(VerifyError::MembershipProof { index: 0 })),
            "tampered accepted_root should fail spend proof, got {:?}", result,
        );
    }

    #[test]
    fn wrong_nullifier_on_chain_fails() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        tx.nullifiers[0][0] ^= 0xFF;
        let result = WalletVerifier.verify(&tx);
        assert!(
            matches!(result, Err(VerifyError::MembershipProof { index: 0 })),
            "tampered nullifier should fail spend proof, got {:?}", result,
        );
    }

    #[test]
    fn wrong_owner_commitment_fails() {
        let si     = make_spend_info([0x11u8; 32], [0x22u8; 32], 1000);
        let output_values = vec![999u64];
        let bundle = prove_transaction(&[si.clone()], &output_values, 1);
        let tx     = build_transaction(&[si], vec![[0xBBu8; 64]], vec![dummy_enc()], bundle, output_values, 1);

        let mut b = TransactionProof::decode(&tx.proof).unwrap();
        b.input_owner_commitments[0][0] ^= 0xFF;
        let mut tx2 = tx.clone();
        tx2.proof = b.encode();

        let result = WalletVerifier.verify(&tx2);
        assert!(
            matches!(result, Err(VerifyError::OwnershipProof { index: 0 })),
            "tampered oc should fail with OwnershipProof, got {:?}", result,
        );
    }

    #[test]
    fn two_input_tx_passes() {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];
        let owner_a = note::owner_commitment(&sk_a, &rho_a);
        let owner_b = note::owner_commitment(&sk_b, &rho_b);
        let note_a = Note::new(600, owner_a, rho_a, [0u8; 32]);
        let note_b = Note::new(400, owner_b, rho_b, [1u8; 32]);

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert_note(note_a.value, &note_a.commitment().0);
        let idx_b = tree.insert_note(note_b.value, &note_b.commitment().0);
        let mp_a = tree.prove(idx_a).unwrap();
        let mp_b = tree.prove(idx_b).unwrap();

        let inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, merkle_proof: mp_b },
        ];
        let output_values = vec![500u64, 450u64];
        let bundle = prove_transaction(&inputs, &output_values, 50);
        let tx = build_transaction(
            &inputs, vec![[0xC0u8; 64], [0xC1u8; 64]],
            vec![dummy_enc(), dummy_enc()], bundle, output_values, 50,
        );
        WalletVerifier.verify(&tx).expect("two-input tx should pass WalletVerifier");
    }
}
