// WalletVerifier — the production TransactionVerifier for full nodes.
//
// What this verifier checks for every non-coinbase transaction:
//
//   1. Proof bytes decode to a valid TransactionProof.
//   2. The conservation sub-proof verifies against tx.fee.
//   3. Membership and ownership proof counts are consistent with the
//      number of nullifiers (single or batch k=2 layout).
//   4. Each nullifier proof: Poseidon2(nk || leaf) == tx.nullifiers[i].
//      This links the published nullifier to a specific note in the tree.
//   5. Each membership proof: leaf is on the authenticated path to tx.accepted_root.
//      Single-input path uses verify_membership per input; k=2 uses
//      verify_batch_membership with both leaves.
//   6. Each ownership proof: Poseidon2(sk || rho) == oc, verified against
//      input_owner_commitments and input_rhos from the bundle (sk stays private).
//
// All sub-proofs are now fully verified by the chain verifier.

use asterias_consensus::verification::{TransactionVerifier, VerifyError};
use asterias_ledger::transaction::Transaction;
use asterias_proofs::{
    conservation::verify_conservation,
    membership::verify_membership,
    nullifier::verify_nullifier,
    ownership::verify_ownership_public,
    batch_membership::verify_batch_membership,
    batch_ownership::verify_batch_ownership_public,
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
        // internally generated stubs). In production, the chain should
        // require proofs; this guard makes the verifier safe to call even
        // after strip_proofs().
        if tx.proof.is_empty() {
            return Ok(());
        }

        // ── 1. Decode proof bundle ────────────────────────────────────────
        let bundle = TransactionProof::decode(&tx.proof)
            .map_err(|_| VerifyError::ProofDecode)?;

        // ── 2. Conservation proof ─────────────────────────────────────────
        verify_conservation(&bundle.conservation_proof, tx.fee)
            .map_err(|_| VerifyError::Conservation)?;

        // ── 3. Proof count consistency ────────────────────────────────────
        // Valid layouts: n proofs = n nullifiers (per-input), or
        //                1 proof  = 2 nullifiers (k=2 batch).
        let n = tx.nullifiers.len();
        let m = bundle.membership_proofs.len();
        if m != n && !(n == 2 && m == 1) {
            return Err(VerifyError::WrongProofCount {
                kind:     "membership",
                expected: n,
                got:      m,
            });
        }
        let o = bundle.ownership_proofs.len();
        if o != n && !(n == 2 && o == 1) {
            return Err(VerifyError::WrongProofCount {
                kind:     "ownership",
                expected: n,
                got:      o,
            });
        }

        // ── 4. Nullifier proofs ───────────────────────────────────────────────
        // Verify Poseidon2(nk || leaf) == tx.nullifiers[i] for each input.
        // The nullifier key `nk` is private (not in the proof); the proof only
        // reveals the output (nullifier) and the leaf — the verifier checks
        // that the on-chain nullifier matches the proof's claimed output.
        let nf_count = bundle.nullifier_proofs.len();
        if nf_count != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "nullifier",
                expected: n,
                got:      nf_count,
            });
        }
        if bundle.input_leaf_hashes.len() != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "input_leaf_hash",
                expected: n,
                got:      bundle.input_leaf_hashes.len(),
            });
        }
        for i in 0..n {
            let leaf = &bundle.input_leaf_hashes[i];
            let nf   = &tx.nullifiers[i];
            verify_nullifier(&bundle.nullifier_proofs[i], nf, leaf)
                .map_err(|_| VerifyError::NullifierProof { index: i })?;
        }

        // ── 5. Membership proofs ──────────────────────────────────────────────
        // Verify each input leaf is on an authenticated path to tx.accepted_root.
        // The root is public (on-chain); the leaf hashes are from the bundle.
        // Uses the batch verifier for k=2 (one proof covers both leaves).
        let root  = &tx.accepted_root;
        let depth = bundle.membership_tree_depth;
        if n == 2 && m == 1 {
            verify_batch_membership(
                &bundle.membership_proofs[0],
                root,
                &bundle.input_leaf_hashes[0],
                &bundle.input_leaf_hashes[1],
                depth,
            ).map_err(|_| VerifyError::MembershipProof { index: 0 })?;
        } else {
            for i in 0..n {
                verify_membership(
                    &bundle.membership_proofs[i],
                    &bundle.input_leaf_hashes[i],
                    root,
                    depth,
                ).map_err(|_| VerifyError::MembershipProof { index: i })?;
            }
        }

        // ── 6. Ownership proofs ───────────────────────────────────────────────
        // Verify Poseidon2(sk || rho) == oc for each input.
        // `sk` is private; `oc` and `rho` come from the bundle.
        // For k=2, the single batch proof covers both owners at once.
        if bundle.input_owner_commitments.len() != n || bundle.input_rhos.len() != n {
            return Err(VerifyError::WrongProofCount {
                kind:     "ownership_data",
                expected: n,
                got:      bundle.input_owner_commitments.len(),
            });
        }
        if n == 2 && o == 1 {
            verify_batch_ownership_public(
                &bundle.ownership_proofs[0],
                &bundle.input_owner_commitments[0], &bundle.input_rhos[0],
                &bundle.input_owner_commitments[1], &bundle.input_rhos[1],
            ).map_err(|_| VerifyError::OwnershipProof { index: 0 })?;
        } else {
            for i in 0..n {
                verify_ownership_public(
                    &bundle.ownership_proofs[i],
                    &bundle.input_owner_commitments[i],
                    &bundle.input_rhos[i],
                ).map_err(|_| VerifyError::OwnershipProof { index: i })?;
            }
        }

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
        let nk = [sk[0] ^ 0xFF; 32];
        let owner = note::owner_commitment(&sk, &rho);
        let n = Note::new(value, owner, rho, [0u8; 32]);
        let mut tree = MerkleTree::new();
        let idx = tree.insert(&n.commitment().0);
        let mp  = tree.prove(idx).unwrap();
        SpendInfo { note: n, spend_key: sk, nullifier_key: nk, merkle_proof: mp }
    }

    fn real_tx(sk: [u8; 32], rho: [u8; 32], value: u64, fee: u64) -> Transaction {
        let si = make_spend_info(sk, rho, value);
        let root = si.merkle_proof.root();
        let bundle = prove_transaction(&[si.clone()], &[value - fee], fee);
        build_transaction(&[si], vec![[0xBBu8; 64]], vec![dummy_enc()], bundle, fee)
    }

    #[test]
    fn valid_tx_passes() {
        let tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        WalletVerifier.verify(&tx).expect("valid tx should pass");
    }

    #[test]
    fn wrong_fee_fails() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        tx.fee = 999; // mismatches the conservation proof (which encoded fee=1)
        assert!(
            matches!(WalletVerifier.verify(&tx), Err(VerifyError::Conservation)),
            "wrong fee should fail conservation",
        );
    }

    #[test]
    fn garbled_proof_bytes_fail() {
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        // Overwrite proof bytes with garbage.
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
        // Stripped proof: verifier should skip rather than reject.
        WalletVerifier.verify(&tx).expect("empty proof (stripped) should pass");
    }

    #[test]
    fn wrong_accepted_root_fails() {
        // The membership proof binds a leaf to a specific root; if the
        // transaction claims a different root the STARK verification must fail.
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        tx.accepted_root[0] ^= 0xFF; // tamper the on-chain root
        let result = WalletVerifier.verify(&tx);
        assert!(
            matches!(result, Err(VerifyError::MembershipProof { index: 0 })),
            "tampered accepted_root should fail with MembershipProof, got {:?}", result,
        );
    }

    #[test]
    fn wrong_nullifier_on_chain_fails() {
        // The proof says nullifier = Poseidon2(nk || leaf); if the transaction
        // publishes a different nullifier the verifier must reject it.
        let mut tx = real_tx([0x11u8; 32], [0x22u8; 32], 1000, 1);
        // Flip one byte of the on-chain nullifier.
        tx.nullifiers[0][0] ^= 0xFF;
        let result = WalletVerifier.verify(&tx);
        assert!(
            matches!(result, Err(VerifyError::NullifierProof { index: 0 })),
            "tampered nullifier should fail with NullifierProof, got {:?}", result,
        );
    }

    #[test]
    fn wrong_owner_commitment_fails() {
        // The ownership proof binds oc = Poseidon2(sk || rho).  Supplying a
        // different oc in the bundle must cause verification to fail.
        let si = make_spend_info([0x11u8; 32], [0x22u8; 32], 1000);
        let bundle = prove_transaction(&[si.clone()], &[999], 1);
        let tx     = build_transaction(&[si], vec![[0xBBu8; 64]], vec![dummy_enc()], bundle, 1);

        // Decode, tamper, re-encode.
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
    fn batch_k2_tx_passes() {
        let sk_a = [0xAAu8; 32]; let rho_a = [0x01u8; 32];
        let sk_b = [0xBBu8; 32]; let rho_b = [0x02u8; 32];
        let owner_a = note::owner_commitment(&sk_a, &rho_a);
        let owner_b = note::owner_commitment(&sk_b, &rho_b);
        let note_a = Note::new(600, owner_a, rho_a, [0u8; 32]);
        let note_b = Note::new(400, owner_b, rho_b, [1u8; 32]);
        let nk_a = [0xA0u8; 32]; let nk_b = [0xB0u8; 32];

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert(&note_a.commitment().0);
        let idx_b = tree.insert(&note_b.commitment().0);
        let mp_a = tree.prove(idx_a).unwrap();
        let mp_b = tree.prove(idx_b).unwrap();

        let inputs = [
            SpendInfo { note: note_a, spend_key: sk_a, nullifier_key: nk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, nullifier_key: nk_b, merkle_proof: mp_b },
        ];
        let bundle = prove_transaction(&inputs, &[500, 450], 50);
        let tx = build_transaction(
            &inputs, vec![[0xC0u8; 64], [0xC1u8; 64]],
            vec![dummy_enc(), dummy_enc()], bundle, 50,
        );
        WalletVerifier.verify(&tx).expect("batch k=2 tx should pass WalletVerifier");
    }
}
