// Integration test vectors, negative tests, and adversarial cases.
// See spec/asterias-q.md §10 (first milestone) for acceptance criteria.
#[cfg(test)]
mod snapshot_pruning;

#[cfg(test)]
mod vectors;
#[cfg(test)]
mod prop_chain;

#[cfg(test)]
mod transaction_lifecycle {
    use asterias_crypto::{
        keys::MasterSeed,
        nullifier::Nullifier,
    };
    use asterias_ledger::{
        note::{self, Note},
        state::LedgerState,
        transaction::EncryptedNote,
        tree::MerkleTree,
    };
    use asterias_wallet::proving::{
        SpendInfo, TransactionProof, build_transaction, prove_transaction, verify_transaction,
    };

    fn dummy_encrypted() -> EncryptedNote {
        EncryptedNote {
            kem_ciphertext:  vec![0u8; 1568],
            nonce:           [0u8; 12],
            aead_ciphertext: vec![0u8; 48],
        }
    }

    /// Happy-path: derive keys → create note → prove → build tx → verify → apply.
    ///
    /// This is the canonical single-input single-output transaction cycle, exercising
    /// every layer from key derivation through ledger state update.
    #[test]
    fn single_input_single_output_lifecycle() {
        // 1. Derive wallet keys from a master seed.
        let seed          = MasterSeed::from_bytes([0xDE_u8; 32]);
        let spend_key:  [u8; 32] = seed.spend_key().0;
        let nk:         [u8; 32] = seed.nullifier_key().0;

        // 2. Create input note (simulating a received output from a prior block).
        let rho_in    = [0x11u8; 32];
        let owner_c   = note::owner_commitment(&spend_key, &rho_in);
        let input     = Note::new(500, owner_c, rho_in, [0x22u8; 32]);

        // 3. Insert input into a Merkle tree and obtain a Merkle proof.
        let mut tree  = MerkleTree::new();
        let leaf_idx  = tree.insert_note(input.value, &input.commitment().0);
        let mp        = tree.prove(leaf_idx).unwrap();

        // 4. Create output note (499 coin to self; fee = 1).
        let rho_out   = [0x33u8; 32];
        let output    = Note::new(499, owner_c, rho_out, [0x44u8; 32]);

        // 5. Build SpendInfo (holds all private witness data).
        let inputs = vec![
            SpendInfo { note: input.clone(), spend_key, nullifier_key: nk, merkle_proof: mp },
        ];

        // 6. Prove the transaction (membership + ownership + conservation).
        let bundle = prove_transaction(&inputs, &[output.value], 1);

        // 7. Assemble the on-chain Transaction.
        let tx = build_transaction(
            &inputs,
            vec![output.commitment().0],
            vec![dummy_encrypted()],
            bundle,
            vec![output.value],
            1,
        );

        // 8. Structural validation.
        tx.validate_structure().expect("transaction structure should be valid");
        assert_eq!(tx.nullifiers.len(),         1, "one input → one nullifier");
        assert_eq!(tx.output_commitments.len(), 1, "one output commitment");
        assert_eq!(tx.fee,                      1, "fee = 1");
        assert!(!tx.proof.is_empty(),           "proof bytes must be non-empty");

        // 9. Proof decode + verify (simulates what a validator node would do).
        let decoded = TransactionProof::decode(&tx.proof)
            .expect("proof should decode from Transaction.proof bytes");
        verify_transaction(&inputs, 1, &decoded)
            .expect("decoded proof should pass verification");

        // 10. Apply to a fresh LedgerState.
        let mut state = LedgerState::new();
        state.apply(&tx).expect("first apply should succeed");
        assert_eq!(state.note_count(), 1, "one output note inserted");

        let nf = Nullifier(tx.nullifiers[0]);
        assert!(state.nullifiers.contains(&nf), "nullifier must be recorded");

        // 11. Double-spend protection.
        let err = state.apply(&tx);
        assert!(err.is_err(), "re-applying same transaction must fail (double-spend)");
    }

    /// Two-input two-output transaction: stresses the multi-note conservation proof
    /// and ensures two membership + ownership proofs are generated and verified.
    #[test]
    fn two_input_two_output_lifecycle() {
        let seed_a = MasterSeed::from_bytes([0xAAu8; 32]);
        let seed_b = MasterSeed::from_bytes([0xBBu8; 32]);
        let sk_a:  [u8; 32] = seed_a.spend_key().0;
        let nk_a:  [u8; 32] = seed_a.nullifier_key().0;
        let sk_b:  [u8; 32] = seed_b.spend_key().0;
        let nk_b:  [u8; 32] = seed_b.nullifier_key().0;

        let rho_a = [0x01u8; 32];
        let rho_b = [0x02u8; 32];
        let note_a = Note::new(600, note::owner_commitment(&sk_a, &rho_a), rho_a, [0u8; 32]);
        let note_b = Note::new(400, note::owner_commitment(&sk_b, &rho_b), rho_b, [1u8; 32]);

        let mut tree = MerkleTree::new();
        let idx_a = tree.insert_note(note_a.value, &note_a.commitment().0);
        let idx_b = tree.insert_note(note_b.value, &note_b.commitment().0);
        let mp_a = tree.prove(idx_a).unwrap();
        let mp_b = tree.prove(idx_b).unwrap();

        let inputs = vec![
            SpendInfo { note: note_a, spend_key: sk_a, nullifier_key: nk_a, merkle_proof: mp_a },
            SpendInfo { note: note_b, spend_key: sk_b, nullifier_key: nk_b, merkle_proof: mp_b },
        ];

        // 600 + 400 − 500 − 450 = 50 fee
        let bundle = prove_transaction(&inputs, &[500, 450], 50);
        let tx = build_transaction(
            &inputs,
            vec![[0xC0u8; 64], [0xC1u8; 64]],
            vec![dummy_encrypted(), dummy_encrypted()],
            bundle,
            vec![500u64, 450u64],
            50,
        );

        tx.validate_structure().expect("tx structure valid");
        assert_eq!(tx.nullifiers.len(),         2);
        assert_eq!(tx.output_commitments.len(), 2);

        let decoded = TransactionProof::decode(&tx.proof).expect("decode ok");
        verify_transaction(&inputs, 50, &decoded).expect("proof verifies");

        let mut state = LedgerState::new();
        state.apply(&tx).expect("apply ok");
        assert_eq!(state.note_count(), 2);

        // Both nullifiers recorded.
        for nf_bytes in &tx.nullifiers {
            assert!(state.nullifiers.contains(&Nullifier(*nf_bytes)));
        }
    }
}

#[cfg(test)]
mod chain_reorg {
    use asterias_consensus::{
        block::{Block, BlockHeader, BLOCK_VERSION, compute_tx_root, make_coinbase_tx},
        chain::Chain,
        fork_choice::select_chain,
    };
    use asterias_ledger::transaction::{EncryptedNote, Transaction};

    fn dummy_enc() -> EncryptedNote {
        EncryptedNote { kem_ciphertext: vec![0u8; 1568], nonce: [0u8; 12], aead_ciphertext: vec![0u8; 32] }
    }

    fn make_tx(nf: [u8; 32], oc: [u8; 64]) -> Transaction {
        Transaction::new([0u8; 32], vec![nf], vec![oc], vec![dummy_enc()], vec![], 0)
    }

    /// Build a valid block: coinbase first, then `user_txs`.
    fn next_block(chain: &Chain, user_txs: Vec<Transaction>, timestamp: u64) -> Block {
        let next_height = chain.height() + 1;
        let mut txs = vec![make_coinbase_tx(next_height)];
        txs.extend(user_txs);
        let tx_root = compute_tx_root(&txs);
        Block {
            header: BlockHeader {
                version:   BLOCK_VERSION,
                height:    next_height,
                prev_hash: chain.tip_hash(),
                tx_root,
                timestamp,
                nonce: 0,
            },
            transactions: txs,
        }
    }

    /// Fork-choice selects the longer chain (3 blocks beats 2 blocks).
    #[test]
    fn fork_choice_selects_longer_chain() {
        let mut short = Chain::new();
        let mut long  = Chain::new();

        // Both share genesis (height 0).  Advance each independently.
        short.apply_block(next_block(&short, vec![], 1)).unwrap();
        short.apply_block(next_block(&short, vec![], 2)).unwrap();

        long.apply_block(next_block(&long, vec![], 1)).unwrap();
        long.apply_block(next_block(&long, vec![], 2)).unwrap();
        long.apply_block(next_block(&long, vec![], 3)).unwrap();

        let winner = select_chain(&[short, long]).unwrap();
        assert_eq!(winner, 1); // long wins
    }

    /// Replay (from_blocks) produces identical chain state.
    #[test]
    fn replay_produces_identical_state() {
        let mut chain = Chain::new();
        chain.apply_block(next_block(&chain, vec![make_tx([0x01u8; 32], [0xAAu8; 64])], 1)).unwrap();
        chain.apply_block(next_block(&chain, vec![make_tx([0x02u8; 32], [0xBBu8; 64])], 2)).unwrap();

        let replayed = Chain::from_blocks(chain.blocks().to_vec()).unwrap();

        assert_eq!(replayed.height(),       chain.height());
        assert_eq!(replayed.tip_hash(),     chain.tip_hash());
        assert_eq!(replayed.ledger().note_count(), chain.ledger().note_count());
    }

    /// Reorg: replace a 2-block fork with a 3-block fork.
    /// The new chain has different transactions; its ledger state must reflect only
    /// the transactions from the winning fork.
    #[test]
    fn reorg_replaces_state_with_winning_fork() {
        // Fork A: 2 blocks, nullifier A spent.
        let mut fork_a = Chain::new();
        let nf_a = [0xAAu8; 32];
        fork_a.apply_block(next_block(&fork_a, vec![make_tx(nf_a, [0xAAu8; 64])], 1)).unwrap();
        fork_a.apply_block(next_block(&fork_a, vec![], 2)).unwrap();

        // Fork B: 3 blocks, different nullifier, same genesis.
        let mut fork_b = Chain::new();
        let nf_b = [0xBBu8; 32];
        fork_b.apply_block(next_block(&fork_b, vec![make_tx(nf_b, [0xBBu8; 64])], 1)).unwrap();
        fork_b.apply_block(next_block(&fork_b, vec![], 2)).unwrap();
        fork_b.apply_block(next_block(&fork_b, vec![], 3)).unwrap();

        // Fork B is longer (height 3 > 2) — rebuild canonical from its blocks.
        assert!(fork_b.height() > fork_a.height());
        let canonical = Chain::from_blocks(fork_b.blocks().to_vec()).unwrap();

        // Fork A's nullifier must NOT appear in the canonical ledger.
        use asterias_crypto::nullifier::Nullifier;
        assert!(!canonical.ledger().nullifiers.contains(&Nullifier(nf_a)));
        // Fork B's nullifier MUST appear.
        assert!(canonical.ledger().nullifiers.contains(&Nullifier(nf_b)));
        assert_eq!(canonical.height(), 3);
    }

    /// Double-spend across blocks in the same chain is rejected.
    #[test]
    fn double_spend_across_blocks_rejected() {
        let mut chain = Chain::new();
        let nf = [0x42u8; 32];
        chain.apply_block(next_block(&chain, vec![make_tx(nf, [0xAAu8; 64])], 1)).unwrap();
        let bad = next_block(&chain, vec![make_tx(nf, [0xBBu8; 64])], 2);
        assert!(chain.apply_block(bad).is_err());
        // State unchanged after failure.
        assert_eq!(chain.height(), 1);
    }
}

#[cfg(test)]
mod network_propagation {
    use asterias_network::{
        message::{Message, PeerId},
        peer::PeerInfo,
        propagation::Node,
        sync::sync_from,
    };

    fn pid(b: u8) -> PeerId { PeerId([b; 32]) }

    fn connected_pair() -> (Node, Node) {
        let mut a = Node::new(pid(0xAA));
        let mut b = Node::new(pid(0xBB));
        a.add_peer(PeerInfo { id: b.id.clone(), height: 0, tip_hash: b.tip_hash() });
        b.add_peer(PeerInfo { id: a.id.clone(), height: 0, tip_hash: a.tip_hash() });
        (a, b)
    }

    /// Mine on A, deliver BlockAnnounce → BlockRequest → BlockResponse to B.
    /// B should end up at the same height and tip as A.
    #[test]
    fn block_propagates_via_messages() {
        let (mut a, mut b) = connected_pair();

        let (block, mut outbox) = a.mine_block(1).unwrap();
        assert_eq!(outbox.len(), 1);

        // B receives the announce, produces a BlockRequest.
        let (_, announce) = outbox.remove(0);
        let mut replies = b.handle(a.id.clone(), announce);
        assert_eq!(replies.len(), 1);
        assert!(matches!(replies[0].1, Message::BlockRequest { .. }));

        // A responds with the block.
        let (_, request) = replies.remove(0);
        let hash = match request { Message::BlockRequest { hash } => hash, _ => panic!() };
        let response = Message::BlockResponse { block: Some(block) };
        b.handle(a.id.clone(), response);

        assert_eq!(b.height(), 1);
        assert_eq!(b.tip_hash(), a.tip_hash());
        let _ = hash;
    }

    /// sync_from drives sequential block download from a node that is 3 blocks ahead.
    #[test]
    fn sync_three_blocks() {
        let mut leader = Node::new(pid(0xAA));
        leader.mine_block(1).unwrap();
        leader.mine_block(2).unwrap();
        leader.mine_block(3).unwrap();

        let mut follower = Node::new(pid(0xBB));
        let applied = sync_from(&mut follower, &leader).unwrap();

        assert_eq!(applied, 3);
        assert_eq!(follower.height(), leader.height());
        assert_eq!(follower.tip_hash(), leader.tip_hash());
    }

    /// Two nodes diverge, then the behind node syncs from the longer chain.
    #[test]
    fn diverge_then_sync() {
        let mut a = Node::new(pid(0xAA));
        let mut b = Node::new(pid(0xBB));

        // Both mine one block independently (different timestamps → different blocks).
        a.mine_block(1).unwrap();
        b.mine_block(2).unwrap();

        // A mines two more (now height 3).
        a.mine_block(2).unwrap();
        a.mine_block(3).unwrap();

        // B syncs from A: B must rebuild on A's chain.
        // Since they diverge at height 1, we simulate a reorg:
        // rebuild B's chain from A's blocks.
        use asterias_consensus::chain::Chain;
        *b.chain_mut() = Chain::from_blocks(a.chain().blocks().to_vec()).unwrap();

        assert_eq!(b.height(), 3);
        assert_eq!(b.tip_hash(), a.tip_hash());
    }

    /// Adversarial: delivering the same block twice must not corrupt state.
    #[test]
    fn duplicate_block_ignored() {
        let (mut a, mut b) = connected_pair();
        let (block, _) = a.mine_block(1).unwrap();

        b.handle(a.id.clone(), Message::BlockResponse { block: Some(block.clone()) });
        assert_eq!(b.height(), 1);

        // Deliver same block again — height must stay at 1.
        b.handle(a.id.clone(), Message::BlockResponse { block: Some(block) });
        assert_eq!(b.height(), 1);
    }
}
