//! Offline recovery of a synthetic pre-NU8 Sapling note at the NU8 boundary.

use std::convert::Infallible;

use argos_core::{
    argos_wallet_import::{keys::SaplingKey, ImportedKeys, Provenance},
    imported::register_imported_accounts,
    imported_sweep::build_imported_sapling_sweep,
    workspace::consensus_network,
    ZeckNetwork,
};
use rand::{rand_core::UnwrapErr, rngs::StdRng, rngs::SysRng, SeedableRng};
use sapling_crypto::{
    builder::{Builder, BundleType},
    keys::PreparedIncomingViewingKey,
    note_encryption::{try_sapling_note_decryption, Zip212Enforcement, COMPACT_NOTE_SIZE},
    value::NoteValue,
    zip32::ExtendedSpendingKey,
    Anchor, PaymentAddress,
};
use secrecy::Secret;
use zcash_address::{
    unified::{Address, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem},
    ZcashAddress,
};
use zcash_client_backend::{
    data_api::{
        chain::{error::Error as ChainError, scan_cached_blocks, BlockSource, ChainState},
        AccountBirthday, NullifierQuery, WalletRead, WalletWrite,
    },
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactSaplingOutput, CompactTx},
};
use zcash_client_sqlite::{util::SystemClock, wallet::init::init_wallet_db, WalletDb};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxVersion},
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
};
use zcash_transparent::bundle::pq::{bonsai, Commitment};
use zip32::Scope;

const FUNDED_ZATOSHIS: u64 = 1_000_000;

struct FundingBlock(CompactBlock);

impl BlockSource for FundingBlock {
    type Error = Infallible;

    fn with_blocks<F, E>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainError<E, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), ChainError<E, Self::Error>>,
    {
        assert_eq!(from_height, Some(self.0.height()));
        assert_eq!(limit, Some(1));
        with_block(self.0.clone())
    }
}

// The wallet scanner needs encrypted outputs and commitment metadata. The
// synthetic funding transaction itself never needs to be signed or proved.
fn funding_block(
    height: BlockHeight,
    prev_hash: BlockHash,
    recipient: PaymentAddress,
) -> FundingBlock {
    let mut builder = Builder::new(
        Zip212Enforcement::On,
        BundleType::DEFAULT,
        Anchor::empty_tree(),
    );
    builder
        .add_output(
            None,
            recipient,
            NoteValue::from_raw(FUNDED_ZATOSHIS),
            MemoBytes::empty().into_bytes(),
        )
        .unwrap();
    let (bundle, _) = builder
        .build_for_pczt(StdRng::from_seed([0x34; 32]))
        .unwrap();
    let outputs = bundle
        .outputs()
        .iter()
        .map(|output| CompactSaplingOutput {
            cmu: output.cmu().to_bytes().to_vec(),
            ephemeral_key: output.ephemeral_key().as_ref().to_vec(),
            ciphertext: output.enc_ciphertext()[..COMPACT_NOTE_SIZE].to_vec(),
        })
        .collect::<Vec<_>>();
    FundingBlock(CompactBlock {
        height: height.into(),
        hash: vec![0x12; 32],
        prev_hash: prev_hash.0.to_vec(),
        chain_metadata: Some(ChainMetadata {
            sapling_commitment_tree_size: outputs.len().try_into().unwrap(),
            orchard_commitment_tree_size: 0,
            ironwood_commitment_tree_size: 0,
        }),
        vtx: vec![CompactTx {
            index: 1,
            txid: vec![0x13; 32],
            outputs,
            ..Default::default()
        }],
        ..Default::default()
    })
}

#[test]
fn nu8_sweeps_a_scanned_sapling_note_to_a_sapling_receiver() {
    check_imported_sweep(SweepDestination::Sapling);
}

#[test]
fn nu8_sweeps_a_scanned_sapling_note_to_ironwood() {
    check_imported_sweep(SweepDestination::Ironwood);
}

#[test]
fn nu8_sweeps_a_scanned_sapling_note_to_a_pq_p2sh_only_address() {
    check_imported_sweep(SweepDestination::PqP2sh);
}

enum SweepDestination {
    Sapling,
    Ironwood,
    PqP2sh,
}

fn check_imported_sweep(target: SweepDestination) {
    let params = consensus_network(ZeckNetwork::Testnet);
    let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let funding_height = activation - 1;
    let prior_hash = BlockHash([0x11; 32]);
    let prior_state = ChainState::empty(funding_height - 1, prior_hash);
    let birthday = AccountBirthday::from_parts(prior_state.clone(), None);

    let source_key = ExtendedSpendingKey::master(&[0x21; 32]).unwrap();
    let keys = ImportedKeys {
        sapling: vec![SaplingKey {
            extsk: Secret::new(source_key.to_bytes().to_vec()),
            provenance: Provenance::Standalone,
            created_at: None,
        }],
        ..Default::default()
    };

    let dir = tempfile::tempdir().unwrap();
    let mut db = WalletDb::for_path(
        dir.path().join("wallet.sqlite"),
        params,
        SystemClock,
        UnwrapErr(SysRng),
    )
    .unwrap();
    init_wallet_db(&mut db, None).unwrap();
    let accounts = register_imported_accounts(&mut db, &keys, &birthday).unwrap();
    assert_eq!(accounts.len(), 1);
    let account = accounts[0].wallet_account_id;
    db.update_chain_tip(funding_height).unwrap();
    let block = funding_block(funding_height, prior_hash, source_key.default_address().1);
    let summary = scan_cached_blocks(&params, &block, &mut db, funding_height, &prior_state, 1)
        .expect("scan the encrypted Sapling funding output");
    assert_eq!(summary.received_sapling_note_count(), 1);
    let nullifiers = db.get_sapling_nullifiers(NullifierQuery::Unspent).unwrap();
    let [(funded_account, spent_note)] = nullifiers.as_slice() else {
        panic!("expected one tracked Sapling note");
    };
    assert_eq!(*funded_account, account);

    let recipient_key = ExtendedSpendingKey::master(&[0x22; 32]).unwrap();
    let recipient = recipient_key.default_address().1;
    let fvk = orchard::keys::FullViewingKey::from(
        &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
    );
    let orchard_recipient = fvk.address_at(0u32, orchard::keys::Scope::External);
    let body = bonsai::PublicKey::from_array([0x5a; bonsai::PUBLIC_KEY_BYTES]).single_key_body();
    let commitment = Commitment::from_body(&body);
    let pq_receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, *commitment.as_bytes());
    // Every spend has two padded Sapling outputs. Ironwood adds two actions,
    // and a 42-byte PQ transparent output costs two 34-byte ZIP 317 actions.
    let (revision, receiver, expected_version, expected_fee) = match target {
        SweepDestination::Sapling => (
            Revision::R0,
            Receiver::Sapling(recipient.to_bytes()),
            TxVersion::V6,
            2_000,
        ),
        SweepDestination::Ironwood => (
            Revision::R0,
            Receiver::Orchard(orchard_recipient.to_raw_address_bytes()),
            TxVersion::V6,
            4_000,
        ),
        SweepDestination::PqP2sh => (
            Revision::R2,
            Receiver::PqP2sh(pq_receiver),
            TxVersion::V7,
            4_000,
        ),
    };
    let ua = Address::try_from_items(revision, vec![Uitem::Data(receiver)])
        .unwrap()
        .encode(&params.network_type());
    let destination = ZcashAddress::try_from_encoded(&ua).unwrap();
    let expected_fee = Zatoshis::const_from_u64(expected_fee);
    let tx = build_imported_sapling_sweep(
        &mut db,
        &params,
        account,
        &source_key,
        &destination,
        &LocalTxProver::bundled(),
        Some(expected_fee.into_u64()),
        0,
    )
    .expect("prove, sign and extract the imported Sapling spend");

    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let parsed = Transaction::read(wire.as_slice(), BranchId::Nu7).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(parsed.consensus_branch_id(), BranchId::Nu8);
    assert_eq!(parsed.expiry_height(), activation + 120);
    assert_eq!(parsed.version(), expected_version);
    assert_eq!(
        parsed.fee_paid::<BalanceError, _>(|_| Ok(None)).unwrap(),
        Some(expected_fee)
    );

    let sapling = parsed.sapling_bundle().unwrap();
    assert_eq!(sapling.shielded_spends().len(), 1);
    assert_eq!(sapling.shielded_spends()[0].nullifier(), spent_note);
    if matches!(target, SweepDestination::PqP2sh) {
        let transparent = parsed
            .transparent_bundle()
            .expect("PQ transparent recipient");
        assert_eq!(transparent.input_count(), 0);
        assert!(transparent.vout().is_empty());
        let [output] = transparent.pq_outputs() else {
            panic!("expected exactly one PQ transparent output");
        };
        assert_eq!(output.scheme().to_byte(), pq_receiver.scheme().to_u8());
        assert_eq!(output.commitment().as_bytes(), pq_receiver.commitment());
        assert_eq!(
            output.value().into_u64(),
            FUNDED_ZATOSHIS - expected_fee.into_u64()
        );
        assert_eq!(parsed.fee_amount(), Some(expected_fee));
        return;
    }
    assert!(parsed.transparent_bundle().is_none());
    if matches!(target, SweepDestination::Ironwood) {
        let ironwood = parsed.ironwood_bundle().expect("Ironwood recipient");
        let notes =
            ironwood.decrypt_outputs_with_keys(&[fvk.to_ivk(orchard::keys::Scope::External)]);
        assert_eq!(notes.len(), 1);
        let (_, _, note, address, _) = &notes[0];
        assert_eq!(*address, orchard_recipient);
        assert_eq!(
            note.value().inner(),
            FUNDED_ZATOSHIS - expected_fee.into_u64()
        );
        return;
    }
    let ivk = recipient_key
        .to_diversifiable_full_viewing_key()
        .to_ivk(Scope::External);
    let ivk = PreparedIncomingViewingKey::new(&ivk);
    let notes: Vec<_> = sapling
        .shielded_outputs()
        .iter()
        .filter_map(|output| try_sapling_note_decryption(&ivk, output, Zip212Enforcement::On))
        .collect();
    let [(note, address, _)] = notes.as_slice() else {
        panic!("expected one output to decrypt for the recipient");
    };
    assert_eq!(*address, recipient);
    assert_eq!(
        note.value().inner(),
        FUNDED_ZATOSHIS - expected_fee.into_u64()
    );
}
