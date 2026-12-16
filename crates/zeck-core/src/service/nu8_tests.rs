use std::{convert::Infallible, sync::Arc};

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use secrecy::{SecretString, SecretVec};
use tokio::sync::Mutex;
use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};
use zcash_client_backend::{
    data_api::{
        chain::{error::Error as ChainError, scan_cached_blocks, BlockSource, ChainState},
        Account, AccountBirthday, WalletRead, WalletWrite,
    },
    proto::compact_formats::{CompactBlock, CompactTx, TxOut},
};
use zcash_keys::address::TransparentReceiver;
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    PoolType,
};
use zcash_transparent::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
};

use super::{build_exact_sweep_proposal, ExactSweepLeg};
use crate::{
    derivation::{
        derive_accounts_from_seed, legacy_transparent_account_key_from_seed,
        legacy_transparent_pubkey,
    },
    error::ZeckError,
    key_source::SeedKeySource,
    models::{
        AddressScope, ProposedTxKind, RuntimeScanConfig, ScanHandle, ScanPhase, SweepRequest,
        ZeckNetwork,
    },
    scan::{
        refresh_scan_progress, ScanTaskState, TrackedAccount, TrackedSpendAuthority,
        TrackedTransparentKey,
    },
    workspace::{consensus_network, open_wallet_db, RecoveryWorkspace},
};

struct ShieldingFixtureBlock(CompactBlock);

impl BlockSource for ShieldingFixtureBlock {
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

#[tokio::test]
async fn funded_hd_shielding_at_nu8_requires_an_orchard_destination_for_follow_up() {
    const FUNDED_ZATOSHIS: u64 = 1_000_000;
    const FUNDING_TXID: [u8; 32] = [0x27; 32];

    let network = ZeckNetwork::Testnet;
    let params = consensus_network(network);
    let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let tip = activation - 1;
    let prev_hash = BlockHash([0x25; 32]);
    let prior_state = ChainState::empty(tip - 1, prev_hash);
    let birthday = AccountBirthday::from_parts(prior_state.clone(), None);
    let dir = tempfile::tempdir().unwrap();
    let runtime = RuntimeScanConfig {
        key_source: Arc::new(SeedKeySource::new(SecretString::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                .to_owned(),
        ))),
        birthday: tip.into(),
        num_accounts: Some(1),
        gap_limit: 1,
        transparent_scan: None,
        lightwalletd_url: "http://127.0.0.1:1".to_owned(),
        confirmation_sources: vec![],
        data_dir: dir.path().join("recovery"),
        network,
        label: String::new(),
    };
    let workspace = RecoveryWorkspace::from_runtime(&runtime).unwrap();
    workspace
        .initialize_from_source(network, runtime.key_source.as_ref())
        .unwrap();
    let seed = runtime.key_source.wallet_seed().unwrap().unwrap();
    let account_key = legacy_transparent_account_key_from_seed(network, &seed).unwrap();
    let pubkey = legacy_transparent_pubkey(&account_key, AddressScope::External, 0).unwrap();
    let address = TransparentAddress::from_pubkey(&pubkey);
    let Script(script) = address.script().into();
    let mut db = open_wallet_db(workspace.wallet_db_path(), params).unwrap();
    let (account, _) = db
        .import_account_hd(
            "funded HD fixture",
            &SecretVec::new(seed.to_vec()),
            zip32::AccountId::ZERO,
            &birthday,
            None,
        )
        .unwrap();
    let account_id = account.id();
    if !db
        .get_transparent_receivers(account_id, true, true)
        .unwrap()
        .contains_key(&TransparentReceiver::Legacy(address))
    {
        db.import_standalone_transparent_pubkey(account_id, pubkey)
            .unwrap();
    }
    db.update_chain_tip(tip).unwrap();
    let block = ShieldingFixtureBlock(CompactBlock {
        height: tip.into(),
        hash: vec![0x26; 32],
        prev_hash: prev_hash.0.to_vec(),
        chain_metadata: Some(Default::default()),
        vtx: vec![CompactTx {
            index: 1,
            txid: FUNDING_TXID.to_vec(),
            vout: vec![TxOut {
                value: FUNDED_ZATOSHIS,
                script_pub_key: script.0,
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    scan_cached_blocks(&params, &block, &mut db, tip, &prior_state, 1).unwrap();
    drop(db);

    let mut state = ScanTaskState::new(ScanHandle::new());
    state.tracked_accounts.push(TrackedAccount {
        wallet_account_id: account_id,
        derived: derive_accounts_from_seed(&seed, network, 1)
            .unwrap()
            .remove(0),
        transparent_receivers: vec![address],
        standalone_transparent_receivers: vec![],
        transparent_key_coordinates: vec![TrackedTransparentKey {
            address,
            scope: AddressScope::External,
            index: 0,
        }],
        spend_authority: TrackedSpendAuthority::Hd { zip32_index: 0 },
    });
    let state = Arc::new(Mutex::new(state));
    refresh_scan_progress(&state, &workspace, network, runtime.birthday)
        .await
        .unwrap();
    let mut state = state.lock().await;
    state.progress.phase = ScanPhase::Complete;
    assert_eq!(state.progress.synced_to_height, Some(tip.into()));
    assert_eq!(
        state.progress.accounts[0].transparent_zatoshis,
        FUNDED_ZATOSHIS
    );
    assert_eq!(state.progress.accounts[0].transparent_utxo_count, 1);
    assert!(state.standalone_transparent_balances.is_empty());

    let plan_for = |receiver| {
        let destination = Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
            .unwrap()
            .encode(&params.network_type());
        build_exact_sweep_proposal(
            &state.progress,
            &state.tracked_accounts,
            &state.standalone_transparent_balances,
            &SweepRequest {
                destination,
                memo: None,
                max_fee_zatoshis: None,
                donation_rate: None,
                donor_email: None,
            },
            network,
            &workspace,
        )
    };

    let sapling = sapling_crypto::zip32::ExtendedSpendingKey::master(&[0x28; 32])
        .unwrap()
        .default_address()
        .1;
    assert!(matches!(
        plan_for(Receiver::Sapling(sapling.to_bytes())),
        Err(ZeckError::InvalidAddress(reason)) if reason.contains("Orchard")
    ));

    let orchard = FullViewingKey::from(&SpendingKey::from_bytes([0x29; 32]).unwrap())
        .address_at(0u32, Scope::External);
    let plan = plan_for(Receiver::Orchard(orchard.to_raw_address_bytes())).unwrap();
    let [ExactSweepLeg::HdShield { proposal, .. }] = plan.legs.as_slice() else {
        panic!("expected an HD shielding proposal");
    };
    assert_eq!(BlockHeight::from(proposal.min_target_height()), activation);
    let step = proposal.steps().first();
    assert!(step.is_shielding());
    assert_eq!(step.transparent_inputs().len(), 1);
    assert_eq!(
        step.transparent_inputs()[0].outpoint(),
        &OutPoint::new(FUNDING_TXID, 0)
    );
    let [change] = step.balance().proposed_change() else {
        panic!("expected a single shielding output");
    };
    assert_eq!(change.output_pool(), PoolType::IRONWOOD);

    let quote = plan.quote;
    assert!(quote.follow_up_review_required);
    assert_eq!(quote.net_received_zatoshis, 0);
    assert_eq!(quote.transactions.len(), 1);
    assert_eq!(
        quote.transactions[0].kind,
        ProposedTxKind::ShieldTransparent
    );
    assert_eq!(quote.transactions[0].gross_zatoshis, FUNDED_ZATOSHIS);
    assert_eq!(
        quote.transactions[0].net_zatoshis,
        change.value().into_u64()
    );
}
