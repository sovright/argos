use std::{convert::Infallible, sync::Arc};

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use rand::{rngs::StdRng, SeedableRng};
use sapling_crypto::{
    builder::{Builder, BundleType},
    note_encryption::{Zip212Enforcement, COMPACT_NOTE_SIZE},
    value::NoteValue,
    Anchor, PaymentAddress,
};
use secrecy::{SecretString, SecretVec};
use tokio::sync::Mutex;
use zcash_address::unified::{
    Address, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem,
};
use zcash_client_backend::{
    data_api::{
        chain::{error::Error as ChainError, scan_cached_blocks, BlockSource, ChainState},
        wallet::{create_proposed_transactions, SpendingKeys},
        Account, AccountBirthday, WalletRead, WalletWrite,
    },
    proto::compact_formats::{
        ChainMetadata, CompactBlock, CompactOrchardAction, CompactSaplingOutput, CompactTx, TxOut,
    },
    wallet::OvkPolicy,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::{address::TransparentReceiver, keys::UnifiedSpendingKey};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxVersion},
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
    PoolType,
};
use zcash_transparent::{
    address::{Script, TransparentAddress},
    bundle::{pq, OutPoint},
};

use super::{build_exact_sweep_proposal, ExactSweepLeg, ExactSweepPlan};
use crate::{
    derivation::{
        derive_accounts_from_seed, legacy_transparent_account_key_from_seed,
        legacy_transparent_pubkey,
    },
    error::{ZeckError, ZeckResult},
    key_source::SeedKeySource,
    models::{
        AddressScope, ProposedTxKind, RuntimeScanConfig, ScanHandle, ScanPhase, SweepRequest,
        ZeckNetwork,
    },
    scan::{
        refresh_scan_progress, ScanTaskState, TrackedAccount, TrackedSpendAuthority,
        TrackedTransparentKey,
    },
    workspace::{consensus_network, open_wallet_db, wallet_rng, RecoveryWorkspace},
};

const NETWORK: ZeckNetwork = ZeckNetwork::Testnet;
const FUNDED_ZATOSHIS: u64 = 1_000_000;
const FUNDING_TXID: [u8; 32] = [0x27; 32];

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

enum Funding {
    Transparent(u64),
    Sapling,
    IronwoodWithSapling(u64),
}

struct FundedHdWallet {
    _dir: tempfile::TempDir,
    workspace: RecoveryWorkspace,
    state: ScanTaskState,
    spending_key: UnifiedSpendingKey,
    activation: BlockHeight,
}

impl FundedHdWallet {
    async fn new(funding: Funding) -> Self {
        let params = consensus_network(NETWORK);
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
            network: NETWORK,
            label: String::new(),
        };
        let workspace = RecoveryWorkspace::from_runtime(&runtime).unwrap();
        workspace
            .initialize_from_source(NETWORK, runtime.key_source.as_ref())
            .unwrap();
        let seed = runtime.key_source.wallet_seed().unwrap().unwrap();
        let account_key = legacy_transparent_account_key_from_seed(NETWORK, &seed).unwrap();
        let pubkey = legacy_transparent_pubkey(&account_key, AddressScope::External, 0).unwrap();
        let address = TransparentAddress::from_pubkey(&pubkey);
        let mut db = open_wallet_db(workspace.wallet_db_path(), params).unwrap();
        let (account, spending_key) = db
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
        let mut funding_tx = CompactTx {
            index: 1,
            txid: FUNDING_TXID.to_vec(),
            ..Default::default()
        };
        match funding {
            Funding::Transparent(value) => {
                let Script(script) = address.script().into();
                funding_tx.vout.push(TxOut {
                    value,
                    script_pub_key: script.0,
                });
            }
            Funding::Sapling => {
                let recipient = spending_key.sapling().unwrap().default_address().1;
                funding_tx.outputs = sapling_funding_outputs(recipient, FUNDED_ZATOSHIS);
            }
            Funding::IronwoodWithSapling(value) => {
                let sapling = spending_key.sapling().unwrap().default_address().1;
                funding_tx.outputs = sapling_funding_outputs(sapling, value);
                let orchard = FullViewingKey::from(spending_key.orchard().unwrap())
                    .address_at(0u32, Scope::External);
                funding_tx.ironwood_actions = ironwood_funding_actions(orchard);
            }
        }
        let block = FundingBlock(CompactBlock {
            height: tip.into(),
            hash: vec![0x26; 32],
            prev_hash: prev_hash.0.to_vec(),
            chain_metadata: Some(ChainMetadata {
                sapling_commitment_tree_size: funding_tx.outputs.len().try_into().unwrap(),
                ironwood_commitment_tree_size: funding_tx
                    .ironwood_actions
                    .len()
                    .try_into()
                    .unwrap(),
                ..Default::default()
            }),
            vtx: vec![funding_tx],
            ..Default::default()
        });
        db.update_chain_tip(tip).unwrap();
        scan_cached_blocks(&params, &block, &mut db, tip, &prior_state, 1).unwrap();
        drop(db);

        let mut state = ScanTaskState::new(ScanHandle::new());
        state.tracked_accounts.push(TrackedAccount {
            wallet_account_id: account_id,
            derived: derive_accounts_from_seed(&seed, NETWORK, 1)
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
        refresh_scan_progress(&state, &workspace, NETWORK, runtime.birthday)
            .await
            .unwrap();
        let mut state = Arc::into_inner(state).unwrap().into_inner();
        state.progress.phase = ScanPhase::Complete;
        assert_eq!(state.progress.synced_to_height, Some(tip.into()));
        let expected = match funding {
            Funding::Transparent(value) => value,
            Funding::Sapling => FUNDED_ZATOSHIS,
            Funding::IronwoodWithSapling(value) => FUNDED_ZATOSHIS + value,
        };
        assert_eq!(state.progress.accounts[0].total_zatoshis, expected);
        assert!(state.standalone_transparent_balances.is_empty());
        Self {
            _dir: dir,
            workspace,
            state,
            spending_key,
            activation,
        }
    }

    fn plan(&self, destination: String, memo: Option<&str>) -> ZeckResult<ExactSweepPlan> {
        build_exact_sweep_proposal(
            &self.state.progress,
            &self.state.tracked_accounts,
            &self.state.standalone_transparent_balances,
            &SweepRequest {
                destination,
                memo: memo.map(str::to_owned),
                max_fee_zatoshis: None,
                donation_rate: None,
                donor_email: None,
            },
            NETWORK,
            &self.workspace,
        )
    }
}

// The synthetic block carries the actual Sapling note ciphertext and commitments
// required for the wallet scanner to find the note and build its witness.
fn sapling_funding_outputs(recipient: PaymentAddress, value: u64) -> Vec<CompactSaplingOutput> {
    let mut builder = Builder::new(
        Zip212Enforcement::On,
        BundleType::DEFAULT,
        Anchor::empty_tree(),
    );
    builder
        .add_output(
            None,
            recipient,
            NoteValue::from_raw(value),
            MemoBytes::empty().into_bytes(),
        )
        .unwrap();
    let (bundle, _) = builder
        .build_for_pczt(StdRng::from_seed([0x34; 32]))
        .unwrap();
    bundle
        .outputs()
        .iter()
        .map(|output| CompactSaplingOutput {
            cmu: output.cmu().to_bytes().to_vec(),
            ephemeral_key: output.ephemeral_key().as_ref().to_vec(),
            ciphertext: output.enc_ciphertext()[..COMPACT_NOTE_SIZE].to_vec(),
        })
        .collect()
}

fn ironwood_funding_actions(recipient: orchard::Address) -> Vec<CompactOrchardAction> {
    let version = orchard::bundle::BundleVersion::ironwood_v3();
    let mut builder = orchard::builder::Builder::new(
        orchard::builder::BundleType::DEFAULT,
        version,
        version.default_flags(),
        orchard::Anchor::empty_tree(),
    )
    .unwrap();
    builder
        .add_output(
            None,
            recipient,
            orchard::value::NoteValue::from_raw(FUNDED_ZATOSHIS),
            MemoBytes::empty().into_bytes(),
        )
        .unwrap();
    let (bundle, _) = builder
        .build_for_pczt(StdRng::from_seed([0x35; 32]))
        .unwrap();
    bundle
        .actions()
        .iter()
        .map(|action| {
            let encrypted = action.output().encrypted_note();
            CompactOrchardAction {
                nullifier: action.spend().nullifier().to_bytes().to_vec(),
                cmx: action.output().cmx().to_bytes().to_vec(),
                ephemeral_key: encrypted.epk_bytes.to_vec(),
                ciphertext: encrypted.enc_ciphertext.0
                    [..orchard::note_encryption::COMPACT_NOTE_SIZE]
                    .to_vec(),
            }
        })
        .collect()
}

fn destination(receiver: Receiver, revision: Revision) -> String {
    Address::try_from_items(revision, vec![Uitem::Data(receiver)])
        .unwrap()
        .encode(&consensus_network(NETWORK).network_type())
}

fn pq_destination() -> (String, pq::Commitment) {
    let key = pq::bonsai::PublicKey::from_array([0x37; pq::BONSAI_PUBLIC_KEY_BYTES]);
    let commitment = pq::Commitment::from_body(&key.single_key_body());
    let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, *commitment.as_bytes());
    (
        destination(Receiver::PqP2sh(receiver), Revision::R2),
        commitment,
    )
}

#[tokio::test]
async fn funded_hd_shielding_at_nu8_requires_a_supported_destination_for_follow_up() {
    let wallet = FundedHdWallet::new(Funding::Transparent(FUNDED_ZATOSHIS)).await;
    assert_eq!(
        wallet.state.progress.accounts[0].transparent_zatoshis,
        FUNDED_ZATOSHIS
    );
    assert_eq!(wallet.state.progress.accounts[0].transparent_utxo_count, 1);

    let sapling = sapling_crypto::zip32::ExtendedSpendingKey::master(&[0x28; 32])
        .unwrap()
        .default_address()
        .1;
    assert!(matches!(
        wallet.plan(destination(Receiver::Sapling(sapling.to_bytes()), Revision::R0), None),
        Err(ZeckError::InvalidAddress(reason)) if reason.contains("Orchard")
    ));

    let orchard = FullViewingKey::from(&SpendingKey::from_bytes([0x29; 32]).unwrap())
        .address_at(0u32, Scope::External);
    let orchard_destination = destination(
        Receiver::Orchard(orchard.to_raw_address_bytes()),
        Revision::R0,
    );
    let (pq_destination, _) = pq_destination();
    assert!(matches!(
        wallet.plan(pq_destination.clone(), Some("recovery")),
        Err(ZeckError::InvalidMemo(_))
    ));
    for recipient in [orchard_destination, pq_destination] {
        let plan = wallet.plan(recipient, None).unwrap();
        let [ExactSweepLeg::HdShield { proposal, .. }] = plan.legs.as_slice() else {
            panic!("expected an HD shielding proposal");
        };
        assert_eq!(
            BlockHeight::from(proposal.min_target_height()),
            wallet.activation
        );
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
}

#[tokio::test]
async fn pq_follow_up_must_clear_its_fee_and_relay_minimum_before_shielding() {
    // One P2PKH input plus two Ironwood actions costs 3,000 zats.
    for (value, eligible) in [(7_056, false), (7_057, true)] {
        let wallet = FundedHdWallet::new(Funding::Transparent(value)).await;
        let plan = wallet.plan(pq_destination().0, None).unwrap();
        assert!(plan.quote.destination_is_pq_p2sh);
        assert_eq!(plan.quote.follow_up_review_required, eligible);
        assert_eq!(plan.legs.len(), usize::from(eligible));
        if !eligible {
            assert_eq!(plan.quote.total_fee_zatoshis, 0);
            assert!(plan.quote.skipped_accounts[0].reason.contains("4057"));
        }
    }
}

#[tokio::test]
async fn excluded_pq_inputs_stay_visible_in_a_payable_hd_review() {
    let mut wallet = FundedHdWallet::new(Funding::Sapling).await;
    let excluded = crate::models::SkippedSweepAccount {
        account_index: 0,
        gross_zatoshis: 35_000,
        reason: "Unsupported post-quantum transparent funds.".to_owned(),
    };
    wallet
        .state
        .progress
        .summary
        .as_mut()
        .unwrap()
        .excluded_pq_funds
        .push(excluded.clone());
    let quote = wallet.plan(pq_destination().0, None).unwrap().quote;
    assert_eq!(quote.skipped_accounts, [excluded]);
    assert_eq!(quote.transactions.len(), 1);
    assert_eq!(quote.total_send_zatoshis, FUNDED_ZATOSHIS);
    assert_eq!(quote.net_received_zatoshis, FUNDED_ZATOSHIS - 4_000);
}

#[tokio::test]
async fn pq_dust_on_a_standalone_leg_does_not_hide_a_payable_hd_sweep() {
    let mut wallet = FundedHdWallet::new(Funding::Sapling).await;
    let row = &mut wallet.state.progress.accounts[0];
    row.transparent_zatoshis = 2_056;
    row.transparent_utxo_count = 1;
    row.total_zatoshis += 2_056;
    wallet.state.standalone_transparent_balances.insert(
        0,
        crate::scan::StandaloneTransparentBalance {
            zatoshis: 2_056,
            utxo_count: 1,
        },
    );
    let plan = wallet.plan(pq_destination().0, None).unwrap();
    assert!(matches!(
        plan.legs.as_slice(),
        [ExactSweepLeg::HdSend { .. }]
    ));
    assert!(plan.direct_account_index.is_none());
    assert_eq!(plan.quote.skipped_accounts.len(), 1);
    assert_eq!(plan.quote.skipped_accounts[0].gross_zatoshis, 2_056);
    assert_eq!(plan.quote.net_received_zatoshis, FUNDED_ZATOSHIS - 4_000);
}

#[tokio::test]
async fn hd_skip_does_not_include_a_payable_standalone_balance() {
    // Above the marginal fee, so SQLite includes it, but insufficient to shield.
    let mut wallet = FundedHdWallet::new(Funding::Transparent(2_000)).await;
    let row = &mut wallet.state.progress.accounts[0];
    row.transparent_zatoshis += 100_000;
    row.transparent_utxo_count += 1;
    row.total_zatoshis += 100_000;
    wallet.state.standalone_transparent_balances.insert(
        0,
        crate::scan::StandaloneTransparentBalance {
            zatoshis: 100_000,
            utxo_count: 1,
        },
    );
    let plan = wallet.plan(pq_destination().0, None).unwrap();
    assert_eq!(plan.direct_account_index, Some(0));
    assert_eq!(plan.quote.total_send_zatoshis, 100_000);
    assert_eq!(plan.quote.skipped_accounts.len(), 1);
    assert_eq!(plan.quote.skipped_accounts[0].gross_zatoshis, 2_000);
}

#[tokio::test]
async fn hd_review_skips_only_the_uneconomic_sapling_partition_at_nu8() {
    let wallet = FundedHdWallet::new(Funding::IronwoodWithSapling(3_000)).await;
    let orchard = FullViewingKey::from(&SpendingKey::from_bytes([0x29; 32]).unwrap())
        .address_at(0u32, Scope::External);
    let shielded = destination(
        Receiver::Orchard(orchard.to_raw_address_bytes()),
        Revision::R0,
    );
    for (recipient, fee) in [(shielded, 2_000), (pq_destination().0, 4_000)] {
        let plan = wallet.plan(recipient, None).unwrap();
        let [ExactSweepLeg::HdSend { proposal, .. }] = plan.legs.as_slice() else {
            panic!("expected only the Ironwood withdrawal");
        };
        assert_eq!(
            BlockHeight::from(proposal.min_target_height()),
            wallet.activation
        );
        assert_eq!(proposal.steps().len(), 1);
        let step = proposal.steps().first();
        assert_eq!(step.input_count_in_pool(PoolType::IRONWOOD), 1);
        assert!(!step.input_in_pool(PoolType::SAPLING));
        let [skipped] = plan.quote.skipped_accounts.as_slice() else {
            panic!("expected the skipped Sapling notes");
        };
        assert_eq!(skipped.account_index, 0);
        assert_eq!(skipped.gross_zatoshis, 3_000);
        assert!(skipped.reason.contains("Sapling"));
        assert_eq!(plan.quote.total_send_zatoshis, FUNDED_ZATOSHIS);
        assert_eq!(plan.quote.total_fee_zatoshis, fee);
        assert_eq!(plan.quote.net_received_zatoshis, FUNDED_ZATOSHIS - fee);
    }
}

#[tokio::test]
async fn pq_hd_review_prices_the_recipient_and_shielded_donation_together() {
    let wallet = FundedHdWallet::new(Funding::Sapling).await;
    let params = consensus_network(NETWORK);
    let mut db = open_wallet_db(wallet.workspace.wallet_db_path(), params).unwrap();
    let orchard = FullViewingKey::from(&SpendingKey::from_bytes([0x29; 32]).unwrap())
        .address_at(0u32, Scope::External);
    let donation = destination(
        Receiver::Orchard(orchard.to_raw_address_bytes()),
        Revision::R0,
    );
    let recipient = zcash_address::ZcashAddress::try_from_encoded(&pq_destination().0).unwrap();
    // Supply a synthetic donation address directly. Production testnet
    // disables donations, so no global settings or real addresses are used.
    let (bounded, donated) = super::propose_hd_send_max(
        &mut db,
        NETWORK,
        wallet.state.tracked_accounts[0].wallet_account_id,
        0,
        &recipient,
        None,
        &donation,
        Some(0.2),
        Some(MemoBytes::empty()),
    )
    .unwrap()
    .unwrap();
    assert!(bounded.skipped.is_empty());
    let proposal = bounded.proposal;
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
    assert_eq!(donated, 199_200);
    let step = proposal.steps().first();
    let payments = step.transaction_request().payments();
    assert_eq!(step.payment_pools()[&0], PoolType::IRONWOOD);
    assert_eq!(step.payment_pools()[&1], PoolType::TRANSPARENT);
    assert!(payments[&0].memo().is_some());
    assert!(payments[&1].memo().is_none());
    assert_eq!(payments[&1].recipient_address(), &recipient);
    let fee = super::proposal_fee_zatoshis(&proposal).unwrap();
    assert_eq!(fee, 6_000);
    assert_eq!(
        payments[&1].amount().unwrap().into_u64(),
        FUNDED_ZATOSHIS - donated - fee
    );
}

#[tokio::test]
async fn nu8_hd_send_max_pays_the_pq_script_without_a_memo() {
    // Two logical actions for the 42-byte PQ output, plus two padded Sapling outputs.
    const FEE: u64 = 4_000;
    let wallet = FundedHdWallet::new(Funding::Sapling).await;
    assert_eq!(
        wallet.state.progress.accounts[0].sapling_zatoshis,
        FUNDED_ZATOSHIS
    );
    let (recipient, commitment) = pq_destination();
    assert!(matches!(
        wallet.plan(recipient.clone(), Some("recovery")),
        Err(ZeckError::InvalidMemo(_))
    ));
    let plan = wallet.plan(recipient.clone(), None).unwrap();
    let [ExactSweepLeg::HdSend { proposal, .. }] = plan.legs.as_slice() else {
        panic!("expected an HD send-max proposal");
    };
    assert_eq!(
        BlockHeight::from(proposal.min_target_height()),
        wallet.activation
    );
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
    let step = proposal.steps().first();
    assert_eq!(step.payment_pools().get(&0), Some(&PoolType::TRANSPARENT));
    let payment = &step.transaction_request().payments()[&0];
    assert!(payment.memo().is_none());
    assert_eq!(
        payment.amount(),
        Zatoshis::from_u64(FUNDED_ZATOSHIS - FEE).ok()
    );

    assert!(!plan.quote.follow_up_review_required);
    assert_eq!(plan.quote.total_fee_zatoshis, FEE);
    assert_eq!(plan.quote.net_received_zatoshis, FUNDED_ZATOSHIS - FEE);
    assert!(plan.quote.warning.as_deref().unwrap().contains("public"));
    let [quoted] = plan.quote.transactions.as_slice() else {
        panic!("expected one quoted payment");
    };
    assert_eq!(quoted.destination, recipient);
    assert!(quoted.memo.is_none());

    let other = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0xab; 32]);
    let other_plan = wallet
        .plan(destination(Receiver::PqP2sh(other), Revision::R2), None)
        .unwrap();
    let [ExactSweepLeg::HdSend {
        proposal: other_proposal,
        ..
    }] = other_plan.legs.as_slice()
    else {
        panic!("expected an HD proposal to the alternative recipient");
    };
    let params = consensus_network(NETWORK);
    let mut db = open_wallet_db(wallet.workspace.wallet_db_path(), params).unwrap();
    let prover = LocalTxProver::bundled();
    let txids = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
        &mut db,
        &params,
        &SystemClock,
        &mut wallet_rng(),
        &prover,
        &prover,
        &SpendingKeys::new(wallet.spending_key, Default::default()),
        OvkPolicy::Sender,
        proposal,
        None,
    )
    .unwrap();
    assert_eq!(txids.len(), 1);
    let transaction = db.get_transaction(*txids.first()).unwrap().unwrap();
    let mut wire = Vec::new();
    transaction.write(&mut wire).unwrap();
    let parsed = Transaction::read_and_validate_v7_at(wire.as_slice(), &params, wallet.activation)
        .expect("extract a signed transaction targeted at NU8");
    assert_eq!(parsed.txid(), transaction.txid());
    crate::nu7_limits::verify_wallet_payment(&params, step, &parsed).unwrap();
    assert!(crate::nu7_limits::verify_wallet_payment(
        &params,
        other_proposal.steps().first(),
        &parsed
    )
    .is_err());
    assert_eq!(parsed.consensus_branch_id(), BranchId::Nu8);
    assert_eq!(
        parsed.fee_paid::<BalanceError, _>(|_| Ok(None)).unwrap(),
        Some(Zatoshis::const_from_u64(FEE))
    );
    let transparent = parsed.transparent_bundle().unwrap();
    assert_eq!(transparent.input_count(), 0);
    assert!(transparent.vout().is_empty());
    let [output] = transparent.pq_outputs() else {
        panic!("expected a single PQ output");
    };
    assert_eq!(*output.commitment(), commitment);
    assert_eq!(output.scheme(), pq::Scheme::BONSAI);
    assert_eq!(output.value().into_u64(), FUNDED_ZATOSHIS - FEE);
}
