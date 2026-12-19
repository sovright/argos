//! Cancel a real two-account sweep after Zebra accepts its first transaction.
//! Reopen the same workspace and reconcile that receipt across activation.

use std::{path::Path, time::Duration};

use argos_core::{RecoveryService, ScanHandle, ScanPhase, SweepRequest, TxLifecycleState};
use bip0039::{English, Mnemonic};
use secrecy::SecretString;
use serde_json::json;
use zcash_keys::{encoding::AddressCodec, keys::sapling};
use zcash_protocol::{consensus::NetworkConstants, value::BalanceError};
use zip32::AccountId;

use super::{rpc, FUNDS, NU8};

const START: u32 = 32_494;

fn mnemonic() -> Mnemonic<English> {
    Mnemonic::from_entropy([0x42u8; 32]).unwrap()
}

pub(super) fn funding_addresses() -> [String; 2] {
    let seed = mnemonic().to_seed("");
    let params = super::private_network();
    [0u32, 1].map(|index| {
        sapling::spending_key(
            &seed,
            params.coin_type(),
            AccountId::try_from(index).unwrap(),
        )
        .unwrap()
        .to_diversifiable_full_viewing_key()
        .default_address()
        .1
        .encode(&params)
    })
}

async fn scan(service: &RecoveryService, dir: &Path) -> (ScanHandle, [u64; 2]) {
    let mut config = super::scan_config(dir);
    config.num_accounts = Some(2);
    let handle = service
        .start_scan(config, SecretString::new(mnemonic().into_phrase()))
        .await
        .unwrap();
    let progress = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let progress = service.get_scan_progress(&handle).await.unwrap();
            if progress.phase.is_terminal() {
                break progress;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("two-account scan timed out");
    assert_eq!(progress.phase, ScanPhase::Complete, "{:?}", progress.error);
    assert_eq!(progress.accounts.len(), 2);
    let balances = [0u32, 1].map(|index| {
        let account = progress
            .accounts
            .iter()
            .find(|a| a.account_index == index)
            .unwrap();
        assert_eq!(account.total_zatoshis, account.sapling_zatoshis);
        account.total_zatoshis
    });
    (handle, balances)
}

fn sweep(destination: String) -> SweepRequest {
    SweepRequest {
        destination,
        memo: None,
        max_fee_zatoshis: None,
        donation_rate: None,
        donor_email: None,
    }
}

async fn first_submission() -> String {
    loop {
        let pool = rpc("getrawmempool", json!([]));
        match pool.as_array().unwrap().as_slice() {
            [] => tokio::time::sleep(Duration::from_millis(500)).await,
            [txid] => return txid.as_str().unwrap().to_owned(),
            _ => panic!("multiple transactions reached Zebra before interruption: {pool}"),
        }
    }
}

fn verify_orchard_payment(txid: &str, expected: u64) -> u32 {
    let height = super::mined_height(txid);
    assert!((START + 1..NU8).contains(&height));
    // Even under NU7, an Orchard receiver is paid via the active Ironwood pool.
    let tx = super::hd::verify_received(txid, expected, height);
    let fee = tx
        .fee_paid::<BalanceError, _>(|_| Ok(None))
        .unwrap()
        .unwrap();
    assert_eq!(fee.into_u64(), FUNDS - expected);
    height
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires two funded Sapling accounts and an idle private Regtest tip at 32494"]
async fn interrupted_sweep_resumes_after_nu8() {
    super::require_tip(START).await;
    let dir = tempfile::tempdir().unwrap();
    let service = RecoveryService::new();
    let (handle, balances) = scan(&service, dir.path()).await;
    assert_eq!(balances, [FUNDS; 2]);
    let original = service
        .propose_sweep(&handle, sweep(super::orchard_destination()))
        .await
        .unwrap();
    let [first, remaining] = original.proposal.transactions.as_slice() else {
        panic!("expected a two-account NU7 review");
    };
    assert_ne!(first.source_account, remaining.source_account);
    assert_eq!([first.gross_zatoshis, remaining.gross_zatoshis], [FUNDS; 2]);
    assert_eq!(first.net_zatoshis, FUNDS - first.fee_zatoshis);
    assert_eq!(rpc("getrawmempool", json!([])), json!([]));

    // Dropping the losing future cancels execution. The pause before leg two
    // keeps the window open even if the first submission completes quickly.
    let txid = tokio::select! {
        result = service.execute_sweep_with_test_pause(&handle, &original.proposal_id, Duration::from_secs(900)) =>
            panic!("sweep finished before interruption: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(900), first_submission()) =>
            result.expect("no transaction reached the mempool"),
    };
    drop(service);
    assert_eq!(rpc("getrawmempool", json!([])), json!([txid]));
    super::mine_blocks(NU8 + 1 - START).await;
    let first_height = verify_orchard_payment(&txid, first.net_zatoshis);
    assert_eq!(rpc("getrawmempool", json!([])), json!([]));

    let service = RecoveryService::new();
    let (handle, _) = scan(&service, dir.path()).await;
    let receipts = service.reconcile_sweep(&handle).await.unwrap();
    let [receipt] = receipts.as_slice() else {
        panic!("expected one persisted receipt, got {receipts:?}");
    };
    assert_eq!(receipt.txid, txid);
    assert_eq!(
        receipt.status,
        TxLifecycleState::MinedSingleSource,
        "{receipt:?}"
    );
    assert_eq!(receipt.confirmed_height, Some(first_height));
    assert_eq!(receipt.fee_zatoshis, first.fee_zatoshis);
    assert!(!receipt.safe_to_discard);
    eprintln!(
        "[nu8-interrupted] reconciled NU7 account={} txid={txid} height={first_height} received={}",
        first.source_account, first.net_zatoshis
    );

    // Reconciliation invalidates the scan that preceded the receipt update.
    let (handle, balances) = scan(&service, dir.path()).await;
    assert_eq!(balances[first.source_account as usize], 0);
    assert_eq!(balances[remaining.source_account as usize], FUNDS);
    let reviewed = service
        .propose_sweep(&handle, sweep(super::destination(false)))
        .await
        .unwrap();
    assert_ne!(reviewed.proposal_id, original.proposal_id);
    let [quote] = reviewed.proposal.transactions.as_slice() else {
        panic!("expected only the unswept account in the NU8 review");
    };
    assert_eq!(quote.source_account, remaining.source_account);
    assert_eq!(quote.gross_zatoshis, FUNDS);
    assert_eq!(quote.net_zatoshis, FUNDS - quote.fee_zatoshis);
    let (outcome, mined) = super::execute_mined(&service, &handle, &reviewed.proposal_id).await;
    assert!(outcome.error.is_none(), "{outcome:?}");
    let [sent] = outcome.transactions.as_slice() else {
        panic!("expected one resumed broadcast, got {outcome:?}");
    };
    assert_eq!(sent.source_account, remaining.source_account);
    assert_eq!(sent.fee_zatoshis, quote.fee_zatoshis);
    assert_eq!(sent.status, TxLifecycleState::MinedSingleSource, "{sent:?}");
    let resumed = sent.txid.as_deref().unwrap();
    assert_ne!(resumed, txid);
    assert_eq!(mined.len(), 1);
    let height = super::assert_mined(&mined, resumed);
    assert_eq!(sent.confirmed_height, Some(height));
    assert!(!sent.safe_to_discard);
    let payment = super::hd::verify_received(resumed, quote.net_zatoshis, height);
    let fee = payment
        .fee_paid::<BalanceError, _>(|_| Ok(None))
        .unwrap()
        .unwrap();
    assert_eq!(fee.into_u64(), quote.fee_zatoshis);
    eprintln!(
        "[nu8-interrupted] resumed NU8 account={} txid={resumed} height={height} received={}",
        sent.source_account, quote.net_zatoshis
    );
}
