//! A single HD account must spend its Sapling and Ironwood notes separately at NU8.

use std::time::Duration;

use argos_core::{RecoveryService, ScanPhase, SweepRequest, TxLifecycleState};
use bip0039::{English, Mnemonic};
use secrecy::SecretString;
use zcash_keys::{
    encoding::AddressCodec,
    keys::{UnifiedAddressRequest, UnifiedSpendingKey},
};
use zcash_protocol::value::BalanceError;

use super::FUNDS;

fn mnemonic() -> Mnemonic<English> {
    // Public 128-bit zero-entropy BIP-39 test vector, independent of the HD fixture.
    Mnemonic::from_entropy(vec![0; 16]).unwrap()
}

pub(super) fn funding_addresses() -> [String; 2] {
    let params = super::private_params();
    let fvk =
        UnifiedSpendingKey::from_seed(&params, &mnemonic().to_seed(""), zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
    let (_, sapling) = fvk.sapling().unwrap().default_address();
    let (orchard, _) = fvk.default_address(UnifiedAddressRequest::ORCHARD).unwrap();
    [sapling.encode(&params), orchard.encode(&params)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires both shielded notes funded before NU8 on the private chain"]
async fn mixed_batches() {
    super::require_nu8().await;
    let dir = tempfile::tempdir().unwrap();
    let service = RecoveryService::new();
    let handle = service
        .start_scan(
            super::scan_config(dir.path()),
            SecretString::new(mnemonic().into_phrase()),
        )
        .await
        .unwrap();
    let progress = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let p = service.get_scan_progress(&handle).await.unwrap();
            if p.phase.is_terminal() {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("mixed account scan timed out");
    assert_eq!(progress.phase, ScanPhase::Complete, "{:?}", progress.error);
    let [account] = progress.accounts.as_slice() else {
        panic!("expected one HD account");
    };
    assert_eq!(account.account_index, 0);
    assert_eq!(account.sapling_zatoshis, FUNDS);
    assert_eq!(account.orchard_zatoshis, FUNDS);
    assert_eq!(account.total_zatoshis, 2 * FUNDS);

    // Both batches pay two Ironwood actions. Only the Sapling withdrawal adds
    // two more logical actions for its padded Sapling bundle.
    let reviewed = service
        .propose_sweep(
            &handle,
            SweepRequest {
                destination: super::destination(false),
                memo: None,
                max_fee_zatoshis: Some(6_000),
                donation_rate: None,
                donor_email: None,
            },
        )
        .await
        .unwrap();
    let quote = &reviewed.proposal;
    assert!(!quote.destination_is_pq_p2sh);
    assert!(quote.skipped_accounts.is_empty());
    assert_eq!(quote.total_send_zatoshis, 2 * FUNDS);
    assert_eq!(quote.total_fee_zatoshis, 6_000);
    assert_eq!(quote.net_received_zatoshis, 2 * FUNDS - 6_000);

    let (outcome, mined) = super::execute_mined(&service, &handle, &reviewed.proposal_id).await;
    assert!(outcome.error.is_none(), "{outcome:?}");
    assert!(outcome.skipped_accounts.is_empty());
    let [first, second] = outcome.transactions.as_slice() else {
        panic!("expected two separate shielded batches, got {outcome:?}");
    };
    assert_ne!(first.txid, second.txid);
    assert_eq!(mined.len(), 2);
    let mut sapling_batches = 0;
    for sent in [first, second] {
        let txid = sent.txid.as_deref().expect("submitted batch txid");
        let height = super::assert_mined(&mined, txid);
        assert_eq!(
            sent.status,
            TxLifecycleState::MinedSingleSource,
            "{}",
            sent.detail
        );
        assert_eq!(sent.confirmed_height, Some(height));
        let fee = sent.fee_zatoshis;
        let net = FUNDS - fee;
        let tx = super::hd::verify_received(txid, net, height);
        assert!(tx.orchard_bundle().is_none());
        let paid = tx
            .fee_paid::<BalanceError, _>(|_| unreachable!())
            .unwrap()
            .unwrap();
        assert_eq!(paid.into_u64(), fee);
        let pool = if tx.sapling_bundle().is_some() {
            sapling_batches += 1;
            assert_eq!(
                i64::from(tx.sapling_value_balance()),
                i64::try_from(FUNDS).unwrap()
            );
            assert_eq!(fee, 4_000);
            "Sapling"
        } else {
            assert_eq!(fee, 2_000);
            "Ironwood"
        };
        eprintln!("[nu8-mixed] pool={pool} txid={txid} height={height} fee_zatoshis={fee} sent_zatoshis={net}");
    }
    assert_eq!(sapling_batches, 1);
}
