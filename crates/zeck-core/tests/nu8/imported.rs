use std::{sync::Arc, time::Duration};

use argos_core::{
    argos_wallet_import::{import_wallet_file, ImportedKeys},
    imported::parse_sapling_extsk,
    ImportedKeySource, RecoveryService, ScanPhase, SweepRequest, TxLifecycleState,
};
use secrecy::ExposeSecret;
use zcash_keys::encoding::AddressCodec;

fn fixture() -> ImportedKeys {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../argos-wallet-import/tests/fixtures/sprout-plaintext.dat"
    ))
    .expect("read the zcashd fixture");
    let mut keys = import_wallet_file(&bytes, None).expect("import the zcashd fixture");
    assert!(keys.mnemonic.is_none());
    assert!(!keys.sapling.is_empty());
    // Only the funded key participates. The fixture also has transparent keys.
    ImportedKeys {
        sapling: vec![keys.sapling.remove(0)],
        ..Default::default()
    }
}

pub(super) fn funding_address() -> String {
    let keys = fixture();
    let key = parse_sapling_extsk(keys.sapling[0].extsk.expose_secret()).unwrap();
    let (_, address) = key.to_diversifiable_full_viewing_key().default_address();
    address.encode(&super::ArgosParams::Regtest(super::private_network()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the funded private NU8 regtest"]
async fn imported_sapling_pczt() {
    super::require_nu8().await;
    let dir = tempfile::tempdir().unwrap();
    let service = RecoveryService::new();
    let handle = service
        .start_scan_from_key_source(
            super::scan_config(dir.path()),
            Arc::new(ImportedKeySource::new(fixture())),
        )
        .await
        .expect("start the imported Sapling scan");
    let progress = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let progress = service.get_scan_progress(&handle).await.unwrap();
            if progress.phase.is_terminal() {
                break progress;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("imported Sapling scan timed out");
    assert_eq!(progress.phase, ScanPhase::Complete, "{:?}", progress.error);
    let [account] = progress.accounts.as_slice() else {
        panic!("expected one imported account");
    };
    assert_eq!(account.sapling_address, funding_address());
    assert_eq!(account.sapling_zatoshis, super::FUNDS);

    // Two padded Sapling actions and two Ironwood actions on the mixed UA.
    const FEE: u64 = 4_000;
    let sent = super::FUNDS - FEE;
    let destination = super::destination(false);
    let reviewed = service
        .propose_sweep(
            &handle,
            SweepRequest {
                destination: destination.clone(),
                memo: None,
                donation_rate: None,
                donor_email: None,
                max_fee_zatoshis: Some(FEE),
            },
        )
        .await
        .expect("review the imported Sapling sweep");
    let quote = &reviewed.proposal;
    assert!(quote.skipped_accounts.is_empty());
    assert!(!quote.destination_is_pq_p2sh);
    assert_eq!(quote.transactions.len(), 1);
    assert_eq!(quote.transactions[0].destination, destination);
    assert_eq!(quote.total_send_zatoshis, super::FUNDS);
    assert_eq!(quote.total_fee_zatoshis, FEE);
    assert_eq!(quote.net_received_zatoshis, sent);

    let (outcome, mined) = super::execute_mined(&service, &handle, &reviewed.proposal_id).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    // The seedless route lists the empty transparent pool as skipped.
    assert!(outcome
        .skipped_accounts
        .iter()
        .all(|skip| skip.gross_zatoshis == 0));
    let [tx] = outcome.transactions.as_slice() else {
        panic!("expected one imported Sapling transaction");
    };
    assert!(
        tx.status == TxLifecycleState::Pending || tx.status.is_mined(),
        "{}",
        tx.detail
    );
    assert_eq!(tx.fee_zatoshis, FEE);
    let txid = tx.txid.as_deref().expect("broadcast must return a txid");
    let height = super::assert_mined(&mined, txid);
    super::hd::verify_received(txid, sent, height);
    eprintln!(
        "imported_sapling_pczt txid={txid} height={height} sent_zatoshis={sent} fee_zatoshis={FEE}"
    );
}
