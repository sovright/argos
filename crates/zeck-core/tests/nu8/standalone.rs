//! A single legacy transparent input pays the reviewed PQ-P2SH receiver directly.

#[path = "../common/standalone_transparent.rs"]
mod fixture;

use std::{sync::Arc, time::Duration};

use argos_core::{
    argos_wallet_import::{keys::TransparentKey, ImportedKeys, Provenance},
    key_source::ImportedKeySource,
    models::{ProposedLegKind, TxLifecycleState},
    transparent_recovery::{transparent_receiver, TransparentRecipient},
    RecoveryService, ScanPhase, SweepRequest, ZeckNetwork,
};
use secrecy::Secret;
use serde_json::json;
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::transaction::Transaction;

use super::FUNDS;

pub(super) fn funding_address() -> String {
    fixture::standalone_transparent_key()
        .address
        .encode(&super::private_network())
}

#[tokio::test]
#[ignore = "requires a funded standalone input on the private NU8 chain"]
async fn standalone_to_pq() {
    super::require_nu8().await;
    let keys = ImportedKeys {
        transparent: vec![TransparentKey {
            secret: Secret::new(fixture::STANDALONE_TRANSPARENT_SECRET),
            provenance: Provenance::Standalone,
            created_at: None,
        }],
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let service = RecoveryService::new();
    let handle = service
        .start_scan_from_key_source(
            super::scan_config(dir.path()),
            Arc::new(ImportedKeySource::new(keys)),
        )
        .await
        .unwrap();
    let progress = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let progress = service.get_scan_progress(&handle).await.unwrap();
            if progress.phase.is_terminal() {
                break progress;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("standalone scan timed out");
    assert_eq!(progress.phase, ScanPhase::Complete, "{:?}", progress.error);
    assert_eq!(progress.accounts[0].transparent_zatoshis, FUNDS);

    let destination = super::destination(true);
    let TransparentRecipient::PqP2sh(receiver) =
        transparent_receiver(&destination, ZeckNetwork::Testnet, super::NU8).unwrap()
    else {
        panic!("expected a PQ-P2SH destination");
    };
    // A single 42-byte PQ output costs two ZIP 317 actions.
    let reviewed = service
        .propose_sweep(
            &handle,
            SweepRequest {
                destination,
                memo: None,
                max_fee_zatoshis: Some(2_000),
                donation_rate: None,
                donor_email: None,
            },
        )
        .await
        .unwrap();
    assert!(reviewed.proposal.destination_is_pq_p2sh);
    let [quote] = reviewed.proposal.transactions.as_slice() else {
        panic!("expected one direct sweep proposal");
    };
    assert_eq!(quote.leg_kind, ProposedLegKind::DirectTransparent);
    assert_eq!(quote.gross_zatoshis, FUNDS);
    assert_eq!(quote.fee_zatoshis, 2_000);
    assert_eq!(quote.net_zatoshis, FUNDS - quote.fee_zatoshis);

    let (outcome, mined) = super::execute_mined(&service, &handle, &reviewed.proposal_id).await;
    assert!(outcome.error.is_none(), "{outcome:?}");
    let [sent] = outcome.transactions.as_slice() else {
        panic!("expected one submitted sweep, got {outcome:?}");
    };
    assert!(
        sent.status == TxLifecycleState::Pending || sent.status.is_mined(),
        "{sent:?}"
    );
    assert_eq!(sent.fee_zatoshis, quote.fee_zatoshis);
    let txid = sent.txid.as_deref().expect("submitted sweep txid");
    let height = super::assert_mined(&mined, txid);
    let raw = super::rpc("getrawtransaction", json!([txid, 0]));
    let bytes = super::decode_hex(&raw);
    let tx = Transaction::read_and_validate_v7_at(
        bytes.as_slice(),
        &super::private_network(),
        height.into(),
    )
    .expect("validate mined V7 sweep");
    assert_eq!(tx.txid().to_string(), txid);
    assert_eq!(tx.fee_amount().unwrap().into_u64(), quote.fee_zatoshis);
    let bundle = tx.transparent_bundle().unwrap();
    assert_eq!(bundle.vin().len(), 1);
    assert!(bundle.pq_inputs().is_empty() && bundle.vout().is_empty());
    let [output] = bundle.pq_outputs() else {
        panic!("expected a single PQ-P2SH output");
    };
    assert_eq!(
        zcash_keys::keys::transparent::pq::output_receiver(output),
        receiver
    );
    assert_eq!(output.value().into_u64(), quote.net_zatoshis);
    eprintln!(
        "[nu8-standalone] txid={txid} height={height} fee_zatoshis={} sent_zatoshis={}",
        quote.fee_zatoshis, quote.net_zatoshis
    );
}
