//! A public fixture funds HD account zero. Only a new review may spend its shielded note.

use std::time::Duration;

use argos_core::{
    derive_accounts, validate_destination_address, ProposedLegKind, ProposedTxKind,
    RecoveryService, ScanPhase, SweepRequest, TxLifecycleState, ZeckNetwork,
};
use orchard::keys::Scope;
use secrecy::SecretString;
use serde_json::json;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{consensus::BranchId, value::BalanceError};

use super::FUNDS;

fn seed() -> SecretString {
    SecretString::new(super::TEST_SEED.to_owned())
}

pub(super) fn funding_address() -> String {
    derive_accounts(&seed(), ZeckNetwork::Testnet, 1).unwrap()[0]
        .transparent_receive_address
        .clone()
}

/// Independently check the mined payment to the mixed UA's preferred receiver.
pub(super) fn verify_received(txid: &str, expected: u64, height: u32) -> Transaction {
    let raw = super::rpc("getrawtransaction", json!([txid, 0]));
    let bytes = super::decode_hex(&raw);
    let branch = BranchId::for_height(&super::private_network(), height.into());
    let tx = Transaction::read(bytes.as_slice(), branch).unwrap();
    assert_eq!(tx.consensus_branch_id(), branch);
    assert_eq!(tx.txid().to_string(), txid);
    assert!(tx.transparent_bundle().is_none());
    let fvk = super::destination_fvk();
    let notes = tx
        .ironwood_bundle()
        .expect("Ironwood payment")
        .decrypt_outputs_with_keys(&[fvk.to_ivk(Scope::External)]);
    let [(_, _, note, address, _)] = notes.as_slice() else {
        panic!("expected one payment to the mixed UA");
    };
    assert_eq!(*address, fvk.address_at(0u32, Scope::External));
    assert_eq!(note.value().inner(), expected);
    tx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the funded private NU8 regtest"]
async fn hd_shielding_and_withdrawal() {
    super::require_nu8().await;
    let dir = tempfile::tempdir().unwrap();
    let service = RecoveryService::new();
    let destination = super::destination(false);
    let info = validate_destination_address(&destination, ZeckNetwork::Testnet).unwrap();
    assert!(info.has_orchard && info.has_pq_p2sh);

    // One transparent input plus two Ironwood actions, then two Ironwood actions.
    let mut prior_review = None;
    for (kind, gross, fee) in [
        (ProposedTxKind::ShieldTransparent, FUNDS, 3_000),
        (ProposedTxKind::SweepShielded, FUNDS - 3_000, 2_000),
    ] {
        let shielding = kind == ProposedTxKind::ShieldTransparent;
        let handle = service
            .start_scan(super::scan_config(dir.path()), seed())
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
        .expect("HD scan timed out");
        assert_eq!(progress.phase, ScanPhase::Complete, "{:?}", progress.error);
        let [account] = progress.accounts.as_slice() else {
            panic!("expected one HD account");
        };
        assert_eq!(account.account_index, 0);
        assert_eq!(account.total_zatoshis, gross);
        assert_eq!(
            account.transparent_zatoshis,
            if shielding { gross } else { 0 }
        );
        assert_eq!(account.orchard_zatoshis, if shielding { 0 } else { gross });

        let reviewed = service
            .propose_sweep(
                &handle,
                SweepRequest {
                    destination: destination.clone(),
                    memo: None,
                    max_fee_zatoshis: Some(fee),
                    donation_rate: None,
                    donor_email: None,
                },
            )
            .await
            .unwrap();
        assert_ne!(prior_review.as_ref(), Some(&reviewed.proposal_id));
        let quote = &reviewed.proposal;
        assert_eq!(quote.follow_up_review_required, shielding);
        assert!(!quote.destination_is_pq_p2sh);
        assert!(quote.skipped_accounts.is_empty());
        assert_eq!(quote.total_fee_zatoshis, fee);
        let net = gross - fee;
        assert_eq!(quote.net_received_zatoshis, if shielding { 0 } else { net });
        let [step] = quote.transactions.as_slice() else {
            panic!("expected one reviewed HD transaction");
        };
        assert_eq!(step.kind, kind);
        assert_eq!(step.leg_kind, ProposedLegKind::Wallet);
        assert_eq!(step.source_account, 0);
        assert_eq!(step.gross_zatoshis, gross);
        assert_eq!(step.net_zatoshis, net);
        assert_eq!(
            &step.destination,
            if shielding {
                &account.unified_address
            } else {
                &destination
            }
        );

        let (outcome, mined) = super::execute_mined(&service, &handle, &reviewed.proposal_id).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.skipped_accounts.is_empty());
        assert_eq!(outcome.follow_up_review_required, shielding);
        let ([tx], [(txid, height)]) = (outcome.transactions.as_slice(), mined.as_slice()) else {
            panic!("expected one submitted and mined HD transaction");
        };
        assert_eq!(tx.txid.as_ref(), Some(txid));
        assert_eq!(tx.fee_zatoshis, fee);
        assert_eq!(
            tx.status,
            TxLifecycleState::MinedSingleSource,
            "{}",
            tx.detail
        );
        assert_eq!(tx.confirmed_height, Some(*height));
        assert!(!tx.safe_to_discard);
        if !shielding {
            let payment = verify_received(txid, net, *height);
            let paid = payment.fee_paid::<BalanceError, _>(|_| Ok(None)).unwrap();
            assert_eq!(paid.unwrap().into_u64(), fee);
        }
        eprintln!("[nu8-hd] kind={kind:?} txid={txid} height={height} fee_zatoshis={fee} sent_zatoshis={net}");
        prior_review = Some(reviewed.proposal_id);
    }
}
