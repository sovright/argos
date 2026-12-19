//! Serial scenarios on an isolated chain. All endpoints and keys are fixtures.
//! The funding and interruption phases consume the pre-activation heights once.
use super::*;
use argos_core::{RecoveryService, ScanConfig, ScanHandle, SweepOutcome, SweepProposalId};
use secrecy::SecretString;
use zcash_address::unified::{
    Address, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem,
};
use zcash_transparent::bundle::pq::{bonsai, Commitment};

#[path = "hd.rs"]
mod hd;
#[path = "imported.rs"]
mod imported;
#[path = "interrupted.rs"]
mod interrupted;
#[path = "mixed.rs"]
mod mixed;
#[path = "standalone.rs"]
mod standalone;

// Public BIP-39 vectors shared with tests/regtest/setup.sh. No ambient wallets.
const TEST_SEED: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const TREASURY: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
const PROXY: &str = "http://127.0.0.1:9097";
const FUNDS: u64 = 1_000_000;

fn private_params() -> ArgosParams {
    ArgosParams::Regtest(private_network())
}

fn scan_config(dir: &std::path::Path) -> ScanConfig {
    ScanConfig {
        birthday: NU8 - 20,
        num_accounts: Some(1),
        gap_limit: 1,
        transparent_scan: None,
        lightwalletd_url: PROXY.to_owned(),
        confirmation_sources: vec![],
        data_dir: dir.join("wallet"),
        network: ZeckNetwork::Testnet,
        label: "nu8-private".into(),
    }
}

fn destination_fvk() -> orchard::keys::FullViewingKey {
    orchard::keys::FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap())
}

fn orchard_receiver() -> Uitem<Receiver> {
    let address = destination_fvk().address_at(0u32, orchard::keys::Scope::External);
    Uitem::Data(Receiver::Orchard(address.to_raw_address_bytes()))
}

fn orchard_destination() -> String {
    Address::try_from_items(Revision::R0, vec![orchard_receiver()])
        .unwrap()
        .encode(&NetworkType::Regtest)
}

fn destination(pq_only: bool) -> String {
    let body = bonsai::PublicKey::from_array([0x5a; bonsai::PUBLIC_KEY_BYTES]).single_key_body();
    let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, *Commitment::from_body(&body).as_bytes());
    let mut receivers = vec![Uitem::Data(Receiver::PqP2sh(pq))];
    if !pq_only {
        receivers.push(orchard_receiver());
    }
    Address::try_from_items(Revision::R2, receivers)
        .unwrap()
        .encode(&NetworkType::Regtest)
}

async fn require_tip(target: u32) {
    assert_eq!(checked_node_tip(), target, "wrong rehearsal phase");
    set_regtest_consensus_params(private_network()).unwrap();
    let mut client = CompactTxStreamerClient::new(
        Endpoint::from_static(PROXY)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .connect_lazy(),
    );
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            match validated_tip_from_client(&mut client, ZeckNetwork::Testnet).await {
                Ok(tip) if tip == target => break,
                result => eprintln!("waiting for proxy at {target}: {result:?}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("private proxy did not catch up");
    let block = client
        .get_block(BlockId {
            height: target.into(),
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        rpc("getblockhash", json!([target])),
        block.hash().to_string()
    );
}

async fn require_nu8() {
    let tip = checked_node_tip();
    assert!(
        tip > NU8,
        "run the interrupted sweep through activation first"
    );
    require_tip(tip).await;
}

async fn mine_blocks(count: u32) {
    let before = checked_node_tip();
    assert!((1..=10).contains(&count));
    let hashes = rpc("generate", json!([count]));
    assert_eq!(hashes.as_array().unwrap().len(), count as usize);
    require_tip(before + count).await;
}

fn mined_height(txid: &str) -> u32 {
    let details = rpc("getrawtransaction", json!([txid, 1]));
    let height = u32::try_from(details["height"].as_u64().expect("transaction not mined")).unwrap();
    assert_eq!(details["blockhash"], rpc("getblockhash", json!([height])));
    height
}

fn assert_mined(mined: &[(String, u32)], txid: &str) -> u32 {
    mined
        .iter()
        .find(|(id, _)| id == txid)
        .expect("unconfirmed sweep")
        .1
}

// Keep mining while execute_sweep waits for inclusion. Verify the final
// contents independently at Zebra, even when multiple legs share a block.
async fn execute_mined(
    service: &RecoveryService,
    handle: &ScanHandle,
    proposal_id: &SweepProposalId,
) -> (SweepOutcome, Vec<(String, u32)>) {
    assert_eq!(rpc("getrawmempool", json!([])), json!([]));
    let sweep = service.execute_sweep(handle, proposal_id);
    tokio::pin!(sweep);
    let outcome = tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            tokio::select! {
                result = &mut sweep => break result.expect("executing reviewed sweep"),
                _ = tokio::time::sleep(Duration::from_millis(500)) => {
                    if rpc("getrawmempool", json!([])) != json!([]) {
                        mine_blocks(4).await;
                    }
                }
            }
        }
    })
    .await
    .expect("sweep timeout");
    assert!(outcome.error.is_none(), "{outcome:?}");
    if rpc("getrawmempool", json!([])) != json!([]) {
        mine_blocks(4).await;
    }
    let mined = outcome
        .transactions
        .iter()
        .map(|tx| {
            let id = tx.txid.as_ref().expect("missing transaction ID");
            (id.clone(), mined_height(id))
        })
        .collect();
    (outcome, mined)
}

#[tokio::test]
#[ignore = "fund the seven synthetic recipients once at private height 32490"]
async fn fund_recovery_cases() {
    require_tip(NU8 - 10).await;
    assert_eq!(rpc("getrawmempool", json!([])), json!([]));
    let recipients = [
        hd::funding_address(),
        imported::funding_address(),
        standalone::funding_address(),
    ]
    .into_iter()
    .chain(mixed::funding_addresses())
    .chain(interrupted::funding_addresses())
    .map(|address| (address, FUNDS))
    .collect::<Vec<_>>();
    let dir = tempfile::tempdir().unwrap();
    let sent = argos_core::regtest_funding::transfer_from_treasury(
        &SecretString::new(TREASURY.into()),
        &recipients,
        PROXY,
        dir.path().join("treasury"),
        ZeckNetwork::Testnet,
    )
    .await
    .expect("fund the private NU8 cases");
    eprintln!(
        "[nu8-fund] txid={} recipients={} each={FUNDS}",
        sent.txid,
        recipients.len()
    );
    mine_blocks(4).await;
    assert_eq!(mined_height(&sent.txid), NU8 - 9);
}
