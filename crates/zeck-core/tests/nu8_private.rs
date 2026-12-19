//! Private NU8 Regtest qualification. The boundary tests are read-only.
//! Run the ignored funded scenarios individually, in order, as documented in
//! tests/regtest/README.md. These scenarios submit and mine synthetic payments.
#![cfg(feature = "argos-network")]

use std::{io::Cursor, process::Command, time::Duration};

use argos_core::{
    nu7::validated_tip_from_client,
    workspace::{regtest_local_network, set_regtest_consensus_params, ArgosParams},
    ZeckNetwork,
};
use serde_json::{json, Value};
use tonic::transport::Endpoint;
use zcash_client_backend::proto::service::{
    compact_tx_streamer_client::CompactTxStreamerClient, BlockId,
};
use zcash_primitives::{
    block::Block,
    transaction::{coinbase::is_coinbase, TxVersion},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
};

#[path = "nu8/funded.rs"]
mod funded;

const NU8: u32 = 32_500;
const REGTEST_GENESIS: &str = "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";

fn private_network() -> LocalNetwork {
    regtest_local_network()
        .activating_through(NetworkUpgrade::Nu7, 2u32.into())
        .unwrap()
        .activating_through(NetworkUpgrade::Nu8, NU8.into())
        .unwrap()
}

#[test]
fn private_schedule_crosses_nu8_only_at_the_configured_height() {
    let params = ArgosParams::Regtest(private_network());
    assert_eq!(params.network_type(), NetworkType::Regtest);
    for (height, branch) in [
        (1, BranchId::Nu6_3),
        (2, BranchId::Nu7),
        (NU8 - 1, BranchId::Nu7),
        (NU8, BranchId::Nu8),
        (NU8 + 1, BranchId::Nu8),
    ] {
        assert_eq!(BranchId::for_height(&params, height.into()), branch);
    }
    assert_eq!(
        ArgosParams::regtest_all_active().activation_height(NetworkUpgrade::Nu8),
        None
    );
}

fn rpc(method: &str, params: Value) -> Value {
    // Ignore curl configuration and ambient HTTP proxies. Never follow redirects.
    let output = Command::new("curl")
        .args([
            "-q",
            "--noproxy",
            "*",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "15",
            "-H",
            "Content-Type: application/json",
            "--data",
        ])
        .arg(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string())
        .arg("http://127.0.0.1:18272")
        .output()
        .expect("run curl for private Zebra RPC");
    assert!(
        output.status.success(),
        "{method}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(reply["error"].is_null(), "{method}: {}", reply["error"]);
    reply["result"].clone()
}

fn decode_hex(encoded: &Value) -> Vec<u8> {
    let hex = encoded.as_str().expect("hex string from Zebra");
    assert!(hex.is_ascii() && hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn checked_node_tip() -> u32 {
    let info = rpc("getblockchaininfo", json!([]));
    // Zebra reports "test" for Regtest too. Require the exact private genesis
    // and activation schedule before using any of the node's block data.
    assert!(matches!(info["chain"].as_str(), Some("test" | "regtest")));
    assert_eq!(rpc("getblockhash", json!([0])), REGTEST_GENESIS);
    for (branch, height) in [("37a5165b", 1), ("77190ad9", 2), ("42e13092", NU8)] {
        assert_eq!(
            info["upgrades"][branch]["activationheight"], height,
            "branch {branch}"
        );
    }
    let tip = u32::try_from(info["blocks"].as_u64().unwrap()).unwrap();
    let branch = BranchId::for_height(&private_network(), tip.into());
    assert_eq!(
        info["consensus"]["chaintip"],
        format!("{:08x}", u32::from(branch))
    );
    tip
}

fn boundary_blocks() -> [Block; 3] {
    let params = ArgosParams::Regtest(private_network());
    assert!(checked_node_tip() > NU8, "mine through height {}", NU8 + 1);
    let mut previous = rpc("getblockhash", json!([NU8 - 2]));
    [NU8 - 1, NU8, NU8 + 1].map(|height| {
        let hash = rpc("getblockhash", json!([height]));
        let encoded = rpc("getblock", json!([hash, 0]));
        let raw = decode_hex(&encoded);
        let mut reader = Cursor::new(&raw);
        let block = Block::read(&mut reader, &params).expect("parse private Zebra block");
        assert_eq!(reader.position(), raw.len() as u64);
        assert_eq!(u32::from(block.claimed_height()), height);
        assert_eq!(hash, block.header().hash().to_string());
        assert_eq!(previous, block.header().prev_block.to_string());
        previous = hash;
        let branch = BranchId::for_height(&params, block.claimed_height());
        assert_eq!(
            u32::from(branch),
            if height < NU8 {
                0x7719_0ad9
            } else {
                0x42e1_3092
            }
        );
        for (index, tx) in block.vtx().iter().enumerate() {
            assert_eq!(is_coinbase(tx), index == 0);
            assert_eq!(tx.consensus_branch_id(), branch);
            assert!(tx.version().valid_in_branch(branch));
            if tx.version() == TxVersion::V7 {
                tx.check_v7_contextual_rules(&params, block.claimed_height())
                    .unwrap();
            }
        }
        let mut bytes = Vec::new();
        block.write(&mut bytes).unwrap();
        assert_eq!(raw, bytes);
        eprintln!(
            "[nu8-node] height={height} hash={} branch={:08x} coinbase={:?} transactions={}",
            block.header().hash(),
            u32::from(branch),
            block.vtx().first().version(),
            block.vtx().len()
        );
        block
    })
}

#[test]
#[ignore = "requires the NU8 Regtest node on 18272 through height 32501"]
fn private_node_parses_before_at_after_nu8() {
    boundary_blocks();
}

#[tokio::test]
#[ignore = "requires the NU8 Regtest node on 18272 and its lightwalletd proxy on 9097"]
async fn private_proxy_matches_the_nu8_boundary_blocks() {
    let blocks = boundary_blocks();
    // This integration test binary alone uses the Testnet slot for Regtest.
    set_regtest_consensus_params(private_network()).unwrap();
    let mut client = CompactTxStreamerClient::new(
        Endpoint::from_static("http://127.0.0.1:9097")
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .connect_lazy(),
    );
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            match validated_tip_from_client(&mut client, ZeckNetwork::Testnet).await {
                Ok(tip) if tip > NU8 => break,
                result => eprintln!("[nu8-proxy] waiting for a validated NU8 tip: {result:?}"),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .expect("private proxy did not ingest the NU8 boundary");

    for block in blocks {
        let height = u64::from(u32::from(block.claimed_height()));
        let compact = client
            .get_block(BlockId {
                height,
                hash: vec![],
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(compact.height, height);
        assert_eq!(compact.hash(), block.header().hash());
        assert_eq!(compact.prev_hash(), block.header().prev_block);
        assert_eq!(compact.time, block.header().time);
        assert_eq!(compact.vtx.len(), block.vtx().len());
        for (index, (summary, tx)) in compact.vtx.iter().zip(block.vtx().iter()).enumerate() {
            assert_eq!(summary.index, index as u64);
            assert_eq!(summary.txid(), tx.txid());
            let outputs = tx.transparent_bundle().map_or(&[][..], |b| b.vout());
            assert_eq!(summary.vout.len(), outputs.len());
            for (encoded, output) in summary.vout.iter().zip(outputs) {
                assert_eq!(&encoded.to_txout().unwrap(), output);
            }
            assert_eq!(
                summary.spends.len(),
                tx.sapling_bundle().map_or(0, |b| b.shielded_spends().len())
            );
            assert_eq!(
                summary.outputs.len(),
                tx.sapling_bundle()
                    .map_or(0, |b| b.shielded_outputs().len())
            );
            assert_eq!(
                summary.actions.len(),
                tx.orchard_bundle().map_or(0, |b| b.actions().len())
            );
            assert_eq!(
                summary.ironwood_actions.len(),
                tx.ironwood_bundle().map_or(0, |b| b.actions().len())
            );
        }
        eprintln!(
            "[nu8-proxy] height={height} hash={} transactions={}",
            compact.hash(),
            compact.vtx.len()
        );
    }
}
