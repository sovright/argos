//! Offline SDK qualification with synthetic spends and public Testnet coinbases. The V7
//! validator checks transaction-local rules and activation at the target height.

use std::{convert::Infallible, io::Cursor};

use argos_core::{workspace::consensus_network, ZeckNetwork};
use pczt::{
    roles::{
        creator::{self, Creator},
        io_finalizer::IoFinalizer,
        signer::Signer,
        spend_finalizer::SpendFinalizer,
        tx_extractor::TransactionExtractor,
    },
    EncodingVersion, Pczt,
};
use rand::{rngs::StdRng, SeedableRng};
use secp256k1::SecretKey;
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding, Error as BuildError},
    fees::zip317,
    Transaction, TxVersion, V7ConsensusError, V7ValidationError,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};

const NU8_ACTIVATIONS: [(ZeckNetwork, u32); 2] = [
    (ZeckNetwork::Mainnet, 3_685_000),
    (ZeckNetwork::Testnet, 4_726_000),
];
const NU8_BRANCH: u32 = 0x42e1_3092;
const TRANSPARENT_CONFIG: BuildConfig = BuildConfig::Standard {
    sapling_anchor: None,
    orchard_anchor: None,
    ironwood_anchor: None,
    orchard_padding: BundlePadding::DEFAULT,
    ironwood_padding: BundlePadding::DEFAULT,
};

#[test]
fn wallet_links_sqlite_with_the_wal_page_size_fix() {
    // A lockfile check alone cannot tell which SQLite a target actually linked.
    let version = rusqlite::version_number();
    assert!(
        version >= 3_054_000,
        "RUSTSEC-2026-0459 requires SQLite 3.54.0 or later, linked {}",
        rusqlite::version()
    );
}

#[test]
fn v7_availability_tracks_the_target_block_on_both_networks() {
    for (network, activation) in NU8_ACTIVATIONS {
        let params = consensus_network(network);
        let activation = BlockHeight::from_u32(activation);
        assert_eq!(
            params.activation_height(NetworkUpgrade::Nu8),
            Some(activation)
        );
        assert_eq!(BranchId::for_height(&params, activation - 1), BranchId::Nu7);

        let expiry = activation + 120;
        let mut before =
            Builder::new(params, activation - 1, TRANSPARENT_CONFIG).with_expiry_height(expiry);
        assert!(matches!(
            before.propose_version::<Infallible>(TxVersion::V7),
            Err(BuildError::TargetIncompatible(
                BranchId::Nu7,
                TxVersion::V7,
                _
            ))
        ));
        assert!(matches!(
            Creator::new_v7_at(&params, activation - 1, expiry),
            Err(creator::Error::V7NotActivated)
        ));

        for height in [activation, activation + 1] {
            let branch = BranchId::for_height(&params, height);
            assert_eq!(u32::from(branch), NU8_BRANCH);
            assert!(!TxVersion::V4.valid_in_branch(branch));
            let mut builder = Builder::new(params, height, TRANSPARENT_CONFIG);
            assert_eq!(builder.expiry_height(), height + 120);
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .unwrap();

            let pczt = Creator::new_v7_at(&params, height, expiry)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(*pczt.global().consensus_branch_id(), NU8_BRANCH);
            assert_eq!(*pczt.global().expiry_height(), u32::from(expiry));
        }
    }
}

#[test]
fn nu8_signed_v5_default_v6_and_explicit_v7_roundtrip() {
    let key = SecretKey::from_secret_bytes([0x72; 32]).unwrap();
    let owner = TransparentAddress::from_pubkey(&key.public_key());
    let recipient = TransparentAddress::PublicKeyHash([0x61; 20]);
    let outpoint = OutPoint::new([0x19; 32], 1);
    let input_value = Zatoshis::const_from_u64(100_000);
    let mut rng = StdRng::from_seed([0x42; 32]);

    for (network, activation) in NU8_ACTIVATIONS {
        let params = consensus_network(network);
        let activation = BlockHeight::from_u32(activation);
        let fee = zip317::minimum_fee(&params, activation);
        for (requested, version, header, group, encoding) in [
            (
                Some(TxVersion::V5),
                TxVersion::V5,
                0x8000_0005_u32,
                0x26a7_270a_u32,
                EncodingVersion::V1,
            ),
            (
                None,
                TxVersion::V6,
                0x8000_0006,
                0xd884_b698,
                EncodingVersion::V2,
            ),
            (
                Some(TxVersion::V7),
                TxVersion::V7,
                0x8000_0007,
                0x8787_a320,
                EncodingVersion::V3,
            ),
        ] {
            let mut builder = Builder::new(params, activation, TRANSPARENT_CONFIG);
            if let Some(requested) = requested {
                builder.propose_version::<Infallible>(requested).unwrap();
            }
            builder
                .add_transparent_p2pkh_input(
                    key.public_key(),
                    outpoint.clone(),
                    TxOut::new(input_value, owner.script().into()),
                )
                .unwrap();
            let output_value = (input_value - fee).unwrap();
            builder
                .add_transparent_output(&recipient, output_value)
                .unwrap();

            let built = builder
                .build_for_pczt(&mut rng, &zip317::FeeRule::standard())
                .unwrap();
            let pczt = Creator::build_from_parts(built.pczt_parts).unwrap();
            let (pczt_encoding, pczt_bytes) = pczt.serialize_with_version().unwrap();
            assert_eq!(pczt_encoding, encoding);
            let pczt = Pczt::parse(&pczt_bytes).unwrap();
            assert_eq!(*pczt.global().consensus_branch_id(), NU8_BRANCH);

            let pczt = IoFinalizer::new(pczt).finalize_io(&mut rng).unwrap();
            let mut signer = Signer::new(pczt, params.network_type()).unwrap();
            signer.sign_transparent(0, &key).unwrap();
            let signed = SpendFinalizer::new(signer.finish())
                .finalize_spends()
                .unwrap();
            let tx = TransactionExtractor::new(signed).extract(&mut rng).unwrap();
            assert_eq!(tx.version(), version);

            let mut wire = Vec::new();
            tx.write(&mut wire).unwrap();
            assert_eq!(&wire[..4], &header.to_le_bytes());
            assert_eq!(&wire[4..8], &group.to_le_bytes());
            assert_eq!(&wire[8..12], &NU8_BRANCH.to_le_bytes());

            let mut reader = Cursor::new(&wire);
            let parsed = Transaction::read(&mut reader, BranchId::Canopy).unwrap();
            assert_eq!(reader.position(), wire.len() as u64);
            assert_eq!(parsed.txid(), tx.txid());
            assert_eq!(parsed.version(), version);
            assert_eq!(parsed.consensus_branch_id(), BranchId::Nu8);
            assert_eq!(parsed.expiry_height(), activation + 120);
            let transparent = parsed.transparent_bundle().unwrap();
            assert_eq!(transparent.vin()[0].prevout(), &outpoint);
            assert_eq!(transparent.vout()[0].value(), output_value);
            let mut encoded = Vec::new();
            parsed.write(&mut encoded).unwrap();
            assert_eq!(encoded, wire);
            assert!(Transaction::read(&wire[..wire.len() - 1], BranchId::Nu8).is_err());

            if version == TxVersion::V7 {
                let before = activation - 1;
                assert!(matches!(
                    Transaction::read_and_validate_v7_at(&wire[..], &params, before),
                    Err(V7ValidationError::Consensus(V7ConsensusError::NotActivatedAtHeight { height }))
                        if height == before
                ));
                for height in [activation, activation + 1] {
                    let validated =
                        Transaction::read_and_validate_v7_at(&wire[..], &params, height).unwrap();
                    assert_eq!(validated.txid(), tx.txid());
                    assert_eq!(validated.fee_amount(), Some(fee));
                }
            }
        }
    }
}

// GetBlock(height).vtx[0].txid and GetTransaction(txid).data from
// testnet.zec.rocks:443 (lightwalletd v0.7.0), retrieved 2026-12-16.
// These are public mined bytes, independent of this SDK's transaction writer.
#[test]
fn testnet_activation_coinbases_roundtrip_with_their_mined_txids() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let params = consensus_network(ZeckNetwork::Testnet);
    for (height, version, txid, data) in [
        (
            4_725_999, TxVersion::V6,
            "ccfd5130296be69c25488e6bc21eeee86e0fc9f9878c73605ab8d7881ac66a1b",
            "BgAAgJi2hNjZChl3AAAAAO8cSAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/////HQPvHEgY8J+MuDogYmFuYW5hcyBmb3IgYm9uc2Fp/////wJCXY0BAAAAABl2qRQtzCMQCdFBO93QAMo6dgODpiPzG4isAAAAAAAAAAAlaiNCUAHZTXRiYJu1vsmtwISljWA0rFjSXnm2K5IoNoREcGDyzAAAAAA=",
        ),
        (
            4_726_000, TxVersion::V7,
            "2cfcd2419b313a995b9200b4842ae35c8845213322ad461f89a2769ebcf85248",
            "BwAAgCCjh4eSMOFC8BxIAAIAAL6icv7/////AQBCXY0BAAAAAAIAAFQAAkJdjQEAAAAAGXapFC3MIxAJ0UE73dAAyjp2A4OmI/MbiKwAAAAAAAAAACVqI0JQAdlNdGJgm7W+ya3AhKWNYDSsWNJeebYrkig2hERwYPLMAAABACfwHEgAQl2NAQAAAAAAGPCfjLg6IGJhbmFuYXMgZm9yIGJvbnNhaQAA",
        ),
        (
            4_726_001, TxVersion::V7,
            "c1d21c643679f733a1c03d1b1cb5348c8154ff77bf245075d2a2a6184b28e15b",
            "BwAAgCCjh4eSMOFC8RxIAAIAAL6icv7/////AQBCXY0BAAAAAAIAAFQAAkJdjQEAAAAAGXapFC3MIxAJ0UE73dAAyjp2A4OmI/MbiKwAAAAAAAAAACVqI0JQAdlNdGJgm7W+ya3AhKWNYDSsWNJeebYrkig2hERwYPLMAAABACfxHEgAQl2NAQAAAAAAGPCfjLg6IGJhbmFuYXMgZm9yIGJvbnNhaQAA",
        ),

    ] {
        let height = BlockHeight::from_u32(height);
        let bytes = STANDARD.decode(data).unwrap();
        let branch = BranchId::for_height(&params, height);
        let tx = Transaction::read(&bytes[..], branch).unwrap();
        assert_eq!(tx.version(), version);
        assert_eq!(tx.consensus_branch_id(), branch);
        assert_eq!(tx.txid().to_string(), txid);
        assert!(zcash_primitives::transaction::coinbase::is_coinbase(&tx));
        if version == TxVersion::V7 {
            tx.check_v7_contextual_rules(&params, height).unwrap();
        }
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        assert_eq!(encoded, bytes);
    }
}
