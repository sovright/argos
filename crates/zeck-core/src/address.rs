use std::str::FromStr;

use zcash_address::unified::{self, Encoding};
use zcash_address::ZcashAddress;
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::NetworkType;

use crate::{
    error::{ZeckError, ZeckResult},
    models::{AddressInfo, ZeckNetwork},
};

fn network_type(network: ZeckNetwork) -> NetworkType {
    match network {
        ZeckNetwork::Mainnet => NetworkType::Main,
        ZeckNetwork::Testnet => NetworkType::Test,
    }
}

fn network_type_label(net: NetworkType) -> &'static str {
    match net {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

// The NU8 SDK accepts all-uppercase Bech32m. Argos reviews and displays
// Unified Addresses in the canonical lowercase encoding only.
fn check_recovery_address(address: &str, ua: &unified::Address) -> Result<(), String> {
    use unified::{Container, MetadataItem};

    // A direct sweep pays the decoded receiver and a durable retry only has
    // the signed bytes. Neither preserves the recipient's expiry metadata.
    if ua.metadata_items().iter().any(|m| {
        matches!(
            m,
            MetadataItem::ExpiryHeight(_) | MetadataItem::ExpiryTime(_)
        )
    }) {
        return Err(
            "recovery requires a Unified Address without an expiry height or time".to_owned(),
        );
    }
    if address.bytes().any(|c| c.is_ascii_uppercase()) {
        Err("use the lowercase Unified Address from the receiving wallet".to_owned())
    } else {
        Ok(())
    }
}

/// Validates a sweep destination against the scan's network.
///
/// Require a Unified Address with an Orchard, Sapling or PQ P2SH receiver.
/// Its network (recovered from the UA's network-unique HRP) must
/// match the scan's network. Mismatches are rejected up front with
/// [`ZeckError::WrongNetwork`] rather than surfacing later as an opaque
/// proposal-construction error.
pub fn validate_destination_address(
    address: &str,
    network: ZeckNetwork,
) -> ZeckResult<AddressInfo> {
    validated_destination(address, network).map(|(info, _)| info)
}

fn validated_destination(
    address: &str,
    network: ZeckNetwork,
) -> ZeckResult<(AddressInfo, UnifiedAddress)> {
    ZcashAddress::from_str(address)
        .or_else(|_| ZcashAddress::try_from_encoded(address))
        .map_err(|err| ZeckError::InvalidAddress(err.to_string()))?;

    // `unified::Address::decode` recovers the address's network from its HRP.
    // UA HRPs are network-unique, so this also correctly rejects regtest
    // addresses on a mainnet or testnet scan.
    let (address_net, _, container) =
        unified::Address::decode(address).map_err(|_| ZeckError::DestinationMustBeUnified)?;
    check_recovery_address(address, &container).map_err(ZeckError::InvalidAddress)?;
    let expected_net = network_type(network);

    // The regtest harness derives destinations under regtest parameters, so
    // they carry the `uregtest` HRP while the scan's network is testnet.
    // Accept that pairing only when regtest consensus parameters have actually
    // been installed in this process — a deliberate local act, not something
    // an address or a server can assert — and only in `argos-network` builds.
    // A released binary still rejects every regtest address outright.
    #[cfg(feature = "argos-network")]
    let regtest_harness_destination = expected_net == NetworkType::Test
        && address_net == NetworkType::Regtest
        && crate::workspace::regtest_consensus_params_installed();
    #[cfg(not(feature = "argos-network"))]
    let regtest_harness_destination = false;

    if address_net != expected_net && !regtest_harness_destination {
        return Err(ZeckError::WrongNetwork {
            expected: network_type_label(expected_net).to_owned(),
            actual: network_type_label(address_net).to_owned(),
        });
    }

    // Validate every known receiver before choosing one. In particular a
    // damaged Orchard receiver must never cause a public PQ fallback.
    let ua = UnifiedAddress::try_from(container)
        .map_err(|err| ZeckError::MalformedReceiver(err.to_owned()))?;
    let has_orchard = ua.orchard().is_some();
    let has_sapling = ua.sapling().is_some();
    let has_pq_p2sh = ua.pq_p2sh().is_some();
    let has_transparent = ua.has_transparent();
    let destination_ok = has_orchard || has_sapling || has_pq_p2sh;

    if !destination_ok {
        return Err(ZeckError::UnsupportedDestination);
    }

    let info = AddressInfo {
        encoded: address.to_owned(),
        is_unified: true,
        has_orchard,
        has_sapling,
        has_transparent,
        has_pq_p2sh,
        destination_ok,
    };
    if let Some(receiver) = ua.pq_p2sh().filter(|_| info.selects_pq_p2sh()) {
        check_pq_protocol(receiver)?;
    }
    Ok((info, ua))
}

/// Direct sweeps cannot create Sapling value from NU8. ZIP 273 prefers
/// the Orchard receiver (paid via Ironwood) over a public PQ payment.
pub(crate) fn nu8_receiver(
    destination: &str,
    network: ZeckNetwork,
) -> ZeckResult<crate::transparent_recovery::TransparentRecipient> {
    use crate::transparent_recovery::TransparentRecipient;
    let (info, ua) = validated_destination(destination, network)?;
    if let Some(address) = ua.orchard() {
        return Ok(TransparentRecipient::Ironwood(*address));
    }
    // Never fall back to an unreviewed public payment. The SDK rejects
    // Sapling + PQ today, but keep this gate tied to the review and memo rule.
    let receiver = ua.pq_p2sh().filter(|_| info.selects_pq_p2sh()).copied().ok_or_else(|| {
        ZeckError::InvalidAddress(
            "use a Unified Address with an Orchard receiver for Ironwood or a post-quantum transparent receiver from NU8".to_owned(),
        )
    })?;
    Ok(TransparentRecipient::PqP2sh(receiver))
}

pub(crate) fn check_pq_protocol(receiver: &unified::PqP2shReceiver) -> ZeckResult<()> {
    // ZIP 273 permits decoding future schemes. The pinned V7 consensus
    // checker and PCZT creator can only construct format 0 / Bonsai today.
    // Check the selected output here before authorizing even a shielding fee.
    if receiver.scheme() != unified::PqScheme::BONSAI {
        return Err(ZeckError::TransactionBuild(
            "the selected post-quantum output scheme is not active under NU8".to_owned(),
        ));
    }
    Ok(())
}

/// Enforce the same ZIP 273 relay floor as SDK send-max on every output,
/// including direct sweeps and batches constructed after input selection.
pub(crate) fn check_pq_amount(value: u64) -> ZeckResult<()> {
    use zcash_primitives::transaction::fees::transparent::PQ_OUTPUT_DUST_THRESHOLD;
    let minimum = u64::from(PQ_OUTPUT_DUST_THRESHOLD);
    if value < minimum {
        return Err(ZeckError::BelowDustThreshold(format!(
            "the post-quantum output of {value} zatoshis is below the relay minimum of {minimum} zatoshis"
        )));
    }
    Ok(())
}

/// The Sapling receiver of a destination address, if it has one.
///
/// Absent and malformed are different problems with different fixes and must
/// not be reported identically: "this address can never receive shielded
/// value" sends the user for a different address, "these bytes do not decode"
/// sends them to re-copy the one they have.
pub enum SaplingReceiver {
    /// The receiver, and whether it came from a unified address rather than a
    /// bare Sapling one.
    Found(sapling_crypto::PaymentAddress, bool),
    Malformed,
    Absent,
}

/// Why a destination could not be read at all.
pub enum ReceiverLookupError {
    NotAnAddress(String),
    IncorrectNetwork { expected: String, actual: String },
    Unsupported(String),
}

/// Walk a destination address for its Sapling receiver.
///
/// Returns a typed lookup result for imported transparent recovery.
pub fn find_sapling_receiver(
    destination: &str,
    network: crate::ZeckNetwork,
) -> Result<SaplingReceiver, ReceiverLookupError> {
    use zcash_address::{
        unified::{Container, Receiver},
        ConversionError, TryFromAddress, ZcashAddress,
    };
    use zcash_protocol::consensus::NetworkType;

    let parsed = ZcashAddress::try_from_encoded(destination)
        .map_err(|err| ReceiverLookupError::NotAnAddress(err.to_string()))?;

    if let Ok((_, _, ua)) = unified::Address::decode(destination) {
        check_recovery_address(destination, &ua).map_err(ReceiverLookupError::NotAnAddress)?;
    }

    struct Found(SaplingReceiver);
    impl TryFromAddress for Found {
        type Error = &'static str;

        fn try_from_sapling(
            _net: NetworkType,
            data: [u8; 43],
        ) -> Result<Self, ConversionError<Self::Error>> {
            Ok(Found(
                sapling_crypto::PaymentAddress::from_bytes(&data)
                    .map(|a| SaplingReceiver::Found(a, false))
                    .unwrap_or(SaplingReceiver::Malformed),
            ))
        }

        fn try_from_unified(
            _net: NetworkType,
            ua: zcash_address::unified::Address,
        ) -> Result<Self, ConversionError<Self::Error>> {
            for receiver in ua.items() {
                if let Receiver::Sapling(data) = receiver {
                    return Ok(Found(
                        sapling_crypto::PaymentAddress::from_bytes(&data)
                            .map(|a| SaplingReceiver::Found(a, true))
                            .unwrap_or(SaplingReceiver::Malformed),
                    ));
                }
            }
            Ok(Found(SaplingReceiver::Absent))
        }
    }

    let want = network_type(network);
    let retry = parsed.clone();
    parsed
        .convert_if_network::<Found>(want)
        .map(|found| found.0)
        .map_err(|err| match err {
            ConversionError::IncorrectNetwork { expected, actual } => {
                // `convert_if_network` checks the network before the address
                // kind, so a transparent address on the wrong network reports
                // as a network mismatch. Both are true, but only one is
                // fixable: no t-address can receive shielded value on any
                // network, and blaming the network setting sends the user to
                // correct the one thing that is not wrong. Re-run against the
                // address's own network to find out which it really is.
                match retry.convert_if_network::<Found>(actual) {
                    Err(ConversionError::Unsupported(err)) => {
                        ReceiverLookupError::Unsupported(err.to_string())
                    }
                    _ => ReceiverLookupError::IncorrectNetwork {
                        expected: format!("{expected:?}"),
                        actual: format!("{actual:?}"),
                    },
                }
            }
            other => ReceiverLookupError::Unsupported(other.to_string()),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real mainnet unified address with Orchard + Sapling receivers derived from the
    // BIP-39 all-"abandon" test vector (account 0, produced by argos show-keys).
    const UA_ORCHARD_SAPLING: &str =
        "u1nvgt6yr35mhc9wdf4wckvl38476vqy96dx3cwkfdwy4jet9300l5v8l2yg27ql7w9qwm0lf8kncnj9nus4mgete06j3cu3mhrqvstg6swvdya6xgzwhh6a9xxdhxkavvvmztqeuaurjtqfk3dzetuzgnu0zjvmdpe8ehvj53sy6yhzxj";

    // BIP-39 all-"abandon" test vector (no real funds). Used to derive a
    // testnet UA on the fly so the network-mismatch test does not depend on a
    // hard-coded testnet encoding.
    const TEST_SEED: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn valid_unified_address_accepted() {
        let info = validate_destination_address(UA_ORCHARD_SAPLING, ZeckNetwork::Mainnet).unwrap();
        assert!(info.is_unified);
        assert!(info.has_orchard);
        assert!(info.has_sapling);
        assert!(info.destination_ok);
        assert!(!info.has_transparent);
    }

    #[test]
    fn pq_destination_enforces_network_and_only_checks_the_selected_output_scheme() {
        use unified::{Address, Container, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem};
        let (_, _, fixture) = Address::decode(UA_ORCHARD_SAPLING).unwrap();
        let destination = |scheme, orchard| {
            let pq = PqP2shReceiver::from_parts(scheme, [0x5a; 32]);
            let mut items = vec![Uitem::Data(Receiver::PqP2sh(pq))];
            if orchard {
                items.extend(
                    fixture
                        .items()
                        .into_iter()
                        .filter(|r| matches!(r, Receiver::Orchard(_)))
                        .map(Uitem::Data),
                );
            }
            Address::try_from_items(Revision::R2, items)
                .unwrap()
                .encode(&NetworkType::Main)
        };
        let network = ZeckNetwork::Mainnet;
        let pq = destination(PqScheme::BONSAI, false);
        let info = validate_destination_address(&pq, network).unwrap();
        assert!(info.has_transparent && info.selects_pq_p2sh());
        assert!(matches!(
            validate_destination_address(&pq, ZeckNetwork::Testnet),
            Err(ZeckError::WrongNetwork { .. })
        ));
        let future = PqScheme::from_u8(0xff);
        assert!(
            matches!(validate_destination_address(&destination(future, false), network),
            Err(ZeckError::TransactionBuild(reason)) if reason.contains("scheme"))
        );
        let mixed = destination(future, true);
        let info = validate_destination_address(&mixed, network).unwrap();
        assert!(info.has_pq_p2sh && !info.selects_pq_p2sh());
        assert!(matches!(
            nu8_receiver(&mixed, network),
            Ok(crate::transparent_recovery::TransparentRecipient::Ironwood(
                _
            ))
        ));
    }

    #[test]
    fn sapling_with_pq_is_rejected_before_review_or_direct_payment() {
        // Revision 2 "tu" encoding of UA_ORCHARD_SAPLING's Sapling receiver
        // and a Bonsai commitment of [0x5a; 32]. The SDK's safe constructor
        // cannot produce this combination, so test the wire encoding.
        let address = "tu10m4y78lvxdchuyng2eg8nura8j0p4ujnys200dz3tn3xjw5cjne9v4ch2ctg9j65jvxf6hrjug5697ag854zcenz6ka67vr7qt42lpxykdnh5s5we2s8n9u4868e25ey9y45tlf42shs9jlwqytl5cdh25gc94sr";
        assert!(matches!(
            unified::Address::decode(address),
            Err(unified::ParseError::NotPermittedBesidePqP2sh(
                unified::DataTypecode::Sapling
            ))
        ));
        let network = ZeckNetwork::Mainnet;
        assert!(validate_destination_address(address, network).is_err());
        assert!(nu8_receiver(address, network).is_err());
    }

    #[test]
    fn transparent_address_rejected() {
        // t1 address — not a unified address at all
        let err = validate_destination_address(
            "t1dUDJ62ANtmebE8drFg7g2MWYwXHQ6Xu3F",
            ZeckNetwork::Mainnet,
        )
        .unwrap_err();
        assert!(
            matches!(err, ZeckError::DestinationMustBeUnified),
            "got {err:?}"
        );
    }

    #[test]
    fn sapling_address_rejected() {
        // zs1 address — valid Zcash address but not unified
        let err = validate_destination_address(
            "zs16uhd4mux24se6wkm74vld0ec63d4dxt3d7m80l5xytreplkkllrrf9c7fj859mhp8tkcq9hxfvj",
            ZeckNetwork::Mainnet,
        )
        .unwrap_err();
        assert!(
            matches!(err, ZeckError::DestinationMustBeUnified),
            "got {err:?}"
        );
    }

    #[test]
    fn garbage_string_rejected() {
        let err = validate_destination_address("not-an-address", ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    #[test]
    fn empty_string_rejected() {
        let err = validate_destination_address("", ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    // ─── Address resilience (R-A6..R-A9) ──────────────────────────────────────
    //
    // Coverage gaps named in docs/superpowers/test-plans/recovery-resilience.md.
    // None of these inputs are valid destinations; the validator must reject
    // each without panicking and without ambiguous error variants.

    #[test]
    fn very_long_random_string_rejected_without_panic() {
        // R-A6: defends against pathological clipboard / form input. 100 KB
        // of `u` characters is structurally not a unified address but starts
        // with the expected prefix — the decoder must reject rather than
        // hang on a giant Bech32m payload.
        let huge = "u".to_owned() + &"q".repeat(100_000);
        let err = validate_destination_address(&huge, ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    #[test]
    fn revision_two_recipient_expiry_cannot_be_lost_during_recovery() {
        use unified::{Address, Container, MetadataItem, Revision, Uitem};
        let (_, _, ua) = Address::decode(UA_ORCHARD_SAPLING).unwrap();
        let network = ZeckNetwork::Mainnet;
        for expiry in [
            None,
            Some(MetadataItem::ExpiryHeight(1)),
            Some(MetadataItem::ExpiryTime(1)),
            Some(MetadataItem::ExpiryTime(u64::MAX)),
        ] {
            let mut items = ua.items_as_parsed().to_vec();
            let expiring = expiry.is_some();
            items.extend(expiry.map(Uitem::Metadata));
            let destination = Address::try_from_items(Revision::R2, items)
                .unwrap()
                .encode(&NetworkType::Main);
            assert_eq!(
                validate_destination_address(&destination, network).is_err(),
                expiring
            );
            for target in [3_684_999, 3_685_000] {
                let result = crate::transparent_recovery::validate_transparent_destination(
                    &destination,
                    network,
                    target,
                );
                if expiring {
                    assert!(result.unwrap_err().to_string().contains("expiry"));
                } else {
                    result.unwrap();
                }
            }
        }
    }

    #[test]
    fn upper_case_unified_address_rejected() {
        // R-A7: Argos accepts only the canonical lowercase spelling.
        let upper = UA_ORCHARD_SAPLING.to_ascii_uppercase();
        assert!(matches!(
            find_sapling_receiver(&upper, ZeckNetwork::Mainnet),
            Err(ReceiverLookupError::NotAnAddress(_))
        ));
        assert!(upper.starts_with("U1"));
        let err = validate_destination_address(&upper, ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    #[test]
    fn unified_address_with_embedded_whitespace_rejected() {
        // R-A8: a space in the middle of a UA is an immediate Bech32m
        // violation. Embedded NUL too — both should reject before any
        // partial parse.
        let with_space = format!(
            "{}{}{}",
            &UA_ORCHARD_SAPLING[..40],
            " ",
            &UA_ORCHARD_SAPLING[40..]
        );
        let err = validate_destination_address(&with_space, ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");

        let with_nul = format!(
            "{}{}{}",
            &UA_ORCHARD_SAPLING[..40],
            "\x00",
            &UA_ORCHARD_SAPLING[40..]
        );
        let err = validate_destination_address(&with_nul, ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    #[test]
    fn zip321_payment_uri_rejected_as_destination() {
        // R-A9: `zcash:u1…` is a payment URI, not a destination address.
        // Argos's sweep destination field expects a bare address; the URI
        // form must be rejected so users aren't surprised by their entire
        // ZIP-321 URI (including amount/memo parameters) being silently
        // accepted and partially parsed.
        let uri = format!("zcash:{UA_ORCHARD_SAPLING}");
        let err = validate_destination_address(&uri, ZeckNetwork::Mainnet).unwrap_err();
        assert!(matches!(err, ZeckError::InvalidAddress(_)), "got {err:?}");
    }

    // ─── Audit Suggestion 1: destination network validation ───────────────────

    fn testnet_unified_address() -> String {
        let seed = secrecy::SecretString::new(TEST_SEED.to_owned());
        let accounts = crate::derivation::derive_accounts(&seed, ZeckNetwork::Testnet, 1)
            .expect("derive testnet account 0");
        accounts[0].unified_address.clone()
    }

    #[test]
    fn matching_network_unified_address_accepted() {
        // Same testnet UA validated against a testnet scan must pass.
        let ua = testnet_unified_address();
        let info = validate_destination_address(&ua, ZeckNetwork::Testnet).unwrap();
        assert!(info.destination_ok, "got {info:?}");
    }

    #[test]
    fn testnet_address_rejected_on_mainnet_scan() {
        // A testnet UA on a mainnet scan must be rejected up front with
        // WrongNetwork, not surface later as an opaque proposal error.
        let ua = testnet_unified_address();
        let err = validate_destination_address(&ua, ZeckNetwork::Mainnet).unwrap_err();
        match err {
            ZeckError::WrongNetwork { expected, actual } => {
                assert_eq!(expected, "mainnet");
                assert_eq!(actual, "testnet");
            }
            other => panic!("expected WrongNetwork, got {other:?}"),
        }
    }

    #[test]
    fn mainnet_address_rejected_on_testnet_scan() {
        let err =
            validate_destination_address(UA_ORCHARD_SAPLING, ZeckNetwork::Testnet).unwrap_err();
        match err {
            ZeckError::WrongNetwork { expected, actual } => {
                assert_eq!(expected, "testnet");
                assert_eq!(actual, "mainnet");
            }
            other => panic!("expected WrongNetwork, got {other:?}"),
        }
    }
}
