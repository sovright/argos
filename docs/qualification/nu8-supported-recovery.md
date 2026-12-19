# NU8 recovery qualification

**In progress as of 2026-12-19.** This branch upgrades recovery of existing
legacy transparent, Sapling, Orchard and Ironwood funds. Release qualification
still requires dependency review, a SQLite fix and mined recovery evidence.

## Protocol and scope

| Network | NU8 activation | Consensus branch |
| --- | ---: | --- |
| Mainnet | 3,685,000 | `0x42e13092` |
| Testnet | 4,726,000 | `0x42e13092` |

The [NU8 schedule and eligible transaction versions](https://zips.z.cash/zip-0280)
come from the SDK's production parameters. The server's branch describes the
tip. Review and submission use the next block. V5 and V6 remain valid under
the new branch. Recovery uses V6 by default and V7 for PQ payments. Crossing
activation invalidates prior signatures even when version, fee and inputs
are unchanged. A retry preserves signed bytes and refuses an obsolete branch.

- [ZIP 219](https://zips.z.cash/zip-0219) closes Sapling to new value.
  For shielded destinations, direct transparent recovery pays through a Sapling
  receiver before activation and an Orchard receiver into Ironwood after it.
  HD recovery checks the final destination before offering a paid shielding
  step. A subsequent send requires another review after mining and rescanning.
- [ZIP 273](https://zips.z.cash/zip-0273) allows a Revision 2 Unified Address
  with only a PQ P2SH receiver. Argos sends a format 0 Bonsai output from NU8.
  A paired Orchard receiver takes priority. The SDK rejects a Sapling and
  PQ P2SH pair. Direct recovery accepts a public receiver only if the same
  address passes the public-payment review rule. A damaged Orchard receiver stops
  recovery. A PQ payment exposes the amount and receiver permanently. Reusing
  the receiver links payments across accounts or batches. The payment carries
  no memo. Argos checks the scheme, commitment, amount and V7 fee, including
  when a separate donation is paid to a shielded receiver.
- The 42-byte PQ output adds two transparent output actions. Every payment
  must meet the 57-zatoshi relay minimum after fees. That minimum does not
  guarantee an economical future spend. Before offering internal shielding
  Argos checks that a subsequent PQ withdrawal could cover at least its
  minimum fee and a relayable output. Final selection requires a fresh review.
- Sapling-only spends may still pay Sapling. At NU8, Argos separates Sapling
  spends from other input pools even for full withdrawals because the builder
  pads the Sapling bundle with outputs. For mixed HD inputs, the review
  lists each separate batch that cannot cover its fee and recipient minimum.
  Only payable batches contribute to the quoted send and fee totals. If a
  donation prevents recovery, Argos retries the proposal without it. Argos
  retains the existing ZIP 218 limits.
- [ZIP 317](https://zips.z.cash/zip-0317) pricing uses the actual target height,
  padded bundles and version-specific input sizes. A 16-input direct V6 sweep
  costs 18,000 zatoshis just before NU8 and 17,000 at activation. The same
  inputs sent directly to a PQ receiver at NU8 cost 16,000 zatoshis in V7.
- Use a lowercase [Unified Address](https://zips.z.cash/zip-0316) without
  expiry metadata. Direct receiver extraction and the durable retry journal
  cannot preserve every recipient expiry constraint, so recovery refuses
  expiring addresses before review.
- `orchard_zatoshis` reports Orchard plus Ironwood. The scanner checks both
  histories and distinguishes the two pools when checking output ownership.
  Recovery does not derive post-quantum transparent addresses or sign with
  their keys. When the SDK reports such funds, including uneconomic outputs,
  each affected account warns about the excluded amount. Supported balances
  remain recoverable, including on the same account. A zero result cannot
  exclude undiscovered post-quantum funds.
- Sprout remains unsupported. These sweeps are user-directed recoveries.
  They do not implement scheduled ZIP 318 migrations.

## Evidence and reproduction

The local macOS run with Rust 1.91.1 passed the default build, formatting and
strict Clippy. The all-feature workspace suite passed 1,165 tests with 41
ignored. The live scan below ran separately. All 197 GUI interaction tests
passed. Chromium and WebKit each passed 26 layout checks.

A SQLite regression scans a 3,000-zatoshi Sapling note and 1,000,000 zatoshis
in Ironwood. Both payment forms skip just the Sapling note. The shielded
quote pays 998,000 zatoshis and the public PQ quote pays 996,000. Other
regressions cover the exact batch fee and relay thresholds, standalone
transparent balances, and an unsupported PQ input on a recoverable account.

Use Rust 1.91 with the checked-in lockfile. The default test suite is offline.
The separate public Testnet check below is opt-in.

```sh
export RUSTFLAGS='' CARGO_INCREMENTAL=0
python3 scripts/check-nu8-sdk.py
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features --no-fail-fast
node --test tests/gui/*.test.cjs
cargo vet --locked
cargo deny check advisories bans licenses sources
```

| Check | What it exercises |
| --- | --- |
| `nu8_readiness` | Branch boundaries on both networks, signed synthetic V5/V6/V7 wire and PCZT round trips, contextual V7 checks and three mined Testnet coinbases |
| `nu8_imported_sweep` | A synthetic encrypted Sapling note from the last NU7 block, SQLite scanning, standalone-key proving and signing through PCZT at NU8, spend nullifier, fee and recipient decryption for Sapling and Ironwood, plus a V7 PQ-only payment with the exact scheme, commitment and value |
| `service::nu8_tests` | SQLite scan and shielding preflight, fee and dust boundaries, signed HD send from a synthetic Sapling note to a PQ receiver, rejection of a substituted payment and pricing of a separate shielded donation |
| `transparent_recovery` | Signed 16-input synthetic sweeps of 1,600,000 zatoshis into a decrypted 1,583,000-zatoshi Ironwood note or a 1,584,000-zatoshi V7 PQ output |
| `nu7_limits`, `service`, `nu7` and `reconciliation` | Pool separation, fee conservation, review identity, activation and reorg checks, refusal to resubmit stale signatures without rewriting the journal |
| `nu7_readiness` and scan tests | Retained pre-NU7 SQLite fixture migration, account imports and resumption, Ironwood-only activity and balance display |

### Public chain evidence

On 2026-12-16 the public `testnet.zec.rocks:443` endpoint reported lightwalletd
v0.7.0. The offline vectors in `crates/zeck-core/tests/nu8_readiness.rs` use
`GetBlock(height).vtx[0].txid` and the matching `GetTransaction` bytes. Heights
and the adjacent block links were checked. Block hashes use display order.

| Height | Coinbase | Block hash |
| ---: | --- | --- |
| 4,725,999 | V6 | `00001b4b6e6176b61c16b12783ef90c3e0133cd62e1d5bfa8fd4b83ed899bec4` |
| 4,726,000 | V7 | `0000192b58c1243a6fc53a41732593296ceee18de4923a0c354697acbad04b6d` |
| 4,726,001 | V7 | `000014a16b9bd2a6d94ab15d32e8cd25b8320ba365c8b41afd0608c4760ecf8d` |

The following read-only test uses the production TLS client and tip validation,
downloads the tree state and compact block range, and scans the three blocks
through Argos's memory cache into a temporary wallet with a synthetic account.
It passed with Testnet tip 4,752,380 and fully scanned height 4,726,001.
It sends no wallet addresses or transactions. This is single-server evidence.

```sh
RUSTFLAGS='' CARGO_INCREMENTAL=0 cargo test --locked -p argos-core --lib \
  nu8_testnet_compact_scan_across_activation -- --ignored --nocapture
```

## Release blockers

1. The published wallet backend, SQLite and PCZT crates used by Argos 2.0.0
   lack the coordinated NU8 changes. All 14 librustzcash packages use
   [revision 9c5ac830](https://github.com/zcash/librustzcash/tree/9c5ac830752a2b02c6a89826fd572bd54c37d9ba).
   Several Git packages retain their published version numbers. CI checks the
   full revision and requires third-party treatment in cargo-vet. The locked
   store lacks deploy reviews for these 14 Git packages and seven registry
   packages (`blake2`, `cookie`, `form_urlencoded`, `pin-project-lite`, `url`,
   `zcash_script` and `zpq-blake2-160`). No new exemptions were added.
   Follow the [review policy](../../supply-chain/README.md) or move
   the entire stack to compatible reviewed releases and repeat qualification.
   The newer wallet backend 0.26.0 checks transaction size and ZIP 218 limits
   before returning a send-max proposal. A migration must preserve recovery
   of oversized accounts that Argos currently splits after selection.
2. Cargo-deny flags [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)
   on the inherited `libsqlite3-sys 0.35.0`. The pinned SDK requires bundled
   `rusqlite 0.37`. Coordinate the wallet and SQLite upgrade to a patched
   release and repeat database migration and workspace tests. Bans, sources
   and licenses pass. No advisory exception was added.
3. Run a funded rehearsal on a separate NU8-aware private node and proxy with
   isolated state and synthetic keys. Verify HD shielding and follow-up,
   mixed shielded batches, standalone transparent sweeps and imported Sapling
   PCZT. Include PQ-only and mixed Orchard/PQ destinations. Record mined
   txids, fees, received amounts and recovery from an interrupted batch
   across activation. The existing NU7 Docker profiles
   pin earlier binaries. The NU7 waiver for 2.0.0 does not cover NU8.
