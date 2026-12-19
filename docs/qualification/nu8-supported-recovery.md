# NU8 recovery qualification

**Local qualification completed on 2026-12-19.** The supported paths for
legacy transparent, Sapling, Orchard and Ironwood funds passed the
[funded rehearsal](#funded-nu8-rehearsal). The version and this report
are separate from publication of signed binaries.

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
strict Clippy. The all-feature workspace suite passed 1,167 tests with 49
ignored. The eight private scenarios ran separately. All 197 GUI interaction tests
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
cargo deny --locked check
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

## Release qualification

### Dependency review

On 2026-12-19, `cargo vet --locked` and `cargo deny --locked check` passed.
The 22 new [automated source reviews](../../supply-chain/audits.toml)
are local to Argos. The configuration, imported audits, publisher trust
and exemptions are unchanged. The reviews cover eight registry versions
and 14 Git packages at
[9c5ac830](https://github.com/zcash/librustzcash/tree/9c5ac830752a2b02c6a89826fd572bd54c37d9ba).
They evaluate the locked dependency graph for the Argos feature set.
They give no assurance about the cryptographic strength of new protocols.

Two records cover full registry sources (`blake2` and `zpq-blake2-160`).
Nine are deltas from existing baselines. Eleven record acceptance of the
exact Git revision based on published sources and review of the changes
between those releases and the pin. For those eleven, the release archive
hashes, publication dates and author IDs were checked against crates.io and
the existing repository trust windows. The comparison baselines below
are evidence for those decisions. Their metadata stays outside imports.lock.

| Published baseline | Scope of comparison with the pin |
| --- | --- |
| equihash 0.3.1, zcash_encoding 0.6.0, zcash_keys 0.18.1 | Conversion and parameter refactoring, documentation, imports and workspace dependencies |
| zcash_address 0.15.1, zcash_proofs 0.32.0, zcash_transparent 0.13.1, zip321 0.11.0 | Identical Rust sources plus review of dependency and packaging differences |
| zcash_primitives 0.32.1, zcash_protocol 0.12.1 | Documentation, features, tests and the later ZIP 218 helpers. Argos applies its own limits. |
| zcash_client_backend 0.26.0, zcash_client_sqlite 0.24.0 | Input selection, reply checks, confirmations, database queries and maturity handling. The pinned revision predates additional checks in these releases. PQ inputs remain unsupported. |

Before changing the SDK, recheck oversized accounts. Argos splits them
after input selection and newer backends can reject the initial send-max
proposal. Keep the coordinated stack on one revision until it can be
upgraded and qualified together.

### SQLite

The SDK requires rusqlite 0.37. The [manifest-only backport](../../vendor/rusqlite/README.argos.md)
bundles SQLite 3.54.1 through libsqlite3-sys 0.39.1, including the
[RUSTSEC-2026-0459 fix](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).
The source check compares the wrapper with the upstream archive. Tests
check the linked SQLite version, migrate an old wallet fixture and verify
that accounts and queued scans survive reopening. No advisory waiver was added.

### Funded NU8 rehearsal

All eight [private scenarios](../../tests/regtest/README.md#funded-nu8-rehearsal)
passed on 2026-12-19 with synthetic funds. Zebra 8.0.1 and lightwalletd 0.7.0
ran on an isolated Docker network with fresh state. The node and proxy
agreed on the hashes and transaction contents of blocks 32,499 through
32,501. The coinbase format changed from V6 to V7 at 32,500.

The treasury transfer `ed929e2a5362bdbcfa671b5893160c9bc71228615e5121552bba4612471f0c14`
mined at 32,491 and paid 1,000,000 zatoshis to each of seven recipients.
All amounts in the table are zatoshis. The shielding output was spent by
the final withdrawal. External receipts totaled 6,975,000 and fees totaled
25,000, excluding the treasury setup.

| Case | Block | Format | Fee | Received | Private transaction ID |
| --- | ---: | --- | ---: | ---: | --- |
| Interrupted HD account 0 | 32,495 | V6 | 4,000 | 996,000 | `38d84440adfaf816c77d0b2aea1ac38984caf6a570ac4b652e7f7bfa318d3b06` |
| Resumed HD account 1 | 32,502 | V6 | 4,000 | 996,000 | `26737554d712f2f466b840816ef1e5e4b506ad65995ce721e1ab9c573fc15d09` |
| Standalone transparent to PQ-only | 32,506 | V7 | 2,000 | 998,000 | `033b6b614d53ce5e38490a84b7f9cea6d2efcb577557684cdd974001b2fe53cb` |
| Imported Sapling PCZT | 32,510 | V6 | 4,000 | 996,000 | `e3e2403be55ced7feaeb5c50fb684f8205f5a82bccbdcc3a2a5704e895bbcb18` |
| Mixed account, Sapling | 32,514 | V6 | 4,000 | 996,000 | `608080229068bdd0a122906451000a0816badc67a4b01a909d9c93548e0cff6e` |
| Mixed account, Ironwood | 32,518 | V6 | 2,000 | 998,000 | `7e6200cb6072f3a46fcaba904b91c47e868305931fc3776fe854a272c96860dd` |
| HD shielding, internal | 32,522 | V6 | 3,000 | 997,000 | `5605411540adf00f9be56128ea761779dc7c3dd156f257ca9b230dc2cac47748` |
| HD withdrawal after new review | 32,526 | V6 | 2,000 | 995,000 | `a8eb3d297be1c8a50aa839a330da8fc5b0ea5b6053b688829c3087ad31d6b230` |

The interruption test cancelled execution after Zebra accepted the first
transaction. After crossing activation it reopened the same workspace,
reconciled that receipt and reviewed only the remaining account. The
post-activation withdrawals to mixed Orchard/PQ addresses were checked
by decrypting the recipient's Ironwood notes. The standalone test checked
the mined V7 receiver, amount and fee. At 32,529 the chain contained
exactly the nine expected non-coinbase transactions since funding, with
an empty mempool.

This is one private node behind one proxy. It tests cancellation and restart
within a process. A process crash, independent confirmation sources and
public-network settlement remain outside this rehearsal. A single-source
receipt cannot establish that it is safe to discard a wallet.
