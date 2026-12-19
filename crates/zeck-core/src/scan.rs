use std::{
    borrow::BorrowMut,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
};

use crate::workspace::WalletRng;
use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension};
use rustls::crypto::ring::default_provider;
use secrecy::ExposeSecret;
use secrecy::SecretVec;
use tokio::sync::Mutex;
use tonic::{
    body::Body as TonicBody,
    client::GrpcService,
    codegen::{Body, Bytes, StdError},
};
use tracing::{info, warn};
use zcash_client_backend::{
    data_api::{
        chain::{error::Error as ChainError, BlockCache, BlockSource},
        scanning::ScanRange,
        wallet::{input_selection::LockFilter, ConfirmationsPolicy},
        Account as _, AccountBalance, AccountBirthday, AccountPurpose, CoinbaseFilter, InputSource,
        WalletRead, WalletWrite, Zip32Derivation,
    },
    proto::{
        compact_formats::CompactBlock,
        service::{
            compact_tx_streamer_client::CompactTxStreamerClient, BlockId, Empty,
            GetAddressUtxosArg, LightdInfo,
        },
    },
    sync,
};
use zcash_client_sqlite::{util::SystemClock, AccountUuid, WalletDb};
use zcash_keys::{
    address::TransparentReceiver, encoding::AddressCodec, keys::transparent::AccountPrivKey,
};
use zcash_protocol::consensus::{BlockHeight, MAIN_NETWORK, TEST_NETWORK};
use zcash_transparent::address::TransparentAddress;
use zip32::{fingerprint::SeedFingerprint, AccountId};

use crate::{
    derivation::{
        derive_accounts_from_seed, derive_exact_account_from_seed,
        legacy_transparent_account_key_from_seed, legacy_transparent_pubkey,
        transparent_address_from_seed,
    },
    error::{ZeckError, ZeckResult},
    lightwalletd::{
        build_probe, describe_lightwalletd_endpoints, validate_lightwalletd_network,
        validated_lightwalletd_endpoints,
    },
    models::{
        in_sandblasting_zone, AccountBalancePreview, AddressScope, DerivedAccount, DiscoveryPool,
        GapExtension, LightwalletdProbe, RuntimeScanConfig, ScanDiscovery, ScanHandle, ScanPhase,
        ScanProgress, ScanSummary, SkippedSweepAccount, SleepEvent,
    },
    workspace::{
        consensus_network, mark_session_completed, open_wallet_db, touch_session_last_run,
        write_session_metadata, RecoveryWorkspace, SessionMetadata,
    },
};

/// Best-effort wall-clock for sidecar timestamps. Returns 0 if the system
/// clock is set before the Unix epoch (the sidecar is not security-relevant
/// and a wrong timestamp is not worth surfacing as an error to the user).
fn now_epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

use crate::wallet_file_import::MAX_ACCOUNT_SCAN_COUNT;

/// Blocks downloaded and scanned per batch unless the caller chose otherwise.
/// The in-memory block cache holds one batch, so this bounds its size.
const SYNC_BATCH_SIZE: u32 = 1_000;

/// The range [`set_sync_batch_size`] clamps to: below this a scan is all
/// round-trips; above it one batch in the spam era is gigabytes.
const SYNC_BATCH_RANGE: std::ops::RangeInclusive<u32> = 10..=10_000;

static SYNC_BATCH_BLOCKS: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(SYNC_BATCH_SIZE);

/// Trade scan speed for memory: fewer blocks per batch means a smaller
/// block cache and less decryption work in flight, at the cost of more
/// round-trips to lightwalletd. Process-wide, set once by the application before a
/// scan starts (`--scan-batch-size` in the CLI or GUI executable). Returns the
/// value actually used, after clamping to [`SYNC_BATCH_RANGE`].
pub fn set_sync_batch_size(blocks: u32) -> u32 {
    let blocks = blocks.clamp(*SYNC_BATCH_RANGE.start(), *SYNC_BATCH_RANGE.end());
    SYNC_BATCH_BLOCKS.store(blocks, std::sync::atomic::Ordering::Relaxed);
    blocks
}

/// The batch size scans use.
pub fn sync_batch_size() -> u32 {
    SYNC_BATCH_BLOCKS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug)]
enum CacheError {
    MissingBlock(BlockHeight),
    Corrupted(String),
}

impl std::fmt::Display for CacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBlock(height) => write!(f, "missing compact block at height {height}"),
            Self::Corrupted(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for CacheError {}

/// In-memory block cache that holds at most one scan batch (~1,000 blocks).
/// `sync::run` deletes each range immediately after scanning, so no more than
/// one batch is ever live. This eliminates all cache.sqlite I/O: the protobuf
/// encode/decode cycles, fsyncs, and incremental-vacuum work that the
/// `SqliteBlockCache` predecessor required.
struct MemoryBlockCache(StdMutex<std::collections::BTreeMap<u32, CompactBlock>>);

impl MemoryBlockCache {
    fn new() -> Self {
        Self(StdMutex::new(std::collections::BTreeMap::new()))
    }

    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, std::collections::BTreeMap<u32, CompactBlock>>, CacheError>
    {
        self.0
            .lock()
            .map_err(|_| CacheError::Corrupted("block cache mutex was poisoned".to_owned()))
    }
}

impl MemoryBlockCache {
    /// Remove `[start, end)` of `range` from the cache.
    fn evict(&self, range: &ScanRange) -> Result<(), CacheError> {
        let start = u32::from(range.block_range().start);
        let end = u32::from(range.block_range().end);
        let mut guard = self.lock()?;
        // `BTreeMap` has no remove-range; `split_off` twice removes
        // `[start, end)` without visiting unrelated entries.
        let mut tail = guard.split_off(&start);
        let keep = tail.split_off(&end);
        guard.extend(keep);
        Ok(())
    }
}

impl BlockSource for MemoryBlockCache {
    type Error = CacheError;

    fn with_blocks<F, DbErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_row: F,
    ) -> Result<(), ChainError<DbErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), ChainError<DbErrT, Self::Error>>,
    {
        fn to_chain_error<DbErrT>(err: CacheError) -> ChainError<DbErrT, CacheError> {
            ChainError::BlockSource(err)
        }

        let start_height = from_height.map_or(0u32, u32::from);
        let row_limit = limit.unwrap_or(usize::MAX);
        let guard = self.lock().map_err(to_chain_error)?;

        let mut expected = from_height;
        for (&height, block) in guard.range(start_height..).take(row_limit) {
            let height = BlockHeight::from_u32(height);
            if let Some(expected_height) = expected {
                if height != expected_height {
                    return Err(to_chain_error(CacheError::MissingBlock(expected_height)));
                }
            }
            with_row(block.clone())?;
            expected = expected.map(|h| h + 1);
        }

        if let Some(expected_height) = expected {
            if expected_height == from_height.unwrap_or(BlockHeight::from_u32(start_height)) {
                return Err(to_chain_error(CacheError::MissingBlock(expected_height)));
            }
        }

        Ok(())
    }
}

#[async_trait]
impl BlockCache for MemoryBlockCache {
    fn get_tip_height(
        &self,
        range: Option<&ScanRange>,
    ) -> Result<Option<BlockHeight>, Self::Error> {
        let (start_height, end_height) = range
            .map(|r| {
                (
                    u32::from(r.block_range().start),
                    u32::from(r.block_range().end),
                )
            })
            .unwrap_or((0, u32::MAX));
        Ok(self
            .lock()?
            .range(start_height..end_height)
            .next_back()
            .map(|(&height, _)| BlockHeight::from_u32(height)))
    }

    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let start = range.block_range().start;
        let end = range.block_range().end;
        let guard = self.lock()?;
        let mut blocks = Vec::new();
        let mut expected = start;
        for (&height, block) in guard.range(u32::from(start)..u32::from(end)) {
            let height = BlockHeight::from_u32(height);
            if height != expected {
                if blocks.is_empty() {
                    return Err(CacheError::MissingBlock(expected));
                }
                break;
            }
            blocks.push(block.clone());
            expected = expected + 1;
        }
        Ok(blocks)
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        let mut guard = self.lock()?;
        for block in compact_blocks {
            guard.insert(u32::from(block.height()), block);
        }
        Ok(())
    }

    /// Evicts `range` when called, not when awaited.
    ///
    /// `sync::run` pushes each batch's delete future into a Vec and awaits
    /// them all only when the whole pass ends — its comment assumes a cache
    /// whose delete spawns the work. As an `async fn` this did nothing until
    /// then, so every compact block from the birthday to the tip stayed in
    /// memory for the entire scan: a user's scan was OOM-killed at 11 GiB
    /// resident on a 16 GB machine. Written out rather than as `async fn` so
    /// the eviction runs in the synchronous part; the returned future only
    /// reports the result.
    fn delete<'life0, 'async_trait>(
        &'life0 self,
        range: ScanRange,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), Self::Error>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let result = self.evict(&range);
        Box::pin(std::future::ready(result))
    }
}

#[derive(Debug, Clone)]
pub struct TrackedAccount {
    pub wallet_account_id: AccountUuid,
    pub derived: DerivedAccount,
    pub transparent_receivers: Vec<TransparentAddress>,
    pub spend_authority: TrackedSpendAuthority,
    /// The subset controlled by imported private keys, even when those
    /// receivers share an HD account's wallet-database balance row.
    pub standalone_transparent_receivers: Vec<TransparentAddress>,
    pub(crate) transparent_key_coordinates: Vec<TrackedTransparentKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedSpendAuthority {
    Hd {
        zip32_index: u32,
    },
    ImportedSapling {
        key_index: usize,
        wallet_account_id: AccountUuid,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StandaloneTransparentBalance {
    pub zatoshis: u64,
    pub utxo_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrackedTransparentKey {
    pub address: TransparentAddress,
    pub scope: AddressScope,
    pub index: u32,
}

enum TransparentImportMode<'a> {
    Legacy(&'a AccountPrivKey),
    Standard,
    Range {
        account: &'a AccountPrivKey,
        config: &'a crate::models::TransparentScanConfig,
    },
}

#[derive(Debug)]
pub struct ScanTaskState {
    pub progress: ScanProgress,
    pub cancelled: Arc<AtomicBool>,
    pub workspace: Option<RecoveryWorkspace>,
    pub tracked_accounts: Vec<TrackedAccount>,
    /// Original import positions that survived overlap and duplicate checks.
    pub standalone_sapling_indices: Vec<usize>,
    pub standalone_transparent_indices: Vec<usize>,
    pub standalone_transparent_balances:
        std::collections::HashMap<u32, StandaloneTransparentBalance>,
}

impl ScanTaskState {
    pub fn new(handle: ScanHandle) -> Self {
        Self {
            progress: ScanProgress {
                handle,
                phase: ScanPhase::Idle,
                blocks_scanned: 0,
                blocks_total: 0,
                synced_to_height: None,
                elapsed_seconds: None,
                estimated_remaining_seconds: None,
                accounts: vec![],
                discoveries: vec![],
                summary: None,
                server: None,
                message: None,
                error: None,
                sleep_event: None,
                in_sandblasting_zone: false,
                gap_extension: None,
            },
            cancelled: Arc::new(AtomicBool::new(false)),
            workspace: None,
            tracked_accounts: vec![],
            standalone_sapling_indices: vec![],
            standalone_transparent_indices: vec![],
            standalone_transparent_balances: std::collections::HashMap::new(),
        }
    }
}

pub type SharedScanTaskState = Arc<Mutex<ScanTaskState>>;

struct ProgressPoller {
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProgressPoller {
    fn start(
        workspace: RecoveryWorkspace,
        network: crate::models::ZeckNetwork,
        state: SharedScanTaskState,
        effective_birthday: u32,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let task = tokio::spawn(async move {
            let scan_started = std::time::Instant::now();
            // Sleep detection: each tick records (Instant, SystemTime). If
            // wall-clock advances much more than the monotonic delta between
            // two consecutive ticks, the OS almost certainly suspended us.
            // Threshold of 30s avoids false positives from scheduler hiccups
            // while still catching the shortest realistic suspend.
            const SLEEP_DETECTION_THRESHOLD: std::time::Duration =
                std::time::Duration::from_secs(30);
            let mut last_tick: Option<(std::time::Instant, std::time::SystemTime)> = None;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let now_mono = std::time::Instant::now();
                let now_wall = std::time::SystemTime::now();
                // The sleep gap is what wall-clock advanced *beyond* the
                // monotonic delta — i.e. the time the process was paused.
                let sleep_gap = match last_tick {
                    Some((prev_mono, prev_wall)) => {
                        let mono_delta = now_mono.saturating_duration_since(prev_mono);
                        let wall_delta = now_wall
                            .duration_since(prev_wall)
                            .unwrap_or(std::time::Duration::ZERO);
                        let gap = wall_delta.saturating_sub(mono_delta);
                        if gap >= SLEEP_DETECTION_THRESHOLD {
                            Some((prev_wall, gap))
                        } else {
                            None
                        }
                    }
                    None => None,
                };
                last_tick = Some((now_mono, now_wall));

                let scanned_height = if let Ok(db) =
                    open_wallet_db(workspace.wallet_db_path(), consensus_network(network))
                {
                    db.get_wallet_summary(ConfirmationsPolicy::MIN)
                        .ok()
                        .flatten()
                        .map(|s| u32::from(s.fully_scanned_height()))
                } else {
                    None
                };

                let mut guard = state.lock().await;
                if let Some(scanned_height) = scanned_height {
                    guard.progress.blocks_scanned = block_delta(scanned_height, effective_birthday);
                    guard.progress.synced_to_height = Some(u64::from(scanned_height));
                    // Store scan-phase elapsed so get_scan_progress can compute an
                    // accurate rate that excludes pre-scan phases (seed validation,
                    // key derivation, lightwalletd probing).
                    guard.progress.elapsed_seconds = Some(scan_started.elapsed().as_secs());
                    guard.progress.in_sandblasting_zone =
                        in_sandblasting_zone(scanned_height, network);
                }
                if let Some((slept_at, gap)) = sleep_gap {
                    let last_seconds = gap.as_secs();
                    let slept_at_unix = slept_at
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let resumed_at_unix = now_wall
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let event = guard.progress.sleep_event.get_or_insert(SleepEvent {
                        slept_at_unix,
                        resumed_at_unix,
                        last_sleep_seconds: 0,
                        total_lost_seconds: 0,
                        event_count: 0,
                    });
                    event.slept_at_unix = slept_at_unix;
                    event.resumed_at_unix = resumed_at_unix;
                    event.last_sleep_seconds = last_seconds;
                    event.total_lost_seconds =
                        event.total_lost_seconds.saturating_add(last_seconds);
                    event.event_count = event.event_count.saturating_add(1);
                }
            }
        });
        Self { stop, task }
    }

    async fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.task.await;
    }
}

pub(crate) async fn run_recovery_scan(state: SharedScanTaskState, config: RuntimeScanConfig) {
    match run_recovery_scan_inner(state.clone(), config).await {
        Ok(()) | Err(ZeckError::Cancelled) => {}
        Err(err) => {
            let mut guard = state.lock().await;
            guard.progress.phase = ScanPhase::Error;
            guard.progress.error = Some(err.to_string());
            guard.progress.message = Some(if guard.progress.accounts.is_empty() {
                "Recovery scan failed before any legacy addresses were derived.".to_owned()
            } else if guard.progress.server.is_none() {
                "Legacy addresses were derived locally, but lightwalletd probing failed before shielded recovery could begin."
                    .to_owned()
            } else {
                "Partial results are shown below, but the recovery scan ended before the wallet workspace finished syncing."
                    .to_owned()
            });
        }
    }
}

async fn run_recovery_scan_inner(
    state: SharedScanTaskState,
    config: RuntimeScanConfig,
) -> ZeckResult<()> {
    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ValidatingSeed;
        guard.progress.message = Some(format!(
            "Validating keys from {}.",
            config.key_source.describe()
        ));
    }

    // Every account slot the HD scanner walks is derived from a seed. A
    // key source without one is scanned by `run_imported_scan` instead,
    // which registers the wallet file's own keys as accounts.
    //
    // A source with neither a seed nor importable keys is refused rather
    // than scanned as zero accounts: a successful-but-empty scan is the
    // failure mode a user recovering real funds would most easily mistake
    // for an answer.
    let seed = match config.key_source.wallet_seed()? {
        Some(seed) => seed,
        None => {
            let keys = config.key_source.imported_keys().ok_or_else(|| {
                ZeckError::InvalidConfig(format!(
                    "{} has no HD seed and no importable keys, so there is nothing to scan.",
                    config.key_source.describe()
                ))
            })?;
            // This branch used to refuse with a message naming the
            // transparent-only path — which only the CLI implemented, at its
            // own front end. The GUI handed the same wallet straight here and
            // showed the user that refusal, telling them their recoverable
            // funds were unrecoverable. A transparent-only `wallet.dat` is the
            // most common legacy zcashd shape, so that was the default
            // experience for it.
            //
            // Scope, stated honestly: this fixes the GUI. The CLI still
            // dispatches transparent-only at its own front end
            // (`main.rs`, `is_transparent_only`) and returns through
            // `print_transparent_report`, so it never reaches this match. The
            // *predicate* is shared — both sides classify through
            // `classify_recovery_route` — but the scan invocation is not, and
            // the two produce different observable output. Routing the CLI
            // through here would change what it prints, so it is a deliberate
            // follow-up rather than something this branch quietly did.
            match crate::key_source::classify_recovery_route(keys) {
                crate::key_source::RecoveryRoute::TransparentOnly => {
                    return run_transparent_only_scan(state, &config, keys).await;
                }
                crate::key_source::RecoveryRoute::Nothing => {
                    return Err(ZeckError::InvalidConfig(format!(
                        "{} contains no transparent or Sapling keys, so there is nothing \
                         to scan.",
                        config.key_source.describe()
                    )));
                }
                // A mnemonic would have produced a seed above, so `Hd` is
                // unreachable here; `ImportedAccounts` falls through.
                _ => {}
            }
            return run_imported_scan(state, &config, keys).await;
        }
    };
    let workspace = RecoveryWorkspace::from_runtime(&config)?;
    workspace.initialize(config.network, &seed)?;
    let transparent_account = legacy_transparent_account_key_from_seed(config.network, &seed)?;

    // Sidecar v1: written once we have a workspace on disk and before any
    // long-running probe/sync work. `target_height` is unknown until the
    // lightwalletd probe succeeds, so it starts as `None` and is filled in
    // below. An interrupted scan that never reached the probe still surfaces
    // in the launch-time list, just without progress numbers.
    let session_label = if config.label.trim().is_empty() {
        "(unlabeled scan)".to_owned()
    } else {
        config.label.clone()
    };
    if let Err(err) = write_session_metadata(
        workspace.root(),
        &SessionMetadata::new_in_progress(
            session_label.clone(),
            config.network,
            config.birthday,
            None,
            now_epoch_seconds(),
        )
        .with_match_coordinates(config.key_source.match_coordinates().cloned())
        .with_transparent_scan(config.transparent_scan),
    ) {
        if config.key_source.match_coordinates().is_some() || config.transparent_scan.is_some() {
            return Err(err);
        }
        warn!("failed to write initial session sidecar (continuing): {err}");
    }

    {
        let mut guard = state.lock().await;
        guard.workspace = Some(workspace.clone());
    }

    let (max_accounts, mut target_accounts) =
        hd_scan_bounds(&config, config.key_source.imported_keys())?;
    let mut imported_accounts = 0u32;
    let mut gap_extension_pass = 0u32;
    let network = consensus_network(config.network);
    let initial_accounts = derive_scan_accounts(
        &seed,
        config.network,
        target_accounts,
        config.transparent_scan.as_ref(),
    )?;

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::DerivingKeys;
        guard.progress.message = Some(format!(
            "Derived {target_accounts} wallet account(s) locally. Checking lightwalletd next."
        ));
    }
    initialize_accounts(&state, &initial_accounts).await;

    let configured_endpoints = describe_lightwalletd_endpoints(&config.lightwalletd_url);

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ProbingLightwalletd;
        guard.progress.message = Some(format!(
            "Connecting to {configured_endpoints} and checking chain metadata.",
        ));
    }

    let _ = default_provider().install_default();
    let (mut client, endpoint, response) =
        probe_valid_lightwalletd_endpoints(&config.lightwalletd_url, config.network).await?;
    let chain_tip_height = u32::try_from(response.block_height)
        .map_err(|_| ZeckError::Lightwalletd("chain tip height overflowed u32".to_owned()))?;
    let probe: LightwalletdProbe = build_probe(endpoint, &response);
    // Clamp birthday to sapling_activation_height + 1 so we never request a
    // pre-Sapling treestate (block 419199 and earlier have no Sapling tree).
    let sapling_floor = u32::try_from(response.sapling_activation_height)
        .unwrap_or(419_201)
        .saturating_add(1);
    let effective_birthday = config.birthday.max(sapling_floor).min(chain_tip_height);
    let birthday_treestate = client
        .get_tree_state(BlockId {
            height: u64::from(effective_birthday.saturating_sub(1)),
            hash: vec![],
        })
        .await
        .map_err(|err| ZeckError::Lightwalletd(err.to_string()))?
        .into_inner();
    let account_birthday = AccountBirthday::from_treestate(
        birthday_treestate,
        Some(BlockHeight::from_u32(chain_tip_height)),
    )
    .map_err(|_| ZeckError::Wallet("constructing account birthday from treestate".to_owned()))?;

    {
        let mut guard = state.lock().await;
        guard.progress.server = Some(probe);
        guard.progress.blocks_total = block_delta(chain_tip_height, effective_birthday);
    }

    // Update the sidecar with the chain tip we just observed so the resume
    // UI can show "scanned X / Y" instead of "scanned X / ?". Best-effort.
    if let Err(err) = write_session_metadata(
        workspace.root(),
        &SessionMetadata::new_in_progress(
            session_label.clone(),
            config.network,
            config.birthday,
            Some(chain_tip_height),
            now_epoch_seconds(),
        )
        .with_match_coordinates(config.key_source.match_coordinates().cloned())
        .with_transparent_scan(config.transparent_scan),
    ) {
        warn!("failed to update session sidecar with target height (continuing): {err}");
    }

    if let Some(account_index) = config.key_source.exact_hd_account() {
        let derived = derive_exact_account_from_seed(&seed, config.network, account_index)?;
        initialize_accounts(&state, std::slice::from_ref(&derived)).await;
        import_accounts_scoped(
            &workspace,
            config.network,
            &seed,
            &account_birthday,
            TransparentImportMode::Standard,
            std::slice::from_ref(&derived),
            &state,
        )
        .await?;
        {
            let mut guard = state.lock().await;
            guard.progress.phase = ScanPhase::ScanningShielded;
            guard.progress.message = Some(format!(
                "Syncing the exact matched ZIP-32 account {account_index}."
            ));
        }
        let poller = ProgressPoller::start(
            workspace.clone(),
            config.network,
            state.clone(),
            effective_birthday,
        );
        let sync_result = run_wallet_sync_with_retry(
            &workspace,
            &network,
            config.network,
            &mut client,
            &config.lightwalletd_url,
            &state,
        )
        .await;
        poller.stop().await;
        sync_result?;
        refresh_scan_progress(&state, &workspace, config.network, effective_birthday).await?;
        return finish_scan(&state, &workspace).await;
    }

    while imported_accounts < target_accounts {
        check_cancelled(&state).await?;

        {
            let mut guard = state.lock().await;
            guard.progress.phase = ScanPhase::DerivingKeys;
            guard.progress.message = Some(format!(
                "Preparing wallet accounts 0 through {}.",
                target_accounts.saturating_sub(1)
            ));
        }

        let derived_accounts = derive_scan_accounts(
            &seed,
            config.network,
            target_accounts,
            config.transparent_scan.as_ref(),
        )?;
        initialize_accounts(&state, &derived_accounts).await;

        // Fast transparent-only probe over the newly-added slice for this
        // iteration. lightwalletd's GetAddressUtxos answers in milliseconds
        // and surfaces preliminary t-addr balances long before the shielded
        // sync finishes. Probing per gap-extension iteration (rather than
        // only the first batch) means a funded account that only appears
        // after gap extension still gets the early-discovery UX.
        //
        // Safety: the probe dedupes its discovery pushes against the
        // existing log, and we slice to only the newly-derived range, so
        // repeated calls don't produce duplicate events. Failures are
        // non-fatal — the shielded scan below is authoritative.
        let new_slice_start = usize::try_from(imported_accounts)
            .map_err(|_| ZeckError::Internal("account index overflowed usize".to_owned()))?;
        let new_slice_end = usize::try_from(target_accounts)
            .map_err(|_| ZeckError::Internal("account index overflowed usize".to_owned()))?;
        let new_accounts = &derived_accounts[new_slice_start..new_slice_end];
        if config.transparent_scan.is_none() {
            if let Err(err) =
                run_transparent_quick_probe(&state, &mut client, new_accounts, chain_tip_height)
                    .await
            {
                warn!("transparent quick probe failed (continuing with shielded scan): {err}");
            }
        }

        let import_mode =
            hd_transparent_import_mode(config.transparent_scan.as_ref(), &transparent_account);
        // On a gap extension the wallet database has already scanned to the
        // tip, so this rebuilds it with every account rather than importing
        // the new ones into it (see `prepare_scan_accounts`).
        let preparation = prepare_scan_accounts(
            &workspace,
            config.network,
            &seed,
            &account_birthday,
            import_mode,
            &derived_accounts[..new_slice_end],
            new_slice_start,
            &state,
        )
        .await?;
        if preparation == AccountPreparation::Rebuilt {
            info!(
                "rebuilt the wallet database with accounts 0 through {} before rescanning",
                target_accounts.saturating_sub(1)
            );
        }
        if let Some(range) = &config.transparent_scan {
            if imported_accounts == 0 {
                if let Err(err) = run_transparent_range_quick_probe(
                    &state,
                    &mut client,
                    &transparent_account,
                    range,
                    config.network,
                    chain_tip_height,
                )
                .await
                {
                    warn!("transparent range quick probe failed (continuing with authoritative wallet sync): {err}");
                }
            }
        }
        imported_accounts = target_accounts;

        {
            let mut guard = state.lock().await;
            guard.progress.phase = ScanPhase::ScanningShielded;
            guard.progress.message = Some(format!(
                "Syncing compact blocks and transparent UTXOs for {imported_accounts} wallet account(s)."
            ));
        }

        let poller = ProgressPoller::start(
            workspace.clone(),
            config.network,
            state.clone(),
            effective_birthday,
        );
        let sync_result = run_wallet_sync_with_retry(
            &workspace,
            &network,
            config.network,
            &mut client,
            &config.lightwalletd_url,
            &state,
        )
        .await;
        poller.stop().await;
        sync_result?;
        refresh_scan_progress(&state, &workspace, config.network, effective_birthday).await?;

        if config.num_accounts.is_some() || imported_accounts == max_accounts {
            break;
        }

        let should_stop = {
            let guard = state.lock().await;
            trailing_gap_limit_reached(&guard.progress.accounts, config.gap_limit)
        };
        if should_stop {
            break;
        }

        // Funds were found near the trailing edge, so widen the search and
        // scan the chain again for the new accounts. Publish a descriptor of
        // the widening before the next pass resets the block counter, so the
        // UI can explain the restart rather than let it read as a fault.
        let new_target = (target_accounts + config.gap_limit).min(max_accounts);
        gap_extension_pass += 1;
        {
            let mut guard = state.lock().await;
            let extension = describe_gap_extension(
                &guard.progress.accounts,
                target_accounts,
                new_target,
                gap_extension_pass,
            );
            guard.progress.gap_extension = extension;
        }
        target_accounts = new_target;
    }

    finish_seeded_scan(
        StandaloneLeg {
            state: &state,
            workspace: &workspace,
            config: &config,
            seed: &seed,
            hd_birthday: &account_birthday,
            hd_start: effective_birthday,
            sapling_floor,
            hd_accounts: imported_accounts,
        },
        &mut LightwalletdChain {
            client: &mut client,
            chain_tip_height,
            workspace: &workspace,
            network: &network,
            config: &config,
            state: &state,
        },
    )
    .await
}

/// The tail of a seeded scan, once the HD gap is resolved: run the
/// standalone-key leg (a no-op unless the source is Combined), then mark the
/// scan complete. One function so a test can drive the exact path
/// `run_recovery_scan_inner` takes with the chain replaced by a recorder:
/// a Combined scan that completed without syncing its standalone keys would
/// report their funds as absent.
async fn finish_seeded_scan(
    leg: StandaloneLeg<'_>,
    chain: &mut impl StandaloneChain,
) -> ZeckResult<()> {
    let (state, workspace) = (leg.state, leg.workspace);
    run_standalone_leg(leg, chain).await?;
    finish_scan(state, workspace).await
}

/// The account range the HD scan walks: `(max_accounts, first batch)`.
///
/// A wallet file that numbers its HD keys (ZecWallet Lite derives a new
/// account per address) says how many accounts exist. The first batch
/// covers the highest index it records, so an account past the gap limit
/// is scanned rather than lost; an explicit account count is widened to
/// it, never narrowed. Capped at the scan's own ceiling, so a hostile
/// index cannot make the scan unbounded.
fn hd_scan_bounds(
    config: &RuntimeScanConfig,
    keys: Option<&argos_wallet_import::ImportedKeys>,
) -> ZeckResult<(u32, u32)> {
    let configured = resolve_max_account_count(config)?;
    let floor = keys
        .and_then(|keys| keys.highest_hd_index)
        .map_or(0, |index| {
            if index >= MAX_ACCOUNT_SCAN_COUNT {
                // The import grades this as a coverage gap
                // (`note_hd_scan_limit`); say so in the scan log as well.
                warn!(
                    "wallet file records an HD key at account {index}; scanning only the \
                     first {MAX_ACCOUNT_SCAN_COUNT} accounts"
                );
            }
            index.saturating_add(1).min(MAX_ACCOUNT_SCAN_COUNT)
        });
    let max_accounts = configured.max(floor);
    let first_batch = initial_batch_size(config, max_accounts)
        .max(floor)
        .min(max_accounts);
    Ok((max_accounts, first_batch))
}

/// Where a Combined scan starts syncing its standalone keys.
///
/// A standalone Sapling key exists in no seed, so the seed's birthday says
/// nothing about it. ZecWallet Lite lowers its wallet-tail birthday to that
/// of every Sapling key imported into it, so the earlier of that and the
/// seed's start covers them; with no birthday on file the key is undated and
/// starts at Sapling activation, as #274 does for an undated imported key.
/// Standalone transparent keys need no lower start: `GetAddressUtxos`
/// reports their outputs at any height.
fn standalone_scan_start(
    keys: &argos_wallet_import::ImportedKeys,
    hd_start: u32,
    sapling_floor: u32,
) -> u32 {
    let has_standalone_sapling = keys
        .sapling
        .iter()
        .any(|key| key.provenance == argos_wallet_import::Provenance::Standalone);
    if !has_standalone_sapling {
        return hd_start;
    }
    match keys.birthday_height {
        Some(height) => height.max(sapling_floor).min(hd_start),
        None => sapling_floor.min(hd_start),
    }
}

/// What the standalone leg needs from the chain. The scan drives it with
/// lightwalletd; tests drive the same leg with a recorder.
trait StandaloneChain {
    /// The account birthday for an account first scanned from `height`.
    async fn birthday_at(&mut self, height: u32) -> ZeckResult<AccountBirthday>;
    /// Sync the wallet database, reporting progress from `start`.
    async fn sync_from(&mut self, start: u32) -> ZeckResult<()>;
}

struct LightwalletdChain<'a> {
    client: &'a mut CompactTxStreamerClient<tonic::transport::Channel>,
    chain_tip_height: u32,
    workspace: &'a RecoveryWorkspace,
    network: &'a crate::workspace::ArgosParams,
    config: &'a RuntimeScanConfig,
    state: &'a SharedScanTaskState,
}

impl StandaloneChain for LightwalletdChain<'_> {
    async fn birthday_at(&mut self, height: u32) -> ZeckResult<AccountBirthday> {
        let treestate = self
            .client
            .get_tree_state(BlockId {
                height: u64::from(height.saturating_sub(1)),
                hash: vec![],
            })
            .await
            .map_err(|err| ZeckError::Lightwalletd(err.to_string()))?
            .into_inner();
        AccountBirthday::from_treestate(
            treestate,
            Some(BlockHeight::from_u32(self.chain_tip_height)),
        )
        .map_err(|_| ZeckError::Wallet("constructing account birthday from treestate".to_owned()))
    }

    async fn sync_from(&mut self, start: u32) -> ZeckResult<()> {
        self.state.lock().await.progress.blocks_total = block_delta(self.chain_tip_height, start);
        let poller = ProgressPoller::start(
            self.workspace.clone(),
            self.config.network,
            self.state.clone(),
            start,
        );
        let result = run_wallet_sync_with_retry(
            self.workspace,
            self.network,
            self.config.network,
            self.client,
            &self.config.lightwalletd_url,
            self.state,
        )
        .await;
        poller.stop().await;
        result?;
        refresh_scan_progress(self.state, self.workspace, self.config.network, start).await
    }
}

/// The standalone-key leg of a scan, run after the HD gap is resolved.
struct StandaloneLeg<'a> {
    state: &'a SharedScanTaskState,
    workspace: &'a RecoveryWorkspace,
    config: &'a RuntimeScanConfig,
    seed: &'a [u8; 64],
    /// The birthday the HD accounts were registered with.
    hd_birthday: &'a AccountBirthday,
    /// The height the HD accounts were scanned from.
    hd_start: u32,
    sapling_floor: u32,
    hd_accounts: u32,
}

/// For a Combined source (a seed plus standalone keys), register the
/// standalone keys beside the HD accounts and sync once more so both are in
/// one wallet database. Standalone Sapling keys are registered from
/// [`standalone_scan_start`], which may be below the HD birthday. Returns
/// whether there was a leg to run.
async fn run_standalone_leg(
    leg: StandaloneLeg<'_>,
    chain: &mut impl StandaloneChain,
) -> ZeckResult<bool> {
    let Some(keys) = leg.config.key_source.imported_keys() else {
        return Ok(false);
    };
    if crate::key_source::classify_recovery_route(keys)
        != crate::key_source::RecoveryRoute::Combined
    {
        return Ok(false);
    }
    let start = standalone_scan_start(keys, leg.hd_start, leg.sapling_floor);
    let lowered;
    let birthday = if start < leg.hd_start {
        lowered = chain.birthday_at(start).await?;
        &lowered
    } else {
        leg.hd_birthday
    };
    rebuild_for_mixed_keys_if_scanned(&leg, keys).await?;
    if !register_mixed_keys(
        leg.state,
        leg.workspace,
        keys,
        leg.seed,
        birthday,
        leg.config.network,
        leg.hd_accounts,
    )
    .await?
    {
        return Ok(false);
    }
    {
        let mut guard = leg.state.lock().await;
        guard.progress.phase = ScanPhase::ScanningShielded;
        guard.progress.message =
            Some("Syncing standalone keys alongside the recovered HD accounts.".to_owned());
    }
    chain.sync_from(start).await?;
    Ok(true)
}

/// Select each standalone Sapling key once, excluding keys already derived
/// for the HD accounts. Rebuild detection and registration share this choice.
fn select_mixed_sapling(
    hd_rows: &[TrackedAccount],
    keys: &argos_wallet_import::ImportedKeys,
    seed: &[u8; 64],
    network: crate::models::ZeckNetwork,
) -> ZeckResult<Vec<(usize, crate::imported::ImportedSaplingSpendingKey)>> {
    use crate::imported::ImportedSaplingSpendingKey;
    use argos_wallet_import::Provenance;

    let mut sapling_seen = std::collections::HashSet::new();
    for row in hd_rows {
        if let TrackedSpendAuthority::Hd { zip32_index } = row.spend_authority {
            let index = AccountId::try_from(zip32_index).map_err(|_| {
                ZeckError::InvalidConfig(format!("account index {zip32_index} is out of range"))
            })?;
            let extsk = zcash_keys::keys::sapling::spending_key(seed, network.coin_type(), index)
                .ok_or_else(|| {
                ZeckError::Internal("Sapling spending-key derivation failed".to_owned())
            })?;
            sapling_seen.insert(extsk.to_diversifiable_full_viewing_key().to_bytes());
        }
    }
    let mut selected = Vec::new();
    for (key_index, key) in keys.sapling.iter().enumerate() {
        if key.provenance != Provenance::Standalone {
            continue;
        }
        let extsk = ImportedSaplingSpendingKey::from_serialized(key.extsk.expose_secret())?;
        let identity = extsk.full_viewing_key_identity()?;
        if sapling_seen.insert(identity) {
            selected.push((key_index, extsk));
        }
    }

    Ok(selected)
}

/// Register missing standalone Sapling accounts before any blocks are scanned.
/// Consecutive account imports rewind a scanned wallet and can leave its note
/// commitment tree checkpoints inconsistent. A rebuild preserves the HD account
/// set and receiver configuration; registration then adds every standalone key.
/// Standalone transparent receivers do not rewind the wallet.
async fn rebuild_for_mixed_keys_if_scanned(
    leg: &StandaloneLeg<'_>,
    keys: &argos_wallet_import::ImportedKeys,
) -> ZeckResult<()> {
    let network = leg.config.network;
    let hd_rows = leg.state.lock().await.tracked_accounts.clone();
    let selected = select_mixed_sapling(&hd_rows, keys, leg.seed, network)?;
    if selected.is_empty() {
        return Ok(());
    }
    {
        let wallet_db = open_wallet_db(leg.workspace.wallet_db_path(), consensus_network(network))?;
        let scanned = wallet_db
            .block_max_scanned()
            .map_err(|err| ZeckError::Wallet(format!("reading the highest scanned block: {err}")))?
            .is_some();
        if !scanned {
            return Ok(());
        }
        let mut missing = false;
        for (_, extsk) in &selected {
            let ufvk = extsk.with_parsed(crate::imported::sapling_ufvk)?;
            if wallet_db
                .get_account_for_ufvk(&ufvk)
                .map_err(|err| {
                    ZeckError::Wallet(format!("looking up mixed imported account: {err}"))
                })?
                .is_none()
            {
                missing = true;
                break;
            }
        }
        if !missing {
            return Ok(());
        }
    }
    drop(selected);

    let transparent_account = legacy_transparent_account_key_from_seed(network, leg.seed)?;
    let hd_accounts = derive_scan_accounts(
        leg.seed,
        network,
        leg.hd_accounts,
        leg.config.transparent_scan.as_ref(),
    )?;
    rebuild_wallet_db(
        leg.workspace,
        network,
        leg.seed,
        leg.hd_birthday,
        &hd_transparent_import_mode(leg.config.transparent_scan.as_ref(), &transparent_account),
        &hd_accounts,
        leg.state,
    )
    .await?;
    info!(
        "rebuilt the wallet database with accounts 0 through {} before registering standalone keys",
        leg.hd_accounts.saturating_sub(1)
    );
    Ok(())
}

/// Register independently imported keys after the HD gap has been resolved.
/// This keeps the HD search boundary independent of funds in standalone keys
/// while giving both authorities one wallet database and one final sync.
async fn register_mixed_keys(
    state: &SharedScanTaskState,
    workspace: &RecoveryWorkspace,
    keys: &argos_wallet_import::ImportedKeys,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    network: crate::models::ZeckNetwork,
    hd_count: u32,
) -> ZeckResult<bool> {
    use crate::imported::{imported_account_display, imported_transparent_keys, sapling_ufvk};
    use argos_wallet_import::Provenance;

    let hd_rows = state.lock().await.tracked_accounts.clone();
    let selected_sapling = select_mixed_sapling(&hd_rows, keys, seed, network)?;
    let mut transparent_seen: std::collections::HashSet<TransparentAddress> = hd_rows
        .iter()
        .flat_map(|row| {
            row.transparent_receivers
                .iter()
                .chain(&row.standalone_transparent_receivers)
                .copied()
        })
        .collect();

    let resolved = imported_transparent_keys(keys)?;
    let mut selected_transparent = Vec::new();
    for (key_index, key) in keys.transparent.iter().enumerate() {
        if key.provenance == Provenance::Standalone
            && transparent_seen.insert(resolved[key_index].address)
        {
            selected_transparent.push(key_index);
        }
    }

    if selected_sapling.is_empty() && selected_transparent.is_empty() {
        return Ok(false);
    }
    let mut wallet_db = open_wallet_db(workspace.wallet_db_path(), consensus_network(network))?;
    let mut imported_rows = Vec::new();
    for (ordinal, (key_index, extsk)) in selected_sapling.iter().enumerate() {
        let ufvk = extsk.with_parsed(sapling_ufvk)?;
        let wallet_account_id = if let Some(existing) = wallet_db
            .get_account_for_ufvk(&ufvk)
            .map_err(|err| ZeckError::Wallet(format!("looking up mixed imported account: {err}")))?
        {
            existing.id()
        } else {
            wallet_db
                .import_account_ufvk(
                    &format!("mixed_sapling_{key_index}"),
                    &ufvk,
                    birthday,
                    AccountPurpose::Spending { derivation: None },
                    Some("Argos mixed wallet import"),
                )
                .map_err(|err| {
                    ZeckError::Wallet(format!("importing mixed Sapling account: {err}"))
                })?
                .id()
        };
        let display_index =
            hd_count
                .checked_add(u32::try_from(ordinal).map_err(|_| {
                    ZeckError::Internal("mixed account index overflowed".to_owned())
                })?)
                .ok_or_else(|| ZeckError::Internal("mixed account index overflowed".to_owned()))?;
        let display = extsk
            .with_parsed(|parsed| imported_account_display(display_index, parsed, None, network))?;
        imported_rows.push(TrackedAccount {
            wallet_account_id,
            derived: display,
            transparent_receivers: Vec::new(),
            spend_authority: TrackedSpendAuthority::ImportedSapling {
                key_index: *key_index,
                wallet_account_id,
            },
            standalone_transparent_receivers: Vec::new(),
            transparent_key_coordinates: Vec::new(),
        });
    }

    let anchor_id = imported_rows
        .first()
        .or_else(|| hd_rows.first())
        .ok_or_else(|| {
            ZeckError::Internal("mixed wallet has no account to watch transparent keys".to_owned())
        })?
        .wallet_account_id;

    let existing = wallet_db
        .get_transparent_receivers(anchor_id, true, true)
        .map_err(|err| ZeckError::Wallet(format!("loading mixed transparent receivers: {err}")))?;
    let mut added_addresses = Vec::new();
    for &key_index in &selected_transparent {
        let key = &resolved[key_index];
        if !existing.contains_key(&TransparentReceiver::Legacy(key.address)) {
            let pubkey = secp256k1::PublicKey::from_secret_key(key.secret_key());
            wallet_db
                .import_standalone_transparent_pubkey(anchor_id, pubkey)
                .map_err(|err| {
                    ZeckError::Wallet(format!("importing mixed transparent receiver: {err}"))
                })?;
        }
        added_addresses.push(key.address);
    }
    drop(wallet_db);

    let mut guard = state.lock().await;
    guard.standalone_sapling_indices = selected_sapling.iter().map(|(index, _)| *index).collect();
    guard.standalone_transparent_indices = selected_transparent;
    if let Some(anchor) = imported_rows.first_mut() {
        anchor
            .standalone_transparent_receivers
            .extend(added_addresses);
    } else if let Some(anchor) = guard.tracked_accounts.first_mut() {
        anchor
            .standalone_transparent_receivers
            .extend(added_addresses);
    }
    for row in &imported_rows {
        guard
            .progress
            .accounts
            .push(build_account_preview(&row.derived));
    }
    guard.tracked_accounts.extend(imported_rows);
    Ok(true)
}

/// Publish the terminal state of a completed scan.
///
/// Shared by the HD and imported paths so the two cannot drift on what a
/// finished scan looks like — the summary, the total, and the sidecar flip
/// that stops the resume list from re-offering this workspace.
async fn finish_scan(state: &SharedScanTaskState, workspace: &RecoveryWorkspace) -> ZeckResult<()> {
    let (workspace_dir, total_zatoshis) = {
        let guard = state.lock().await;
        let total = guard
            .progress
            .accounts
            .iter()
            .try_fold(0u64, |sum, account| {
                sum.checked_add(account.total_zatoshis).ok_or_else(|| {
                    ZeckError::Internal("recovery total overflowed the supported range".to_owned())
                })
            })?;
        let workspace_dir = guard
            .workspace
            .as_ref()
            .map(|workspace| workspace.root().display().to_string())
            .unwrap_or_default();
        (workspace_dir, total)
    };

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::Complete;
        let excluded_pq_funds = guard
            .progress
            .summary
            .take()
            .map(|summary| summary.excluded_pq_funds)
            .unwrap_or_default();
        guard.progress.summary = Some(ScanSummary {
            total_zatoshis,
            authoritative_balances: true,
            note: if !excluded_pq_funds.is_empty() {
                "Recovery totals exclude post-quantum transparent funds. Review the affected accounts and keep the source wallet.".to_owned()
            } else if total_zatoshis > 0 {
                "Compact-block recovery finished. Transparent, Sapling, Orchard, and Ironwood balances now come from the persisted wallet workspace and are ready for sweep planning."
                    .to_owned()
            } else {
                "Compact-block recovery finished, but no spendable funds were found in the configured account and address ranges."
                    .to_owned()
            },
            excluded_pq_funds,
            workspace_dir,
        });
        guard.progress.message = Some(
            "Recovery scan finished. Review the authoritative per-account balances and continue to the sweep step when you are ready."
                .to_owned(),
        );
    }

    // Flip the sidecar to `completed: true` so the launch-time resume list
    // stops surfacing this workspace. Best-effort: a failure here doesn't
    // affect the scan outcome, only the next launch's UI.
    if let Err(err) = mark_session_completed(workspace.root(), now_epoch_seconds()) {
        warn!("failed to mark session sidecar completed (continuing): {err}");
    }

    Ok(())
}

fn resolve_max_account_count(config: &RuntimeScanConfig) -> ZeckResult<u32> {
    match config.num_accounts {
        Some(0) => Err(ZeckError::InvalidConfig(
            "num_accounts must be at least 1".to_owned(),
        )),
        Some(count) if count > MAX_ACCOUNT_SCAN_COUNT => Err(ZeckError::InvalidConfig(format!(
            "num_accounts must not exceed {MAX_ACCOUNT_SCAN_COUNT}"
        ))),
        Some(count) => Ok(count),
        None => Ok(MAX_ACCOUNT_SCAN_COUNT),
    }
}

fn derive_scan_accounts(
    seed: &[u8; 64],
    network: crate::models::ZeckNetwork,
    count: u32,
    transparent_scan: Option<&crate::models::TransparentScanConfig>,
) -> ZeckResult<Vec<DerivedAccount>> {
    let Some(range) = transparent_scan else {
        return derive_accounts_from_seed(seed, network, count);
    };
    let mut accounts: Vec<_> = (0..count)
        .map(|index| derive_exact_account_from_seed(seed, network, index))
        .collect::<ZeckResult<_>>()?;
    apply_transparent_range_display(&mut accounts, seed, network, range)?;
    Ok(accounts)
}

fn apply_transparent_range_display(
    accounts: &mut [DerivedAccount],
    seed: &[u8; 64],
    network: crate::models::ZeckNetwork,
    range: &crate::models::TransparentScanConfig,
) -> ZeckResult<()> {
    let Some(account) = accounts.iter_mut().find(|account| account.index == 0) else {
        return Ok(());
    };
    let receive =
        transparent_address_from_seed(network, seed, 0, AddressScope::External, range.index_start)?;
    account.transparent_receive_address = match network {
        crate::models::ZeckNetwork::Mainnet => receive.encode(&MAIN_NETWORK),
        crate::models::ZeckNetwork::Testnet => receive.encode(&TEST_NETWORK),
    };
    account.transparent_receive_path = format!(
        "m / 44' / {}' / 0' / 0 / {}",
        network.coin_type(),
        range.index_start
    );
    if range.include_change {
        let change = transparent_address_from_seed(
            network,
            seed,
            0,
            AddressScope::Internal,
            range.index_start,
        )?;
        account.transparent_change_address = match network {
            crate::models::ZeckNetwork::Mainnet => change.encode(&MAIN_NETWORK),
            crate::models::ZeckNetwork::Testnet => change.encode(&TEST_NETWORK),
        };
        account.transparent_change_path = format!(
            "m / 44' / {}' / 0' / 1 / {}",
            network.coin_type(),
            range.index_start
        );
    }
    Ok(())
}

fn initial_batch_size(config: &RuntimeScanConfig, max_accounts: u32) -> u32 {
    config
        .num_accounts
        .unwrap_or(config.gap_limit.min(max_accounts))
}

async fn initialize_accounts(state: &SharedScanTaskState, accounts: &[DerivedAccount]) {
    let mut guard = state.lock().await;
    let existing = std::mem::take(&mut guard.progress.accounts);
    guard.progress.accounts = merge_account_previews(existing, accounts);
}

/// Build the account snapshot for a (re-)derived account set, preserving any
/// already-populated rows instead of clobbering them back to zero previews.
///
/// The gap-limit loop re-derives the *full* account set on every extension
/// iteration and re-invokes [`initialize_accounts`] over all of it. A naive
/// rebuild would blank every account already refreshed in a prior batch back
/// to a zero-balance "Waiting for sync" preview — and, because the authoritative
/// refresh only runs *after* the next (potentially multi-hour) shielded batch
/// completes, the account table would show `0.00` for those accounts the whole
/// time. That contradicts the append-only discovery banner, which correctly and
/// permanently reports the funds found in the earlier batch.
///
/// Merging by `account_index` keeps the earlier authoritative balances (and
/// status) visible while seeding fresh zero previews only for genuinely-new
/// indices. Rows follow the freshly-derived account order; any preview whose
/// index is no longer in the derived set is dropped.
fn merge_account_previews(
    existing: Vec<AccountBalancePreview>,
    accounts: &[DerivedAccount],
) -> Vec<AccountBalancePreview> {
    let mut existing: std::collections::HashMap<u32, AccountBalancePreview> = existing
        .into_iter()
        .map(|preview| (preview.account_index, preview))
        .collect();
    accounts
        .iter()
        .map(|account| {
            existing
                .remove(&account.index)
                .unwrap_or_else(|| build_account_preview(account))
        })
        .collect()
}

fn build_account_preview(account: &DerivedAccount) -> AccountBalancePreview {
    AccountBalancePreview {
        account_index: account.index,
        sapling_address: account.sapling_address.clone(),
        unified_address: account.unified_address.clone(),
        transparent_receive_address: account.transparent_receive_address.clone(),
        transparent_change_address: account.transparent_change_address.clone(),
        transparent_utxo_count: 0,
        sapling_zatoshis: 0,
        orchard_zatoshis: 0,
        transparent_zatoshis: 0,
        total_zatoshis: 0,
        has_activity: false,
        status: "Derived locally. Waiting for wallet workspace sync.".to_owned(),
    }
}

/// Create the workspace and record the session, before any network work.
///
/// The counterpart to `finish_scan`, which was factored out "so the two
/// cannot drift" while the matching preamble never was — so each new scan
/// route re-derived it, and `run_transparent_only_scan` re-derived it wrong:
/// it created the workspace *after* the network call and never wrote the
/// in-progress sidecar, so an interrupted or failed transparent-only scan
/// left nothing behind and never appeared in the resume list.
///
/// Ordering is the point. The sidecar is written before the probe, with
/// `target_height` still unknown, so a scan that dies at the network is still
/// listed rather than vanishing.
async fn begin_scan_session(
    state: &SharedScanTaskState,
    config: &RuntimeScanConfig,
) -> ZeckResult<RecoveryWorkspace> {
    let workspace = RecoveryWorkspace::from_runtime(config)?;
    workspace.initialize_from_source(config.network, config.key_source.as_ref())?;
    {
        let mut guard = state.lock().await;
        guard.workspace = Some(workspace.clone());
    }

    let session_label = if config.label.trim().is_empty() {
        "(unlabeled scan)".to_owned()
    } else {
        config.label.clone()
    };
    if let Err(err) = write_session_metadata(
        workspace.root(),
        &SessionMetadata::new_in_progress(
            session_label,
            config.network,
            config.birthday,
            None,
            now_epoch_seconds(),
        )
        .with_match_coordinates(config.key_source.match_coordinates().cloned()),
    ) {
        if config.key_source.match_coordinates().is_some() {
            return Err(err);
        }
        warn!("failed to write initial session sidecar (continuing): {err}");
    }

    Ok(workspace)
}

/// Scan a wallet file whose keys have no HD seed behind them.
///
/// Deliberately not the HD loop: there are no account slots to enumerate
/// and no gap to extend. The key set is fixed and fully known the moment
/// the file is parsed, so every account is registered once and the chain
/// is scanned once.
///
/// Transparent keys are covered here too, without a second pass: they are
/// attached to the first account as standalone receivers, so
/// `zcash_client_sqlite` scans them alongside the shielded notes.
async fn run_imported_scan(
    state: SharedScanTaskState,
    config: &RuntimeScanConfig,
    keys: &argos_wallet_import::ImportedKeys,
) -> ZeckResult<()> {
    use crate::imported::{
        imported_account_display, imported_transparent_keys, register_imported_accounts,
    };

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::DerivingKeys;
        guard.progress.message = Some(format!(
            "Preparing {} imported Sapling account(s) and {} transparent key(s).",
            keys.sapling.len(),
            keys.transparent.len()
        ));
    }

    let workspace = begin_scan_session(&state, config).await?;
    let session_label = if config.label.trim().is_empty() {
        "(unlabeled scan)".to_owned()
    } else {
        config.label.clone()
    };

    let network = consensus_network(config.network);
    let configured_endpoints = describe_lightwalletd_endpoints(&config.lightwalletd_url);
    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ProbingLightwalletd;
        guard.progress.message = Some(format!(
            "Connecting to {configured_endpoints} and checking chain metadata."
        ));
    }

    let _ = default_provider().install_default();
    let (mut client, endpoint, response) =
        probe_valid_lightwalletd_endpoints(&config.lightwalletd_url, config.network).await?;
    let chain_tip_height = u32::try_from(response.block_height)
        .map_err(|_| ZeckError::Lightwalletd("chain tip height overflowed u32".to_owned()))?;
    let probe: LightwalletdProbe = build_probe(endpoint, &response);
    let sapling_floor = u32::try_from(response.sapling_activation_height)
        .unwrap_or(419_201)
        .saturating_add(1);
    let effective_birthday = config.birthday.max(sapling_floor).min(chain_tip_height);
    let birthday_treestate = client
        .get_tree_state(BlockId {
            height: u64::from(effective_birthday.saturating_sub(1)),
            hash: vec![],
        })
        .await
        .map_err(|err| ZeckError::Lightwalletd(err.to_string()))?
        .into_inner();
    let account_birthday = AccountBirthday::from_treestate(
        birthday_treestate,
        Some(BlockHeight::from_u32(chain_tip_height)),
    )
    .map_err(|_| ZeckError::Wallet("constructing account birthday from treestate".to_owned()))?;

    {
        let mut guard = state.lock().await;
        guard.progress.server = Some(probe);
        guard.progress.blocks_total = block_delta(chain_tip_height, effective_birthday);
    }
    if let Err(err) = write_session_metadata(
        workspace.root(),
        &SessionMetadata::new_in_progress(
            session_label,
            config.network,
            config.birthday,
            Some(chain_tip_height),
            now_epoch_seconds(),
        )
        .with_match_coordinates(config.key_source.match_coordinates().cloned()),
    ) {
        warn!("failed to update session sidecar with target height (continuing): {err}");
    }

    check_cancelled(&state).await?;

    // Register accounts, then describe them for the progress UI. Both are
    // driven off the same returned list, so what is scanned and what is
    // displayed cannot disagree.
    let registered = {
        let mut wallet_db = open_wallet_db(workspace.wallet_db_path(), network)?;
        register_imported_accounts(&mut wallet_db, keys, &account_birthday)?
    };
    let resolved_transparent = imported_transparent_keys(keys)?;

    let mut displays = Vec::with_capacity(registered.len());
    let mut tracked = Vec::with_capacity(registered.len());
    let mut seen_imported_accounts = std::collections::HashSet::new();
    for (position, account) in registered.iter().enumerate() {
        if !seen_imported_accounts.insert(account.wallet_account_id) {
            continue;
        }
        let index = u32::try_from(displays.len())
            .map_err(|_| ZeckError::Internal("imported account index overflowed u32".to_owned()))?;
        let Some(extsk) = account.sapling_extsk.as_ref() else {
            continue;
        };
        let display = extsk.with_parsed(|parsed| {
            imported_account_display(
                index,
                parsed,
                account.transparent_addresses.first(),
                config.network,
            )
        })?;
        displays.push(display.clone());
        tracked.push(TrackedAccount {
            wallet_account_id: account.wallet_account_id,
            derived: display,
            transparent_receivers: account.transparent_addresses.clone(),
            spend_authority: TrackedSpendAuthority::ImportedSapling {
                key_index: position,
                wallet_account_id: account.wallet_account_id,
            },
            standalone_transparent_receivers: account.transparent_addresses.clone(),
            transparent_key_coordinates: Vec::new(),
        });
    }

    initialize_accounts(&state, &displays).await;
    {
        let mut guard = state.lock().await;
        guard.tracked_accounts.extend(tracked);
    }

    // Fast transparent answer before the shielded sync, exactly as the HD
    // path does — an imported wallet's transparent balance should not wait
    // on a full chain scan.
    if !resolved_transparent.is_empty() {
        if let Err(err) =
            run_imported_transparent_probe(&state, &mut client, &resolved_transparent, config).await
        {
            warn!("transparent quick probe failed (continuing with shielded scan): {err}");
        }
    }

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ScanningShielded;
        guard.progress.message = Some(format!(
            "Syncing compact blocks for {} imported account(s).",
            displays.len()
        ));
    }

    let poller = ProgressPoller::start(
        workspace.clone(),
        config.network,
        state.clone(),
        effective_birthday,
    );
    let sync_result = run_wallet_sync_with_retry(
        &workspace,
        &network,
        config.network,
        &mut client,
        &config.lightwalletd_url,
        &state,
    )
    .await;
    poller.stop().await;
    sync_result?;
    refresh_scan_progress(&state, &workspace, config.network, effective_birthday).await?;

    finish_scan(&state, &workspace).await
}

/// Preliminary transparent balances for an imported wallet.
///
/// Separate from `run_transparent_quick_probe`, which keys results by HD
/// account index. Every imported transparent key hangs off account 0, so
/// this folds the whole set into that one account.
/// Scan a wallet that has transparent keys and nothing else.
///
/// No workspace sync and no wallet database: ZIP-316 forbids a
/// transparent-only unified container, so there is no account to anchor and
/// nothing for the shielded scanner to walk. `GetAddressUtxos` answers the
/// whole question directly, which is also why this returns in seconds rather
/// than hours.
///
/// Reached by the GUI. The CLI has its own transparent-only dispatch in
/// `main.rs` and does not call this — the two share `classify_recovery_route`
/// but not the scan itself, so their output differs. Consolidating them means
/// changing what the CLI prints, which is a separate change; until then this
/// is one of two implementations, not the only one.
async fn run_transparent_only_scan(
    state: SharedScanTaskState,
    config: &RuntimeScanConfig,
    keys: &argos_wallet_import::ImportedKeys,
) -> ZeckResult<()> {
    let transparent = crate::imported::imported_transparent_keys(keys)?;

    // Before the network call, not after: a scan that dies at the endpoint
    // must still leave a session behind. This path used to create the
    // workspace only on success, so a failed transparent-only scan vanished.
    let workspace = begin_scan_session(&state, config).await?;

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ScanningTransparent;
        guard.progress.message = Some(format!(
            "Checking {} transparent address(es). This wallet has no shielded keys, so no \
             block scan is needed.",
            transparent.len()
        ));
    }

    let report = crate::transparent_recovery::scan_transparent_only(
        &transparent,
        config.network,
        &config.lightwalletd_url,
    )
    .await?;

    {
        let mut guard = state.lock().await;
        guard.progress.synced_to_height = Some(u64::from(report.chain_tip_height));

        // One preview row, because there is exactly one thing to report: this
        // key set's transparent total. The shielded fields stay zero and the
        // addresses stay empty rather than being filled with something
        // plausible — a wallet with no Sapling key has no Sapling address, and
        // inventing one would misrepresent what was searched.
        guard.progress.accounts = vec![crate::models::AccountBalancePreview {
            account_index: 0,
            sapling_address: String::new(),
            unified_address: String::new(),
            transparent_receive_address: report
                .funded
                .first()
                .map(|f| f.address.clone())
                .unwrap_or_default(),
            transparent_change_address: String::new(),
            transparent_utxo_count: report
                .funded
                .iter()
                .fold(0u32, |acc, f| acc.saturating_add(f.utxo_count)),
            sapling_zatoshis: 0,
            orchard_zatoshis: 0,
            transparent_zatoshis: report.total_zatoshis,
            total_zatoshis: report.total_zatoshis,
            has_activity: report.total_zatoshis > 0,
            status: format!(
                "{} transparent address(es) checked, {} funded",
                report.addresses_checked,
                report.funded.len()
            ),
        }];

        // Appended, never replaced: the pump loops in the CLI and Tauri emit
        // only the tail of this vector on each tick.
        for funded in &report.funded {
            guard
                .progress
                .discoveries
                .push(crate::models::ScanDiscovery {
                    account_index: 0,
                    pool: crate::models::DiscoveryPool::Transparent,
                    zatoshis: funded.zatoshis,
                    at_block_height: u64::from(report.chain_tip_height),
                    address: funded.address.clone(),
                });
        }
    }

    finish_scan(&state, &workspace).await
}

async fn run_imported_transparent_probe(
    state: &SharedScanTaskState,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    keys: &[crate::imported::ImportedTransparentKey],
    config: &RuntimeScanConfig,
) -> ZeckResult<()> {
    use crate::transparent_recovery::fetch_transparent_utxos;

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ScanningTransparent;
        guard.progress.message = Some(format!(
            "Quick-checking {} imported transparent address(es)…",
            keys.len()
        ));
    }

    let utxos = fetch_transparent_utxos(client, keys, config.network).await?;
    if utxos.is_empty() {
        return Ok(());
    }

    let total = utxos.iter().fold(0u64, |acc, u| {
        acc.saturating_add(u64::from(u.txout.value()))
    });
    let count = u32::try_from(utxos.len()).unwrap_or(u32::MAX);

    let mut guard = state.lock().await;
    if let Some(account) = guard.progress.accounts.first_mut() {
        account.transparent_zatoshis = total;
        account.transparent_utxo_count = count;
        account.total_zatoshis = account
            .total_zatoshis
            .max(total.saturating_add(account.sapling_zatoshis))
            .max(total);
        account.has_activity = account.has_activity || total > 0;
    }
    Ok(())
}

#[cfg(test)]
async fn import_accounts(
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_account: &AccountPrivKey,
    accounts: &[DerivedAccount],
    state: &SharedScanTaskState,
) -> ZeckResult<()> {
    import_accounts_scoped(
        workspace,
        network,
        seed,
        birthday,
        TransparentImportMode::Legacy(transparent_account),
        accounts,
        state,
    )
    .await
}

async fn import_accounts_scoped(
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_mode: TransparentImportMode<'_>,
    accounts: &[DerivedAccount],
    state: &SharedScanTaskState,
) -> ZeckResult<()> {
    let tracked = import_accounts_into(
        workspace.wallet_db_path(),
        network,
        seed,
        birthday,
        &transparent_mode,
        accounts,
        state,
    )
    .await?;
    state.lock().await.tracked_accounts.extend(tracked);
    Ok(())
}

/// How [`prepare_scan_accounts`] brought the wallet database up to the
/// requested account set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountPreparation {
    /// The new accounts were imported into the existing database, which had
    /// not scanned any blocks (or already held every account).
    Imported,
    /// The existing database had scanned blocks and lacked some of the
    /// accounts, so it was replaced by a fresh one holding all of them.
    Rebuilt,
}

/// Make the workspace's wallet database hold every account in `accounts`,
/// importing `accounts[new_from..]` when that is safe.
///
/// Rebuild a scanned database with every account imported before scanning
/// and transactionally copy it into the live database. Earlier SDKs could
/// leave Sapling and Orchard checkpoints out of step after consecutive
/// birthday rewinds. The NU8 SDK passes the direct-import regression test,
/// but existing workspaces may have been interrupted on an older SDK.
///
/// This also covers a resumed workspace whose earlier run died partway
/// through such an extension: whatever accounts it holds, a scanned
/// database missing any requested account is rebuilt rather than imported
/// into.
#[allow(clippy::too_many_arguments)]
async fn prepare_scan_accounts(
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_mode: TransparentImportMode<'_>,
    accounts: &[DerivedAccount],
    new_from: usize,
    state: &SharedScanTaskState,
) -> ZeckResult<AccountPreparation> {
    let new_accounts = accounts.get(new_from..).ok_or_else(|| {
        ZeckError::Internal(format!(
            "new-account offset {new_from} exceeds the {} derived accounts",
            accounts.len()
        ))
    })?;
    if !wallet_db_needs_rebuild(workspace.wallet_db_path(), network, seed, accounts)? {
        import_accounts_scoped(
            workspace,
            network,
            seed,
            birthday,
            transparent_mode,
            new_accounts,
            state,
        )
        .await?;
        return Ok(AccountPreparation::Imported);
    }

    rebuild_wallet_db(
        workspace,
        network,
        seed,
        birthday,
        &transparent_mode,
        accounts,
        state,
    )
    .await?;
    Ok(AccountPreparation::Rebuilt)
}

/// Build exactly the HD account set in memory and transactionally install it
/// without changing the authenticated live database object. Account IDs belong
/// to the rebuilt contents, so the tracked set must be replaced after commit.
async fn rebuild_wallet_db(
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_mode: &TransparentImportMode<'_>,
    accounts: &[DerivedAccount],
    state: &SharedScanTaskState,
) -> ZeckResult<()> {
    let mut rebuilt = workspace.begin_wallet_db_rebuild(network, seed)?;
    let tracked = {
        let mut rebuilt_wallet = rebuilt.wallet_db();
        import_accounts_into_wallet(
            &mut rebuilt_wallet,
            seed,
            birthday,
            transparent_mode,
            accounts,
            state,
        )
        .await?
    };
    workspace.commit_wallet_db_rebuild(rebuilt)?;
    // Account ids are per-database, so every previously tracked id now
    // points at nothing. Replace, never extend.
    state.lock().await.tracked_accounts = tracked;
    Ok(())
}

/// Use the same transparent receiver mode for HD gap extensions and the
/// standalone leg's reconstruction of those HD accounts.
fn hd_transparent_import_mode<'a>(
    transparent_scan: Option<&'a crate::models::TransparentScanConfig>,
    transparent_account: &'a AccountPrivKey,
) -> TransparentImportMode<'a> {
    match transparent_scan {
        Some(range) => TransparentImportMode::Range {
            account: transparent_account,
            config: range,
        },
        None => TransparentImportMode::Legacy(transparent_account),
    }
}

/// True when the wallet database at `path` has scanned at least one block
/// and is missing at least one of `accounts`.
fn wallet_db_needs_rebuild(
    path: &std::path::Path,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    accounts: &[DerivedAccount],
) -> ZeckResult<bool> {
    let seed_fingerprint = SeedFingerprint::from_seed(seed).ok_or_else(|| {
        ZeckError::Internal("mnemonic seed length is out of the ZIP 32 range".to_owned())
    })?;
    let wallet_db = open_wallet_db(path, consensus_network(network))?;
    let mut missing = false;
    for account in accounts {
        let zip32_index = AccountId::try_from(account.index).map_err(|_| {
            ZeckError::InvalidConfig(format!("account index {} is out of range", account.index))
        })?;
        let derivation = Zip32Derivation::new(seed_fingerprint, zip32_index);
        if wallet_db
            .get_derived_account(&derivation)
            .map_err(|err| {
                ZeckError::Wallet(format!("loading derived account {}: {err}", account.index))
            })?
            .is_none()
        {
            missing = true;
            break;
        }
    }
    if !missing {
        return Ok(false);
    }
    let scanned = wallet_db
        .block_max_scanned()
        .map_err(|err| ZeckError::Wallet(format!("reading the highest scanned block: {err}")))?
        .is_some();
    Ok(scanned)
}

/// Import `accounts` into the wallet database at `db_path`, returning what
/// the scan should track for each. Existing accounts are reused, not
/// re-imported. Callers decide whether the result extends or replaces
/// `ScanTaskState::tracked_accounts`.
async fn import_accounts_into(
    db_path: &std::path::Path,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_mode: &TransparentImportMode<'_>,
    accounts: &[DerivedAccount],
    state: &SharedScanTaskState,
) -> ZeckResult<Vec<TrackedAccount>> {
    let mut wallet_db = open_wallet_db(db_path, consensus_network(network))?;
    import_accounts_into_wallet(
        &mut wallet_db,
        seed,
        birthday,
        transparent_mode,
        accounts,
        state,
    )
    .await
}

async fn import_accounts_into_wallet<C>(
    wallet_db: &mut WalletDb<C, crate::workspace::ArgosParams, SystemClock, WalletRng>,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_mode: &TransparentImportMode<'_>,
    accounts: &[DerivedAccount],
    state: &SharedScanTaskState,
) -> ZeckResult<Vec<TrackedAccount>>
where
    C: BorrowMut<Connection>,
{
    if accounts.is_empty() {
        return Ok(Vec::new());
    }
    let cancelled = state.lock().await.cancelled.clone();
    if cancelled.load(Ordering::SeqCst) {
        return Err(ZeckError::Cancelled);
    }

    let seed_fingerprint = SeedFingerprint::from_seed(seed).ok_or_else(|| {
        ZeckError::Internal("mnemonic seed length is out of the ZIP 32 range".to_owned())
    })?;

    let mut tracked_accounts = Vec::with_capacity(accounts.len());

    for account in accounts {
        if cancelled.load(Ordering::SeqCst) {
            return Err(ZeckError::Cancelled);
        }
        let zip32_index = AccountId::try_from(account.index).map_err(|_| {
            ZeckError::InvalidConfig(format!("account index {} is out of range", account.index))
        })?;
        let derivation = Zip32Derivation::new(seed_fingerprint, zip32_index);
        let wallet_account_id = if let Some(existing) =
            wallet_db.get_derived_account(&derivation).map_err(|err| {
                ZeckError::Wallet(format!("loading derived account {}: {err}", account.index))
            })? {
            existing.id()
        } else {
            wallet_db
                .import_account_hd(
                    &format!("zwl_account_{}", account.index),
                    &SecretVec::new(seed.to_vec()),
                    zip32_index,
                    birthday,
                    Some("Argos ZecWallet Lite recovery"),
                )
                .map_err(|err| {
                    ZeckError::Wallet(format!("importing account {}: {err}", account.index))
                })?
                .0
                .id()
        };

        let (transparent_receivers, transparent_key_coordinates) = match transparent_mode {
            TransparentImportMode::Legacy(transparent_account) => {
                let external_pubkey = legacy_transparent_pubkey(
                    transparent_account,
                    AddressScope::External,
                    account.index,
                )?;
                let internal_pubkey = legacy_transparent_pubkey(
                    transparent_account,
                    AddressScope::Internal,
                    account.index,
                )?;
                let external_address = TransparentAddress::from_pubkey(&external_pubkey);
                let internal_address = TransparentAddress::from_pubkey(&internal_pubkey);
                let existing_receivers = wallet_db
                    .get_transparent_receivers(wallet_account_id, true, true)
                    .map_err(|err| {
                        ZeckError::Wallet(format!(
                            "loading transparent receivers for account {}: {err}",
                            account.index
                        ))
                    })?;
                if !existing_receivers.contains_key(&TransparentReceiver::Legacy(external_address))
                {
                    wallet_db
                        .import_standalone_transparent_pubkey(wallet_account_id, external_pubkey)
                        .map_err(|err| {
                            ZeckError::Wallet(format!(
                                "importing external transparent receiver for account {}: {err}",
                                account.index
                            ))
                        })?;
                }
                if !existing_receivers.contains_key(&TransparentReceiver::Legacy(internal_address))
                {
                    wallet_db
                        .import_standalone_transparent_pubkey(wallet_account_id, internal_pubkey)
                        .map_err(|err| {
                            ZeckError::Wallet(format!(
                                "importing internal transparent receiver for account {}: {err}",
                                account.index
                            ))
                        })?;
                }
                (
                    vec![external_address, internal_address],
                    vec![
                        TrackedTransparentKey {
                            address: external_address,
                            scope: AddressScope::External,
                            index: account.index,
                        },
                        TrackedTransparentKey {
                            address: internal_address,
                            scope: AddressScope::Internal,
                            index: account.index,
                        },
                    ],
                )
            }
            TransparentImportMode::Standard => {
                // Exact ZIP-32 accounts use the standard transparent receivers
                // created by `import_account_hd`; their USK remains the signer.
                (
                    wallet_db
                        .get_transparent_receivers(wallet_account_id, true, true)
                        .map_err(|err| {
                            ZeckError::Wallet(format!(
                                "loading transparent receivers for account {}: {err}",
                                account.index
                            ))
                        })?
                        .into_iter()
                        .filter_map(|(receiver, metadata)| {
                            metadata.scope().and(receiver.legacy().copied())
                        })
                        .collect(),
                    Vec::new(),
                )
            }
            TransparentImportMode::Range {
                account: transparent_account,
                config,
            } if account.index == 0 => {
                let existing_receivers = wallet_db
                    .get_transparent_receivers(wallet_account_id, true, true)
                    .map_err(|err| {
                        ZeckError::Wallet(format!(
                            "loading transparent receivers for account {}: {err}",
                            account.index
                        ))
                    })?;
                let mut receivers: Vec<_> = existing_receivers
                    .iter()
                    .filter_map(|(receiver, metadata)| {
                        metadata.scope().and(receiver.legacy().copied())
                    })
                    .collect();
                let mut coordinates = Vec::new();
                let scopes: &[AddressScope] = if config.include_change {
                    &[AddressScope::External, AddressScope::Internal]
                } else {
                    &[AddressScope::External]
                };
                for (offset, index) in
                    (config.index_start..config.index_start + config.index_count).enumerate()
                {
                    if offset % 64 == 0 {
                        tokio::task::yield_now().await;
                    }
                    if cancelled.load(Ordering::SeqCst) {
                        return Err(ZeckError::Cancelled);
                    }
                    for &scope in scopes {
                        let pubkey = legacy_transparent_pubkey(transparent_account, scope, index)?;
                        let address = TransparentAddress::from_pubkey(&pubkey);
                        if !existing_receivers.contains_key(&TransparentReceiver::Legacy(address)) {
                            wallet_db
                                .import_standalone_transparent_pubkey(wallet_account_id, pubkey)
                                .map_err(|err| {
                                    ZeckError::Wallet(format!(
                                        "importing transparent {scope:?} index {index}: {err}"
                                    ))
                                })?;
                        }
                        if !receivers.contains(&address) {
                            receivers.push(address);
                        }
                        coordinates.push(TrackedTransparentKey {
                            address,
                            scope,
                            index,
                        });
                    }
                }
                (receivers, coordinates)
            }
            TransparentImportMode::Range { .. } => (
                wallet_db
                    .get_transparent_receivers(wallet_account_id, true, true)
                    .map_err(|err| {
                        ZeckError::Wallet(format!(
                            "loading transparent receivers for account {}: {err}",
                            account.index
                        ))
                    })?
                    .into_iter()
                    .filter_map(|(receiver, metadata)| {
                        metadata.scope().and(receiver.legacy().copied())
                    })
                    .collect(),
                Vec::new(),
            ),
        };

        tracked_accounts.push(TrackedAccount {
            wallet_account_id,
            derived: account.clone(),
            transparent_receivers,
            spend_authority: TrackedSpendAuthority::Hd {
                zip32_index: account.index,
            },
            standalone_transparent_receivers: Vec::new(),
            transparent_key_coordinates,
        });
    }

    Ok(tracked_accounts)
}

const MAX_SYNC_RETRIES: u32 = 10;
const SYNC_RETRY_DELAY_SECS: u64 = 5;
/// Attempts for the initial lightwalletd probe (before the sync stream starts),
/// so a transient DNS/network blip at startup doesn't fail a recovery before it
/// begins. Reuses `SYNC_RETRY_DELAY_SECS` between attempts.
const INITIAL_PROBE_ATTEMPTS: u32 = 4;

/// Stall watchdog: how long we wait without seeing `synced_to_height` advance
/// before giving up on the current batch. 60 s comfortably exceeds:
///
///   - librustzcash's default ~100-block batch boundary (committed in one tick
///     even under the R-N13 300 ms/block latency profile = 30 s per batch),
///   - the R-N14 32 KB/s throttle's per-batch budget,
///   - the regtest harness's typical mid-scan ProgressPoller refresh cycle.
///
/// Every bound above is a *latency* bound, which is why this budget does not
/// hold inside the sandblasting window — see
/// [`SANDBLASTING_STALL_TIMEOUT_SECS`].
const STALL_TIMEOUT_SECS: u64 = 60;

/// Stall budget inside the sandblasting window
/// ([`SANDBLASTING_START_HEIGHT`]..=[`SANDBLASTING_END_HEIGHT`]).
///
/// Those blocks are packed with shielded outputs, so a batch there is bound by
/// local trial-decryption CPU rather than by network latency, and can run for
/// many minutes on ordinary hardware. [`STALL_TIMEOUT_SECS`] was calibrated
/// against the wrong bottleneck for this range.
///
/// Applying the normal budget here is not merely impatient, it is a livelock:
/// the retry restarts the batch from the last committed height, so a batch
/// needing longer than the budget is killed at the same point on every
/// attempt, the retry budget drains, and the scan can never cross the era.
/// A wallet with a pre-2023 birthday must cross it to be recovered at all.
const SANDBLASTING_STALL_TIMEOUT_SECS: u64 = 900;

/// How often the watchdog polls `synced_to_height`. 5 s keeps the cost
/// negligible and gives the watchdog 12 ticks before tripping.
const STALL_CHECK_INTERVAL_SECS: u64 = 5;

/// Returns a [`ZeckError`] when `synced_to_height` has not advanced for the
/// applicable budget. The returned future *only* resolves on stall — used
/// inside `tokio::select!` against the actual sync future.
///
/// The budget is [`STALL_TIMEOUT_SECS`], widened to
/// [`SANDBLASTING_STALL_TIMEOUT_SECS`] while the scan is inside the
/// sandblasting window. `progress.in_sandblasting_zone` is already maintained
/// by the [`ProgressPoller`] from the live scan height, so the budget tracks
/// the scan into and back out of the era on its own.
///
/// State lives entirely on the local stack: each call gets a fresh
/// `last_height` baseline. When the retry loop in
/// `run_wallet_sync_with_retry` reopens a connection, a new watchdog is
/// started, so a progress event on the previous attempt doesn't paper over
/// a stall on the next.
///
/// The error deliberately claims nothing about the network. All this watchdog
/// observes is that a batch stopped committing; a hung stream and a dense
/// block range are indistinguishable from here. It is classified as retryable
/// via the `"scan stalled"` token in
/// [`crate::lightwalletd::is_transient_network_error`] rather than by
/// impersonating a transport error.
async fn stall_watchdog(state: &SharedScanTaskState) -> ZeckError {
    let mut last_height: Option<u64> = None;
    let mut stalled_secs: u64 = 0;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(STALL_CHECK_INTERVAL_SECS)).await;
        let (current, in_sandblasting_zone) = {
            let guard = state.lock().await;
            (
                guard.progress.synced_to_height,
                guard.progress.in_sandblasting_zone,
            )
        };
        let budget_secs = if in_sandblasting_zone {
            SANDBLASTING_STALL_TIMEOUT_SECS
        } else {
            STALL_TIMEOUT_SECS
        };
        match (last_height, current) {
            // First observation of a height: just record it. We do not count
            // the pre-progress phase (probing/connecting) toward the stall
            // budget — sync begins when the first block lands.
            (None, Some(h)) => {
                last_height = Some(h);
                stalled_secs = 0;
            }
            // Advancing — reset the counter.
            (Some(prev), Some(curr)) if curr != prev => {
                last_height = Some(curr);
                stalled_secs = 0;
            }
            // No advance (either still None, or stuck at the same height).
            _ => {
                stalled_secs = stalled_secs.saturating_add(STALL_CHECK_INTERVAL_SECS);
                if stalled_secs >= budget_secs {
                    let context = if in_sandblasting_zone {
                        " (scanning the 2022–2023 sandblasting range, where blocks are \
                          dense and batches are slow)"
                    } else {
                        ""
                    };
                    return ZeckError::ScanStalled(format!(
                        "no block committed for {budget_secs}s{context}; reconnecting"
                    ));
                }
            }
        }
    }
}

/// Runs `run_wallet_sync` under a stall watchdog. Returns whichever future
/// completes first:
///   - sync's `Ok(())` / sync's `Err(...)` — natural outcome
///   - watchdog's `Err(...)` — stall detected; passed to the retry loop
///
/// `biased` polling ensures the sync future is given a chance on every
/// wake-up before the watchdog is checked, so an in-flight sync completion
/// never loses to a coincidentally-tripping watchdog.
async fn run_wallet_sync_with_stall_watchdog(
    workspace: &RecoveryWorkspace,
    network: &crate::workspace::ArgosParams,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    state: &SharedScanTaskState,
) -> ZeckResult<()> {
    tokio::select! {
        biased;
        result = run_wallet_sync(workspace, network, client) => result,
        err = stall_watchdog(state) => Err(err),
    }
}

/// Decides the retry budget to carry into the next attempt after a transient
/// failure. Returns 0 (a full reset) when `synced_to_height` has advanced since
/// the previous failure — an isolated stall that recovered must not count
/// toward the lifetime cap on a multi-hour scan. Otherwise the accumulated
/// `attempts` is preserved so that only *consecutive* failures with no forward
/// progress exhaust `MAX_SYNC_RETRIES` (issue #174).
fn retry_budget_after_failure(
    attempts: u32,
    last_failure_height: Option<u64>,
    current_height: Option<u64>,
) -> u32 {
    match (last_failure_height, current_height) {
        (Some(prev), Some(curr)) if curr > prev => 0,
        _ => attempts,
    }
}

/// Runs `run_wallet_sync`, reconnecting to lightwalletd on transient transport
/// errors.  Each reconnection attempt tries all configured endpoints in order.
/// Permanent errors (wallet database corruption, etc.) are returned immediately.
pub(crate) async fn run_wallet_sync_with_retry(
    workspace: &RecoveryWorkspace,
    network: &crate::workspace::ArgosParams,
    zeck_network: crate::models::ZeckNetwork,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    lightwalletd_url: &str,
    state: &SharedScanTaskState,
) -> ZeckResult<()> {
    let mut attempts = 0u32;
    // Height observed at the most recent transient failure. Forward progress
    // past this between failures resets the retry budget (issue #174).
    let mut last_failure_height: Option<u64> = None;
    loop {
        match run_wallet_sync_with_stall_watchdog(workspace, network, client, state).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                let msg = err.to_string();
                // Transport/stream drops AND DNS-resolution failures are
                // transient and worth reconnecting on (shared classifier so the
                // mid-sync and startup paths agree on what is retryable).
                let is_transient = crate::lightwalletd::is_transient_network_error(&msg);

                if !is_transient {
                    return Err(err);
                }

                // Reset the retry budget when the sync advanced since the last
                // failure: on a long scan against a loaded public endpoint,
                // isolated stalls that each recover must not accumulate toward
                // MAX_SYNC_RETRIES. Only consecutive no-progress failures (a
                // genuinely hung server) exhaust the budget.
                let current_height = state.lock().await.progress.synced_to_height;
                attempts =
                    retry_budget_after_failure(attempts, last_failure_height, current_height);
                last_failure_height = current_height;

                if attempts >= MAX_SYNC_RETRIES {
                    return Err(err);
                }

                attempts += 1;
                warn!(
                    "lightwalletd connection dropped (attempt {attempts}/{MAX_SYNC_RETRIES}), reconnecting in {SYNC_RETRY_DELAY_SECS}s: {msg}"
                );

                // Touch the sidecar so the launch-time list shows a fresh
                // "last run" timestamp on each reconnect — useful for users
                // who interrupt a long-running scan and want to confirm
                // it's the one they were running today.
                if let Err(err) = touch_session_last_run(workspace.root(), now_epoch_seconds()) {
                    warn!("failed to touch session sidecar (continuing): {err}");
                }

                {
                    let mut guard = state.lock().await;
                    guard.progress.message = Some(format!(
                        "Connection dropped — reconnecting (attempt {attempts}/{MAX_SYNC_RETRIES})…"
                    ));
                }

                tokio::time::sleep(std::time::Duration::from_secs(SYNC_RETRY_DELAY_SECS)).await;

                match probe_valid_lightwalletd_endpoints(lightwalletd_url, zeck_network).await {
                    Ok((new_client, endpoint, info)) => {
                        *client = new_client;
                        let mut guard = state.lock().await;
                        guard.progress.message =
                            Some(format!("Reconnected to {endpoint}, resuming sync…"));
                        // Pass the real `LightdInfo` so the displayed server
                        // identity reflects the endpoint actually in use rather
                        // than a zeroed default (audit Issue I).
                        guard.progress.server =
                            Some(crate::lightwalletd::build_probe(endpoint, &info));
                    }
                    Err(reconnect_err) => {
                        warn!("reconnect failed: {reconnect_err}");
                        // try again next iteration
                    }
                }
            }
        }
    }
}

pub(crate) async fn probe_valid_lightwalletd_endpoints(
    raw: &str,
    network: crate::models::ZeckNetwork,
) -> ZeckResult<(
    CompactTxStreamerClient<tonic::transport::Channel>,
    String,
    LightdInfo,
)> {
    // Bounded retry for the initial probe: a transient DNS/network blip at
    // startup must not fail a recovery before it begins. The mid-sync reconnect
    // loop only triggers on a drop *mid-stream*, so a clean connection failure
    // here would otherwise never be retried. Only retry transient errors — a
    // wrong-chain / validation failure won't get better by waiting.
    let mut attempt = 1u32;
    loop {
        match probe_valid_lightwalletd_endpoints_once(raw, network).await {
            Ok(ready) => return Ok(ready),
            Err(err) => {
                if attempt < INITIAL_PROBE_ATTEMPTS
                    && crate::lightwalletd::is_transient_network_error(&err.to_string())
                {
                    warn!(
                        "initial lightwalletd probe failed (attempt {attempt}/{INITIAL_PROBE_ATTEMPTS}), retrying in {SYNC_RETRY_DELAY_SECS}s: {err}"
                    );
                    attempt += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(SYNC_RETRY_DELAY_SECS)).await;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

async fn probe_valid_lightwalletd_endpoints_once(
    raw: &str,
    network: crate::models::ZeckNetwork,
) -> ZeckResult<(
    CompactTxStreamerClient<tonic::transport::Channel>,
    String,
    LightdInfo,
)> {
    let endpoints = validated_lightwalletd_endpoints(raw)?;
    let mut errors = Vec::new();

    for endpoint in endpoints {
        match CompactTxStreamerClient::connect(endpoint.clone()).await {
            Ok(mut client) => match client.get_lightd_info(Empty {}).await {
                Ok(response) => {
                    let info = response.into_inner();
                    match validate_lightwalletd_network(network, &info) {
                        Ok(()) => return Ok((client, endpoint, info)),
                        Err(err) => {
                            errors.push(format!("{endpoint}: network validation failed: {err}"));
                        }
                    }
                }
                Err(err) => errors.push(format!("{endpoint}: {err}")),
            },
            Err(err) => errors.push(format!("{endpoint}: {err}")),
        }
    }

    Err(ZeckError::Lightwalletd(format!(
        "no configured lightwalletd endpoint passed network validation: {}",
        errors.join(" | ")
    )))
}

pub(crate) async fn run_wallet_sync<ChT>(
    workspace: &RecoveryWorkspace,
    network: &crate::workspace::ArgosParams,
    client: &mut CompactTxStreamerClient<ChT>,
) -> ZeckResult<()>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let cache = MemoryBlockCache::new();
    let mut wallet_db = open_wallet_db(workspace.wallet_db_path(), *network)?;

    sync::run(client, network, &cache, &mut wallet_db, sync_batch_size())
        .await
        .map_err(|err| ZeckError::Wallet(format!("synchronizing wallet workspace: {err}")))?;

    Ok(())
}

pub(crate) async fn refresh_scan_progress(
    state: &SharedScanTaskState,
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    effective_birthday: u32,
) -> ZeckResult<()> {
    let tracked_accounts = {
        let guard = state.lock().await;
        guard.tracked_accounts.clone()
    };

    let wallet_db = open_wallet_db(workspace.wallet_db_path(), consensus_network(network))?;

    let summary = wallet_db
        .get_wallet_summary(ConfirmationsPolicy::MIN)
        .map_err(|err| ZeckError::Wallet(format!("loading wallet summary: {err}")))?
        .ok_or_else(|| ZeckError::Wallet("wallet summary is unavailable after sync".to_owned()))?;

    // Open a read-only connection to check historical note activity (including
    // spent notes) per account.  The WalletRead API only exposes current
    // balances, so accounts that received and fully spent funds would appear
    // inactive.  Querying the raw sqlite tables lets us detect any note that was
    // ever received, which is the correct signal for gap-limit decisions.
    let raw_conn = crate::workspace::open_wallet_connection_read_only(workspace.wallet_db_path())
        .map_err(|err| {
        ZeckError::Storage(format!("opening wallet database for activity check: {err}"))
    })?;
    raw_conn
        .busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|err| {
            ZeckError::Storage(format!("setting busy_timeout on wallet database: {err}"))
        })?;
    if duplicate_wallet_output_ownership(&raw_conn)
        .map_err(|err| ZeckError::Storage(format!("checking wallet output identities: {err}")))?
    {
        return Err(ZeckError::Wallet(
            "one wallet output is assigned to multiple wallet accounts".to_owned(),
        ));
    }

    let target_height = BlockHeight::from_u32(
        u32::from(summary.chain_tip_height())
            .checked_add(1)
            .ok_or_else(|| {
                ZeckError::Wallet("wallet chain tip has no supported next block".to_owned())
            })?,
    )
    .into();
    let mut account_rows = Vec::with_capacity(tracked_accounts.len());
    let mut excluded_pq_funds = Vec::new();
    let mut total_zatoshis = 0u64;
    let mut seen_accounts = std::collections::HashSet::new();
    let mut seen_outpoints = std::collections::HashMap::new();
    let mut standalone_balances = std::collections::HashMap::new();

    for tracked in tracked_accounts {
        if !seen_accounts.insert(tracked.wallet_account_id) {
            return Err(ZeckError::Wallet(
                "one wallet account is tracked more than once".to_owned(),
            ));
        }
        let mut transparent_utxo_count = 0usize;
        let mut standalone_balance = StandaloneTransparentBalance::default();
        for (address, standalone) in tracked
            .transparent_receivers
            .iter()
            .map(|address| (address, false))
            .chain(
                tracked
                    .standalone_transparent_receivers
                    .iter()
                    .map(|address| (address, true)),
            )
        {
            let outputs = wallet_db
                .get_spendable_transparent_outputs(
                    &TransparentReceiver::Legacy(*address),
                    target_height,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    // Reporting path, not a selection path: this count feeds the
                    // recovery total shown to the user, so it must reflect
                    // everything the wallet holds. Argos never takes output locks,
                    // but `Unfiltered` is the upstream-sanctioned choice for
                    // retrieval and keeps the total from silently under-reporting
                    // if a lock ever appears.
                    LockFilter::Unfiltered,
                )
                .map_err(|err| {
                    ZeckError::Wallet(format!(
                        "loading transparent outputs for account {}: {err}",
                        tracked.derived.index
                    ))
                })?;
            for output in outputs {
                let outpoint = output.outpoint().clone();
                let value = u64::from(output.txout().value());
                if output.txout().script_pubkey() != &address.script().into() {
                    return Err(ZeckError::Wallet(
                        "one transparent output has a script conflicting with its receiver"
                            .to_owned(),
                    ));
                }
                if let Some((prior_address, prior_value)) =
                    seen_outpoints.insert(outpoint, (*address, value))
                {
                    if prior_address != *address || prior_value != value {
                        return Err(ZeckError::Wallet(
                            "one transparent outpoint has conflicting wallet owners or values"
                                .to_owned(),
                        ));
                    }
                    continue;
                }
                transparent_utxo_count =
                    transparent_utxo_count.checked_add(1).ok_or_else(|| {
                        ZeckError::Internal("transparent UTXO count overflowed".to_owned())
                    })?;
                if standalone {
                    standalone_balance.zatoshis = standalone_balance
                        .zatoshis
                        .checked_add(value)
                        .ok_or_else(|| {
                            ZeckError::Internal(
                                "standalone transparent balance overflowed".to_owned(),
                            )
                        })?;
                    standalone_balance.utxo_count = standalone_balance
                        .utxo_count
                        .checked_add(1)
                        .ok_or_else(|| {
                            ZeckError::Internal(
                                "standalone transparent UTXO count overflowed".to_owned(),
                            )
                        })?;
                }
            }
        }
        if !tracked.standalone_transparent_receivers.is_empty() {
            standalone_balances.insert(tracked.derived.index, standalone_balance);
        }

        let has_activity = account_has_note_activity(&raw_conn, &tracked.wallet_account_id)
            .map_err(|err| {
                ZeckError::Wallet(format!(
                    "checking note activity for account {}: {err}",
                    tracked.derived.index
                ))
            })?;

        let balance = summary
            .account_balances()
            .get(&tracked.wallet_account_id)
            .unwrap_or(&AccountBalance::ZERO);
        let (row, excluded) = account_balance_preview(
            &tracked.derived,
            balance,
            transparent_utxo_count,
            has_activity,
        )?;
        total_zatoshis = total_zatoshis
            .checked_add(row.total_zatoshis)
            .ok_or_else(|| {
                ZeckError::Internal("recovery total overflowed the supported range".to_owned())
            })?;
        excluded_pq_funds.extend(excluded);
        account_rows.push(row);
    }

    let mut guard = state.lock().await;
    let scanned_height = u64::from(u32::from(summary.fully_scanned_height()));
    append_new_discoveries(
        &mut guard.progress.discoveries,
        &account_rows,
        scanned_height,
    );
    guard.progress.accounts = account_rows;
    guard.standalone_transparent_balances = standalone_balances;
    guard.progress.blocks_total =
        block_delta(summary.chain_tip_height().into(), effective_birthday);
    guard.progress.blocks_scanned =
        block_delta(summary.fully_scanned_height().into(), effective_birthday);
    guard.progress.synced_to_height = Some(u64::from(u32::from(summary.fully_scanned_height())));
    guard.progress.summary = Some(ScanSummary {
        total_zatoshis,
        excluded_pq_funds,
        authoritative_balances: true,
        note: format!(
            "Wallet workspace synced through height {} and is tracking {} wallet account(s).",
            u32::from(summary.fully_scanned_height()),
            guard.progress.accounts.len()
        ),
        workspace_dir: workspace.root().display().to_string(),
    });
    guard.progress.message = Some(format!(
        "Wallet workspace synced through height {}. Review the account table below for authoritative balances.",
        u32::from(summary.fully_scanned_height())
    ));

    Ok(())
}

/// AccountBalance::total also includes post-quantum transparent outputs.
/// Display them separately so discoveries and recovery totals stay consistent.
fn account_balance_preview(
    derived: &DerivedAccount,
    balance: &AccountBalance,
    transparent_utxo_count: usize,
    has_activity: bool,
) -> ZeckResult<(AccountBalancePreview, Option<SkippedSweepAccount>)> {
    let sapling_zatoshis = u64::from(balance.sapling_balance().total());
    let orchard_zatoshis = orchard_and_ironwood_zatoshis(balance);
    let transparent_zatoshis = u64::from(balance.unshielded_balance().total());
    let total_zatoshis = sapling_zatoshis + orchard_zatoshis + transparent_zatoshis;
    // Balance::total excludes uneconomic outputs. Either kind must warn.
    let pq = balance.pq_balance();
    let pq_zatoshis = u64::from(pq.total()) + u64::from(pq.uneconomic_value());
    let excluded = (pq_zatoshis > 0).then(|| SkippedSweepAccount {
        account_index: derived.index,
        gross_zatoshis: pq_zatoshis,
        reason: "Argos cannot spend post-quantum transparent funds. Keep the source wallet."
            .to_owned(),
    });
    let mut status = build_account_status(
        sapling_zatoshis,
        orchard_zatoshis,
        transparent_zatoshis,
        transparent_utxo_count,
        has_activity,
    );
    if let Some(skip) = &excluded {
        let warning = format!("Excluded {pq_zatoshis} zats. {}", skip.reason);
        status = if total_zatoshis == 0 {
            warning
        } else {
            format!("{status} {warning}")
        };
    }

    Ok((
        AccountBalancePreview {
            transparent_utxo_count: u32::try_from(transparent_utxo_count).map_err(|_| {
                ZeckError::Internal("transparent UTXO count overflowed u32".to_owned())
            })?,
            sapling_zatoshis,
            orchard_zatoshis,
            transparent_zatoshis,
            total_zatoshis,
            has_activity,
            status,
            ..build_account_preview(derived)
        },
        excluded,
    ))
}

/// The account preview groups the two pools that use Orchard receivers.
fn orchard_and_ironwood_zatoshis(balance: &AccountBalance) -> u64 {
    u64::from(balance.orchard_balance().total()) + u64::from(balance.ironwood_balance().total())
}

/// Fast transparent-balance probe issued before the shielded compact-block
/// scan begins. Batches every receive + change address from the supplied
/// slice into a single `GetAddressUtxos` call to lightwalletd, then
/// surfaces non-zero balances as preliminary discoveries.
///
/// Safe to call multiple times during a scan (e.g. once per gap-limit
/// extension): every discovery push is deduped against the existing
/// `progress.discoveries` log, so probing an already-probed account is
/// a no-op rather than a duplicate emission. Pass only the new account
/// slice each iteration to avoid wasted gRPC traffic.
///
/// Side effects on the shared state:
/// - Sets `phase = ScanningTransparent` while the probe is in flight.
/// - Updates `progress.accounts[i].transparent_zatoshis` and
///   `transparent_utxo_count` for any matched account so the subsequent
///   shielded refresh observes the same number authoritatively.
/// - Pushes a `ScanDiscovery::Transparent` per *newly-funded* account
///   with `at_block_height = chain_tip_height`.
async fn run_transparent_quick_probe(
    state: &SharedScanTaskState,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    accounts: &[DerivedAccount],
    chain_tip_height: u32,
) -> ZeckResult<()> {
    use std::collections::{HashMap, HashSet};

    if accounts.is_empty() {
        return Ok(());
    }

    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ScanningTransparent;
        guard.progress.message = Some(format!(
            "Quick-checking transparent balances for {} accounts via lightwalletd…",
            accounts.len()
        ));
    }

    // Build the address batch — receive + change for every account in the
    // supplied slice. Track account ownership so we can fold UTXO results
    // back into per-account preliminary balances.
    let mut address_to_account: HashMap<String, u32> = HashMap::new();
    let mut addresses: Vec<String> = Vec::with_capacity(accounts.len() * 2);
    for account in accounts {
        for addr in [
            &account.transparent_receive_address,
            &account.transparent_change_address,
        ] {
            if !addr.is_empty() && !address_to_account.contains_key(addr) {
                address_to_account.insert(addr.clone(), account.index);
                addresses.push(addr.clone());
            }
        }
    }
    if addresses.is_empty() {
        return Ok(());
    }

    let reply = client
        .get_address_utxos(GetAddressUtxosArg {
            addresses,
            start_height: 0,
            max_entries: 0,
        })
        .await
        .map_err(|err| ZeckError::Lightwalletd(err.to_string()))?
        .into_inner();

    // Aggregate UTXO value per account. A negative value_zat from
    // lightwalletd is misbehaving-server data — log it loudly and skip
    // the entry rather than silently coercing to 0, which would mask
    // the bug from the user.
    let mut sums: HashMap<u32, (u64, u32)> = HashMap::new();
    for utxo in &reply.address_utxos {
        let Some(&account_index) = address_to_account.get(&utxo.address) else {
            continue;
        };
        let value = match u64::try_from(utxo.value_zat) {
            Ok(v) => v,
            Err(_) => {
                warn!(
                    "lightwalletd returned negative value_zat={} for address {} \
                     (account {}); skipping entry",
                    utxo.value_zat, utxo.address, account_index
                );
                continue;
            }
        };
        let entry = sums.entry(account_index).or_insert((0u64, 0u32));
        entry.0 = entry.0.saturating_add(value);
        entry.1 = entry.1.saturating_add(1);
    }

    if sums.is_empty() {
        return Ok(());
    }

    let mut guard = state.lock().await;
    let chain_tip = u64::from(chain_tip_height);

    // Preliminary balance write into the in-memory snapshot. This
    // intentionally clobbers existing preliminary values — a re-probe
    // on the same account should reflect the latest lightwalletd
    // numbers, not the previous tick's.
    for account in &mut guard.progress.accounts {
        if let Some(&(zatoshis, utxo_count)) = sums.get(&account.account_index) {
            if zatoshis == 0 {
                continue;
            }
            account.transparent_zatoshis = zatoshis;
            account.transparent_utxo_count = utxo_count;
            account.total_zatoshis = account
                .sapling_zatoshis
                .saturating_add(account.orchard_zatoshis)
                .saturating_add(zatoshis);
            account.has_activity = true;
            account.status = format!(
                "Preliminary: {utxo_count} transparent UTXOs / {zatoshis} zats (shielded scan still pending)."
            );
        }
    }

    // Discovery push deduped against the existing log so safe to call
    // the probe multiple times per scan (gap-extension iterations).
    let already_discovered: HashSet<(u32, DiscoveryPool)> = guard
        .progress
        .discoveries
        .iter()
        .map(|d| (d.account_index, d.pool))
        .collect();
    for (account_index, (zatoshis, _)) in sums {
        if zatoshis == 0 {
            continue;
        }
        if already_discovered.contains(&(account_index, DiscoveryPool::Transparent)) {
            continue;
        }
        let address = guard
            .progress
            .accounts
            .iter()
            .find(|a| a.account_index == account_index)
            .map(|a| a.transparent_receive_address.clone())
            .unwrap_or_default();
        guard.progress.discoveries.push(ScanDiscovery {
            account_index,
            pool: DiscoveryPool::Transparent,
            zatoshis,
            at_block_height: chain_tip,
            address,
        });
    }
    guard.progress.message = Some(
        "Transparent quick-check complete. Continuing with shielded compact-block scan…".to_owned(),
    );

    Ok(())
}

/// Best-effort early balance probe for an explicit BIP-44 range. Registration
/// in the wallet database happens first and is authoritative; this probe is
/// chunked only to keep individual lightwalletd requests bounded.
async fn run_transparent_range_quick_probe(
    state: &SharedScanTaskState,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    account: &AccountPrivKey,
    range: &crate::models::TransparentScanConfig,
    network: crate::models::ZeckNetwork,
    chain_tip_height: u32,
) -> ZeckResult<()> {
    const PROBE_CHUNK: usize = 256;
    let scopes: &[AddressScope] = if range.include_change {
        &[AddressScope::External, AddressScope::Internal]
    } else {
        &[AddressScope::External]
    };
    let mut addresses = Vec::with_capacity(
        usize::try_from(range.index_count)
            .unwrap_or(0)
            .saturating_mul(scopes.len()),
    );
    for index in range.index_start..range.index_start + range.index_count {
        check_cancelled(state).await?;
        for &scope in scopes {
            let address =
                TransparentAddress::from_pubkey(&legacy_transparent_pubkey(account, scope, index)?);
            addresses.push(match network {
                crate::models::ZeckNetwork::Mainnet => address.encode(&MAIN_NETWORK),
                crate::models::ZeckNetwork::Testnet => address.encode(&TEST_NETWORK),
            });
        }
    }
    {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::ScanningTransparent;
        guard.progress.message = Some(format!(
            "Quick-checking {} configured transparent addresses via lightwalletd…",
            addresses.len()
        ));
    }
    let mut total = 0u64;
    let mut count = 0u32;
    let mut funded_address = None;
    for chunk in addresses.chunks(PROBE_CHUNK) {
        check_cancelled(state).await?;
        let reply = client
            .get_address_utxos(GetAddressUtxosArg {
                addresses: chunk.to_vec(),
                start_height: 0,
                max_entries: 0,
            })
            .await
            .map_err(|err| ZeckError::Lightwalletd(err.to_string()))?
            .into_inner();
        for utxo in reply.address_utxos {
            let value = u64::try_from(utxo.value_zat).map_err(|_| {
                ZeckError::Lightwalletd(format!(
                    "lightwalletd returned negative value for {}",
                    utxo.address
                ))
            })?;
            total = total.checked_add(value).ok_or_else(|| {
                ZeckError::Internal("transparent range balance overflowed u64".to_owned())
            })?;
            count = count.checked_add(1).ok_or_else(|| {
                ZeckError::Internal("transparent range UTXO count overflowed u32".to_owned())
            })?;
            funded_address.get_or_insert(utxo.address);
        }
    }
    if total > 0 {
        let mut guard = state.lock().await;
        if let Some(preview) = guard
            .progress
            .accounts
            .iter_mut()
            .find(|a| a.account_index == 0)
        {
            preview.transparent_zatoshis = total;
            preview.transparent_utxo_count = count;
            preview.total_zatoshis = preview.total_zatoshis.max(total);
            preview.has_activity = true;
        }
        if !guard
            .progress
            .discoveries
            .iter()
            .any(|d| d.account_index == 0 && d.pool == DiscoveryPool::Transparent)
        {
            guard.progress.discoveries.push(ScanDiscovery {
                account_index: 0,
                pool: DiscoveryPool::Transparent,
                zatoshis: total,
                at_block_height: u64::from(chain_tip_height),
                address: funded_address.unwrap_or_default(),
            });
        }
    }
    Ok(())
}

/// Walk the new account snapshot, append a `ScanDiscovery` to `discoveries`
/// for every (account, pool) pair that newly has a non-zero balance compared
/// to the previous snapshot. Append-only: discoveries already in the log are
/// never modified or removed, even if the corresponding balance later falls
/// to zero (so users can see "yes, this seed had funds" even if the wallet
/// was already swept).
/// Dedupe `(account, pool)` discoveries against the existing append-only
/// `discoveries` log rather than against the previous account snapshot.
///
/// The previous-snapshot approach was unsound: the gap-limit loop calls
/// `initialize_accounts` between batches, which replaces `progress.accounts`
/// with fresh zero-balance previews. Diffing against that zeroed snapshot
/// causes already-known discoveries to be re-emitted on every gap-extension
/// pass, and likewise causes the transparent quick probe's preliminary
/// values to be re-emitted by the first authoritative refresh.
///
/// The append-only log is the authoritative source of "has this
/// `(account, pool)` been surfaced to the user yet?", so dedupe against it.
fn append_new_discoveries(
    discoveries: &mut Vec<crate::models::ScanDiscovery>,
    current: &[AccountBalancePreview],
    at_block_height: u64,
) {
    use crate::models::{DiscoveryPool, ScanDiscovery};

    let mut seen: std::collections::HashSet<(u32, DiscoveryPool)> = discoveries
        .iter()
        .map(|d| (d.account_index, d.pool))
        .collect();

    let mut try_append = |discoveries: &mut Vec<ScanDiscovery>,
                          account_index: u32,
                          pool: DiscoveryPool,
                          zatoshis: u64,
                          address: String| {
        if zatoshis == 0 {
            return;
        }
        if !seen.insert((account_index, pool)) {
            return;
        }
        discoveries.push(ScanDiscovery {
            account_index,
            pool,
            zatoshis,
            at_block_height,
            address,
        });
    };

    for account in current {
        try_append(
            discoveries,
            account.account_index,
            DiscoveryPool::Transparent,
            account.transparent_zatoshis,
            account.transparent_receive_address.clone(),
        );
        try_append(
            discoveries,
            account.account_index,
            DiscoveryPool::Sapling,
            account.sapling_zatoshis,
            account.sapling_address.clone(),
        );
        try_append(
            discoveries,
            account.account_index,
            DiscoveryPool::Orchard,
            account.orchard_zatoshis,
            account.unified_address.clone(),
        );
    }
}

fn build_account_status(
    sapling_zatoshis: u64,
    orchard_zatoshis: u64,
    transparent_zatoshis: u64,
    transparent_utxo_count: usize,
    has_activity: bool,
) -> String {
    let total = sapling_zatoshis + orchard_zatoshis + transparent_zatoshis;
    if total == 0 {
        return if has_activity {
            "Previously active (all funds spent).".to_owned()
        } else {
            "No funds found for this derived account.".to_owned()
        };
    }

    let mut parts = Vec::new();
    if transparent_zatoshis > 0 {
        parts.push(format!(
            "{transparent_utxo_count} transparent UTXOs / {transparent_zatoshis} zats"
        ));
    }
    if sapling_zatoshis > 0 {
        parts.push(format!("Sapling {sapling_zatoshis} zats"));
    }
    if orchard_zatoshis > 0 {
        parts.push(format!("Orchard + Ironwood {orchard_zatoshis} zats"));
    }

    format!("Found {}.", parts.join(", "))
}

/// Highest account index with note activity, or `None` if none are active.
///
/// Uses `has_activity` (not balance) to match [`trailing_gap_limit_reached`]:
/// an account that received and fully spent funds still keeps the search
/// alive, so it is still the trigger for a widening.
fn highest_active_account_index(accounts: &[AccountBalancePreview]) -> Option<u32> {
    accounts
        .iter()
        .filter(|account| account.has_activity)
        .map(|account| account.account_index)
        .max()
}

/// Builds the [`GapExtension`] descriptor for a widening from `previous_target`
/// to `new_target` accounts, or `None` if nothing in `accounts` is active (in
/// which case the caller would not be extending). `pass` is the 1-based count
/// of widenings so far this scan.
///
/// `accounts_to` is the last *newly-added* index, `new_target - 1`, so the
/// range `[accounts_from, accounts_to]` names exactly the accounts whose
/// blocks the upcoming pass will scan.
fn describe_gap_extension(
    accounts: &[AccountBalancePreview],
    previous_target: u32,
    new_target: u32,
    pass: u32,
) -> Option<GapExtension> {
    let trigger_account_index = highest_active_account_index(accounts)?;
    Some(GapExtension {
        pass,
        accounts_from: previous_target,
        accounts_to: new_target.saturating_sub(1),
        trigger_account_index,
    })
}

fn trailing_gap_limit_reached(accounts: &[AccountBalancePreview], gap_limit: u32) -> bool {
    let gap = usize::try_from(gap_limit).unwrap_or(usize::MAX);
    if accounts.len() < gap {
        return false;
    }

    accounts
        .iter()
        .rev()
        .take(gap)
        .all(|account| !account.has_activity)
}

/// Returns `true` if the wallet database contains any received notes or outputs
/// for the given account, including spent ones. A fully spent account still
/// counts as active when deciding whether to extend the gap window.
fn account_has_note_activity(
    conn: &Connection,
    account_uuid: &AccountUuid,
) -> Result<bool, rusqlite::Error> {
    let uuid_bytes = account_uuid.expose_uuid().into_bytes();
    // Resolve the internal integer id once to avoid repeating the subquery and
    // to sidestep potential issues if uuid is not unique-constrained.
    let account_id: Option<i64> = conn
        .query_row(
            "SELECT id FROM accounts WHERE uuid = ?1",
            params![uuid_bytes.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    let account_id = match account_id {
        Some(id) => id,
        None => return Ok(false),
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sapling_received_notes WHERE account_id = ?1)
             OR EXISTS(SELECT 1 FROM orchard_received_notes WHERE account_id = ?1)
             OR EXISTS(SELECT 1 FROM ironwood_received_notes WHERE account_id = ?1)
             OR EXISTS(SELECT 1 FROM transparent_received_outputs WHERE account_id = ?1)",
        params![account_id],
        |row| row.get(0),
    )
}

/// The upstream schema has unique output identities; retain this explicit guard
/// so a corrupted or migrated database cannot produce a complete aggregate.
fn duplicate_wallet_output_ownership(conn: &Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sapling_received_notes
             GROUP BY transaction_id, output_index
             HAVING COUNT(*) > 1
         ) OR EXISTS(
             SELECT 1 FROM orchard_received_notes
             GROUP BY transaction_id, action_index
             HAVING COUNT(*) > 1
         ) OR EXISTS(
             SELECT 1 FROM ironwood_received_notes
             GROUP BY transaction_id, action_index
             HAVING COUNT(*) > 1
         ) OR EXISTS(
             SELECT 1 FROM transparent_received_outputs
             GROUP BY transaction_id, output_index
             HAVING COUNT(*) > 1
         )",
        [],
        |row| row.get(0),
    )
}

/// Recheck persisted ownership immediately before quoting and executing a
/// combined sweep, including after a completed scan has been resumed.
pub(crate) fn validate_wallet_output_identities(workspace: &RecoveryWorkspace) -> ZeckResult<()> {
    let conn = crate::workspace::open_wallet_connection_read_only(workspace.wallet_db_path())
        .map_err(|err| {
            ZeckError::Storage(format!("opening wallet database for identity check: {err}"))
        })?;
    if duplicate_wallet_output_ownership(&conn)
        .map_err(|err| ZeckError::Storage(format!("checking wallet output identities: {err}")))?
    {
        return Err(ZeckError::Wallet(
            "one wallet output is assigned to multiple wallet accounts".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
fn note_activity_test_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE accounts (id INTEGER PRIMARY KEY, uuid BLOB);
         CREATE TABLE sapling_received_notes (transaction_id INTEGER, output_index INTEGER, account_id INTEGER);
         CREATE TABLE orchard_received_notes (transaction_id INTEGER, action_index INTEGER, account_id INTEGER);
         CREATE TABLE ironwood_received_notes (transaction_id INTEGER, action_index INTEGER, account_id INTEGER);
         CREATE TABLE transparent_received_outputs (transaction_id INTEGER, output_index INTEGER, account_id INTEGER);",
    ).unwrap();
    conn
}

#[cfg(test)]
#[test]
fn duplicate_wallet_output_identity_is_rejected() {
    let conn = note_activity_test_db();
    conn.execute(
        "INSERT INTO sapling_received_notes VALUES (1, 2, 11), (1, 2, 12)",
        [],
    )
    .unwrap();
    assert!(duplicate_wallet_output_ownership(&conn).unwrap());
    conn.execute_batch(
        "DELETE FROM sapling_received_notes;
                        INSERT INTO orchard_received_notes VALUES (3, 4, 11), (3, 4, 12);",
    )
    .unwrap();
    assert!(duplicate_wallet_output_ownership(&conn).unwrap());
    conn.execute_batch(
        "DELETE FROM orchard_received_notes;
         INSERT INTO orchard_received_notes VALUES (3, 4, 11);
         INSERT INTO ironwood_received_notes VALUES (3, 4, 12);",
    )
    .unwrap();
    assert!(!duplicate_wallet_output_ownership(&conn).unwrap());
    conn.execute("INSERT INTO ironwood_received_notes VALUES (3, 4, 13)", [])
        .unwrap();
    assert!(duplicate_wallet_output_ownership(&conn).unwrap());
    conn.execute_batch(
        "DELETE FROM orchard_received_notes;
         DELETE FROM ironwood_received_notes;
                        INSERT INTO transparent_received_outputs VALUES (5, 6, 11), (5, 6, 12);",
    )
    .unwrap();
    assert!(duplicate_wallet_output_ownership(&conn).unwrap());
    conn.execute_batch(
        "DELETE FROM transparent_received_outputs;
                        INSERT INTO sapling_received_notes VALUES (1, 2, 11), (1, 2, 11);",
    )
    .unwrap();
    assert!(duplicate_wallet_output_ownership(&conn).unwrap());
}

/// Imports account-0 into a probe workspace without requiring a `SharedScanTaskState`.
/// Used by `birthday::probe_shielded_window` to set up a fresh temporary workspace
/// before running a time-limited sync to detect shielded activity.
pub(crate) fn import_probe_account(
    workspace: &RecoveryWorkspace,
    network: crate::models::ZeckNetwork,
    seed: &[u8; 64],
    birthday: &AccountBirthday,
    transparent_account: &AccountPrivKey,
) -> ZeckResult<()> {
    let seed_fingerprint = SeedFingerprint::from_seed(seed).ok_or_else(|| {
        ZeckError::Internal("mnemonic seed length is out of the ZIP 32 range".to_owned())
    })?;
    let mut wallet_db = open_wallet_db(workspace.wallet_db_path(), consensus_network(network))?;

    let zip32_index = AccountId::ZERO;
    let derivation = Zip32Derivation::new(seed_fingerprint, zip32_index);

    if wallet_db
        .get_derived_account(&derivation)
        .map_err(|err| ZeckError::Wallet(format!("checking probe account: {err}")))?
        .is_none()
    {
        wallet_db
            .import_account_hd(
                "probe_account_0",
                &SecretVec::new(seed.to_vec()),
                zip32_index,
                birthday,
                None,
            )
            .map_err(|err| ZeckError::Wallet(format!("importing probe account: {err}")))?;
    }

    let wallet_account_id = wallet_db
        .get_derived_account(&derivation)
        .map_err(|err| ZeckError::Wallet(format!("loading probe account after import: {err}")))?
        .ok_or_else(|| ZeckError::Wallet("probe account missing after import".to_owned()))?
        .id();

    let external_pubkey =
        legacy_transparent_pubkey(transparent_account, AddressScope::External, 0)?;
    let existing_receivers = wallet_db
        .get_transparent_receivers(wallet_account_id, true, true)
        .map_err(|err| ZeckError::Wallet(format!("loading probe transparent receivers: {err}")))?;
    let external_address = TransparentAddress::from_pubkey(&external_pubkey);

    if !existing_receivers.contains_key(&TransparentReceiver::Legacy(external_address)) {
        wallet_db
            .import_standalone_transparent_pubkey(wallet_account_id, external_pubkey)
            .map_err(|err| {
                ZeckError::Wallet(format!("importing probe transparent receiver: {err}"))
            })?;
    }

    Ok(())
}

fn block_delta(height: u32, birthday: u32) -> u64 {
    u64::from(height.saturating_sub(birthday).saturating_add(1))
}

async fn check_cancelled(state: &SharedScanTaskState) -> ZeckResult<()> {
    let cancelled = {
        let guard = state.lock().await;
        guard.cancelled.load(Ordering::SeqCst)
    };

    if cancelled {
        let mut guard = state.lock().await;
        guard.progress.phase = ScanPhase::Cancelled;
        guard.progress.message = Some("Recovery scan cancelled.".to_owned());
        warn!("scan {} cancelled", guard.progress.handle.id);
        return Err(ZeckError::Cancelled);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use secrecy::SecretString;

    use crate::key_source::SeedKeySource;

    use super::{
        account_has_note_activity, append_new_discoveries, build_account_status,
        describe_gap_extension, highest_active_account_index, merge_account_previews,
        note_activity_test_db, orchard_and_ironwood_zatoshis, resolve_max_account_count,
        trailing_gap_limit_reached, AccountBalance, AccountUuid,
    };
    use crate::models::{
        AccountBalancePreview, DerivedAccount, DiscoveryPool, RuntimeScanConfig, ScanDiscovery,
        ZeckNetwork,
    };

    /// Minimal preview carrying only the fields the gap-limit logic reads.
    fn preview(account_index: u32, has_activity: bool) -> AccountBalancePreview {
        AccountBalancePreview {
            account_index,
            sapling_address: String::new(),
            unified_address: String::new(),
            transparent_receive_address: String::new(),
            transparent_change_address: String::new(),
            transparent_utxo_count: 0,
            sapling_zatoshis: 0,
            orchard_zatoshis: 0,
            transparent_zatoshis: 0,
            total_zatoshis: 0,
            has_activity,
            status: String::new(),
        }
    }

    #[test]
    fn highest_active_account_index_is_the_trailing_trigger() {
        // Activity at index 0 and 3; the extension trigger is the *latest*.
        let accounts = vec![
            preview(0, true),
            preview(1, false),
            preview(2, false),
            preview(3, true),
            preview(4, false),
        ];
        assert_eq!(highest_active_account_index(&accounts), Some(3));
    }

    #[test]
    fn highest_active_account_index_is_none_when_no_activity() {
        let accounts = vec![preview(0, false), preview(1, false)];
        assert_eq!(highest_active_account_index(&accounts), None);
    }

    #[test]
    fn describe_gap_extension_reports_new_range_and_trigger() {
        // 20 accounts searched, activity at index 18, widening to 40.
        let mut accounts: Vec<_> = (0..20).map(|i| preview(i, false)).collect();
        accounts[18].has_activity = true;

        let ext = describe_gap_extension(&accounts, 20, 40, 1)
            .expect("activity present, so an extension is described");
        assert_eq!(ext.pass, 1);
        assert_eq!(ext.accounts_from, 20);
        assert_eq!(ext.accounts_to, 39);
        assert_eq!(ext.trigger_account_index, 18);
    }

    #[test]
    fn describe_gap_extension_is_none_without_a_trigger() {
        let accounts: Vec<_> = (0..20).map(|i| preview(i, false)).collect();
        assert!(describe_gap_extension(&accounts, 20, 40, 1).is_none());
    }

    fn config(num_accounts: Option<u32>) -> RuntimeScanConfig {
        RuntimeScanConfig {
            key_source: Arc::new(SeedKeySource::new(SecretString::new(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                    .to_owned(),
            ))),
            birthday: 419_200,
            num_accounts,
            gap_limit: 20,
            transparent_scan: None,
            lightwalletd_url: "https://example.com".to_owned(),
            confirmation_sources: Vec::new(),
            data_dir: std::path::PathBuf::from("zeck_data"),
            network: ZeckNetwork::Mainnet,
            label: String::new(),
        }
    }

    #[test]
    fn account_limit_defaults_to_ceiling_for_gap_limit_mode() {
        let count = resolve_max_account_count(&config(None)).expect("default account count");
        assert_eq!(count, 500);
    }

    #[test]
    fn account_limit_rejects_zero() {
        let err = resolve_max_account_count(&config(Some(0))).expect_err("zero should fail");
        assert!(err.to_string().contains("at least 1"));
    }

    #[test]
    fn account_status_mentions_shielded_and_transparent_funds() {
        let status = build_account_status(42_000, 84_000, 21_000, 2, true);
        assert!(status.contains("Sapling"));
        assert!(status.contains("Orchard"));
        assert!(status.contains("transparent"));
    }

    /// Only public block heights are sent. Keys and the synthetic account
    /// remain local, and the test has no transaction submission path.
    #[tokio::test]
    #[ignore = "reads three public Testnet compact blocks and the current tip over TLS"]
    async fn nu8_testnet_compact_scan_across_activation() {
        use super::{BlockCache, MemoryBlockCache};
        use crate::{
            lightwalletd::connect_lightwalletd_endpoints,
            nu7::validated_tip_from_client,
            workspace::{consensus_network, wallet_rng},
            ZeckNetwork,
        };
        use zcash_client_backend::{
            data_api::{chain::scan_cached_blocks, AccountBirthday, WalletRead, WalletWrite},
            proto::service::{BlockId, BlockRange},
        };
        use zcash_client_sqlite::{util::SystemClock, wallet::init::init_wallet_db, WalletDb};
        use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};
        let network = ZeckNetwork::Testnet;
        let params = consensus_network(network);
        let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let id = |h: BlockHeight| BlockId {
            height: h.into(),
            hash: vec![],
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (tip, prior, blocks) =
            tokio::time::timeout(std::time::Duration::from_secs(45), async {
                let (mut client, _) =
                    connect_lightwalletd_endpoints("https://testnet.zec.rocks:443", None)
                        .await
                        .unwrap();
                let tip = validated_tip_from_client(&mut client, network)
                    .await
                    .unwrap();
                let prior = client
                    .get_tree_state(id(activation - 2))
                    .await
                    .unwrap()
                    .into_inner()
                    .to_chain_state()
                    .unwrap();
                let mut stream = client
                    .get_block_range(BlockRange {
                        start: Some(id(activation - 1)),
                        end: Some(id(activation + 1)),
                        pool_types: vec![],
                    })
                    .await
                    .unwrap()
                    .into_inner();
                let mut blocks = Vec::new();
                for height in [activation - 1, activation, activation + 1] {
                    let block = stream.message().await.unwrap().unwrap();
                    assert_eq!(block.height(), height);
                    blocks.push(block);
                }
                assert!(stream.message().await.unwrap().is_none());
                (tip, prior, blocks)
            })
            .await
            .expect("Testnet read timed out");
        assert!(BlockHeight::from_u32(tip) > activation);
        let cache = MemoryBlockCache::new();
        cache.insert(blocks).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut db = WalletDb::for_path(
            dir.path().join("test.sqlite"),
            params,
            SystemClock,
            wallet_rng(),
        )
        .unwrap();
        init_wallet_db(&mut db, None).unwrap();
        let birthday = AccountBirthday::from_parts(prior.clone(), None);
        db.create_account(
            "Testnet fixture",
            &secrecy::SecretVec::new(vec![0x46; 64]),
            &birthday,
            None,
        )
        .unwrap();
        db.update_chain_tip(activation + 1).unwrap();
        scan_cached_blocks(&params, &cache, &mut db, activation - 1, &prior, 3).unwrap();
        assert_eq!(
            db.block_fully_scanned().unwrap().unwrap().block_height(),
            activation + 1
        );
        eprintln!(
            "Validated Testnet tip {tip} and scanned through {}",
            activation + 1
        );
    }

    #[test]
    fn account_status_shows_previously_active_for_spent_account() {
        let status = build_account_status(0, 0, 0, 0, true);
        assert!(status.contains("Previously active"));
    }

    #[test]
    fn account_status_shows_no_funds_for_inactive_account() {
        let status = build_account_status(0, 0, 0, 0, false);
        assert!(status.contains("No funds found"));
    }

    #[test]
    fn gap_limit_only_triggers_on_trailing_inactive_accounts() {
        let accounts = vec![
            AccountBalancePreview {
                account_index: 0,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 1,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 1,
                has_activity: true,
                status: "found".to_owned(),
            },
            AccountBalancePreview {
                account_index: 1,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: false,
                status: "empty".to_owned(),
            },
            AccountBalancePreview {
                account_index: 2,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: false,
                status: "empty".to_owned(),
            },
        ];

        assert!(trailing_gap_limit_reached(&accounts, 2));
        assert!(!trailing_gap_limit_reached(&accounts, 3));
    }

    #[test]
    fn gap_limit_does_not_trigger_when_spent_account_in_trailing_window() {
        // Account 1 has zero balance but historical activity (received and spent).
        // The gap limit should NOT trigger because account 1 is still "active".
        let accounts = vec![
            AccountBalancePreview {
                account_index: 0,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 1,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 1,
                has_activity: true,
                status: "found".to_owned(),
            },
            AccountBalancePreview {
                account_index: 1,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: true, // spent account -- still active
                status: "previously active".to_owned(),
            },
            AccountBalancePreview {
                account_index: 2,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: false,
                status: "empty".to_owned(),
            },
        ];

        // With gap_limit=2, the trailing 2 accounts are [1, 2].
        // Account 1 has_activity=true, so the gap limit should NOT fire.
        assert!(!trailing_gap_limit_reached(&accounts, 2));
    }

    #[test]
    fn gap_limit_boundary_with_spent_account_at_edge() {
        // Layout: [active, empty, spent] with gap_limit=2.
        // Trailing window = [empty, spent]. The spent account has activity,
        // so the gap limit should NOT fire.
        let accounts = vec![
            AccountBalancePreview {
                account_index: 0,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 100,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 100,
                has_activity: true,
                status: "found".to_owned(),
            },
            AccountBalancePreview {
                account_index: 1,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: false,
                status: "empty".to_owned(),
            },
            AccountBalancePreview {
                account_index: 2,
                sapling_address: "zs".to_owned(),
                unified_address: "u".to_owned(),
                transparent_receive_address: "t1".to_owned(),
                transparent_change_address: "t2".to_owned(),
                transparent_utxo_count: 0,
                sapling_zatoshis: 0,
                orchard_zatoshis: 0,
                transparent_zatoshis: 0,
                total_zatoshis: 0,
                has_activity: true, // spent account at boundary
                status: "previously active".to_owned(),
            },
        ];

        // Trailing 2 = [empty, spent]. Spent has activity, so gap limit does NOT fire.
        assert!(!trailing_gap_limit_reached(&accounts, 2));
        // But with gap_limit=1, trailing 1 = [spent], which has activity -- still no trigger.
        assert!(!trailing_gap_limit_reached(&accounts, 1));
    }

    fn empty_account(index: u32) -> AccountBalancePreview {
        AccountBalancePreview {
            account_index: index,
            sapling_address: "zs".to_owned(),
            unified_address: "u".to_owned(),
            transparent_receive_address: "t1".to_owned(),
            transparent_change_address: "t2".to_owned(),
            transparent_utxo_count: 0,
            sapling_zatoshis: 0,
            orchard_zatoshis: 0,
            transparent_zatoshis: 0,
            total_zatoshis: 0,
            has_activity: false,
            status: "empty".to_owned(),
        }
    }

    fn active_account(index: u32) -> AccountBalancePreview {
        AccountBalancePreview {
            account_index: index,
            sapling_zatoshis: 1,
            total_zatoshis: 1,
            has_activity: true,
            status: "found".to_owned(),
            ..empty_account(index)
        }
    }

    #[test]
    fn gap_limit_1_triggers_on_single_trailing_empty_account() {
        // [active, empty] with gap_limit=1 → trailing window is [empty] → fires
        let accounts = vec![active_account(0), empty_account(1)];
        assert!(trailing_gap_limit_reached(&accounts, 1));
    }

    #[test]
    fn gap_limit_1_does_not_trigger_on_active_tail() {
        // [empty, active] with gap_limit=1 → trailing window is [active] → no fire
        let accounts = vec![empty_account(0), active_account(1)];
        assert!(!trailing_gap_limit_reached(&accounts, 1));
    }

    #[test]
    fn gap_limit_triggers_only_when_all_trailing_accounts_inactive() {
        // [active, empty, empty] with gap_limit=2 → both trailing are inactive → fires
        let accounts = vec![active_account(0), empty_account(1), empty_account(2)];
        assert!(trailing_gap_limit_reached(&accounts, 2));
        // with gap_limit=1 → only last is empty → also fires
        assert!(trailing_gap_limit_reached(&accounts, 1));
        // with gap_limit=3 → window covers all 3, first has activity → no fire
        assert!(!trailing_gap_limit_reached(&accounts, 3));
    }

    #[test]
    fn gap_limit_larger_than_account_count_never_triggers() {
        let accounts = vec![empty_account(0), empty_account(1)];
        // gap_limit=5 > 2 accounts → window is entire list; but since there are
        // fewer accounts than the gap_limit, scanning has not yet had enough room
        // to confirm absence — should not fire.
        assert!(!trailing_gap_limit_reached(&accounts, 5));
    }

    fn account_with(
        index: u32,
        sapling: u64,
        orchard: u64,
        transparent: u64,
    ) -> AccountBalancePreview {
        AccountBalancePreview {
            account_index: index,
            sapling_zatoshis: sapling,
            orchard_zatoshis: orchard,
            transparent_zatoshis: transparent,
            total_zatoshis: sapling + orchard + transparent,
            has_activity: sapling + orchard + transparent > 0,
            ..empty_account(index)
        }
    }

    #[test]
    fn first_observation_emits_one_discovery_per_funded_pool() {
        let mut log = Vec::new();
        let new_snapshot = vec![account_with(0, 100, 200, 300)];
        append_new_discoveries(&mut log, &new_snapshot, 3_280_500);
        assert_eq!(log.len(), 3);
        let pools: Vec<DiscoveryPool> = log.iter().map(|d| d.pool).collect();
        assert!(pools.contains(&DiscoveryPool::Transparent));
        assert!(pools.contains(&DiscoveryPool::Sapling));
        assert!(pools.contains(&DiscoveryPool::Orchard));
        for d in &log {
            assert_eq!(d.account_index, 0);
            assert_eq!(d.at_block_height, 3_280_500);
            assert!(d.zatoshis > 0);
        }
    }

    #[test]
    fn empty_accounts_emit_no_discoveries() {
        let mut log = Vec::new();
        let snapshot = vec![empty_account(0), empty_account(1)];
        append_new_discoveries(&mut log, &snapshot, 100);
        assert!(log.is_empty());
    }

    #[test]
    fn pq_inputs_warn_without_hiding_supported_balances_or_creating_discoveries() {
        use zcash_protocol::value::Zatoshis;
        let mut mixed = AccountBalance::ZERO;
        mixed
            .with_pq_balance_mut(|pool| {
                pool.add_pending_spendable_value(Zatoshis::const_from_u64(50_000))?;
                pool.add_uneconomic_value(Zatoshis::const_from_u64(10))
            })
            .unwrap();
        mixed
            .with_unshielded_regular_balance_mut(|pool| {
                pool.add_spendable_value(Zatoshis::const_from_u64(20_000))
            })
            .unwrap();
        mixed
            .with_sapling_balance_mut(|pool| {
                pool.add_spendable_value(Zatoshis::const_from_u64(30_000))
            })
            .unwrap();
        let (row, skip) =
            super::account_balance_preview(&derived_account(2), &mixed, 1, true).unwrap();
        assert_eq!(row.total_zatoshis, 50_000);
        assert_eq!(row.transparent_zatoshis, 20_000);
        assert!(row.status.contains("Sapling 30000"));
        assert!(row.status.contains("Excluded 50010 zats"));
        let skip = skip.unwrap();
        assert_eq!((skip.account_index, skip.gross_zatoshis), (2, 50_010));
        assert!(row.status.contains(&skip.reason));

        let mut dust = AccountBalance::ZERO;
        dust.with_pq_balance_mut(|pool| pool.add_uneconomic_value(Zatoshis::const_from_u64(1)))
            .unwrap();
        let (pq_only, skip) =
            super::account_balance_preview(&derived_account(3), &dust, 0, true).unwrap();
        assert_eq!(pq_only.total_zatoshis, 0);
        assert_eq!(skip.unwrap().gross_zatoshis, 1);
        assert!(pq_only.status.contains("post-quantum"));
        assert!(!pq_only.status.contains("all funds spent"));

        let mut other = AccountBalance::ZERO;
        other
            .with_ironwood_balance_mut(|pool| {
                pool.add_spendable_value(Zatoshis::const_from_u64(40_000))
            })
            .unwrap();
        let (supported, skip) =
            super::account_balance_preview(&derived_account(4), &other, 0, true).unwrap();
        assert!(skip.is_none());
        let mut log = Vec::new();
        append_new_discoveries(&mut log, &[row, pq_only, supported], 100);
        assert_eq!(log.len(), 3);
        assert_eq!(log.iter().map(|d| d.zatoshis).sum::<u64>(), 90_000);
        assert!(!log.iter().any(|d| d.account_index == 3));
    }

    #[test]
    fn ironwood_is_included_in_the_orchard_and_ironwood_discovery() {
        use zcash_protocol::value::Zatoshis;

        let mut balance = AccountBalance::ZERO;
        balance
            .with_ironwood_balance_mut(|pool| {
                pool.add_spendable_value(Zatoshis::const_from_u64(12_000))
            })
            .unwrap();

        let mut log = Vec::new();
        let ironwood_only = account_with(0, 0, orchard_and_ironwood_zatoshis(&balance), 0);
        assert_eq!(ironwood_only.orchard_zatoshis, 12_000);
        append_new_discoveries(&mut log, &[ironwood_only], 100);
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].pool, DiscoveryPool::Orchard);
        assert_eq!(log[0].zatoshis, 12_000);

        balance
            .with_orchard_balance_mut(|pool| {
                pool.add_spendable_value(Zatoshis::const_from_u64(13_000))
            })
            .unwrap();
        let both_pools = orchard_and_ironwood_zatoshis(&balance);
        assert_eq!(both_pools, 25_000);
        assert_eq!(both_pools, u64::from(balance.total()));
        append_new_discoveries(&mut log, &[account_with(0, 0, both_pools, 0)], 200);
        assert_eq!(log.len(), 1);
    }

    #[test]
    fn ironwood_note_history_keeps_a_zero_balance_account_active() {
        let conn = note_activity_test_db();
        let account_uuid = uuid::Uuid::from_u128(1);
        let other_uuid = uuid::Uuid::from_u128(2);
        conn.execute(
            "INSERT INTO accounts VALUES (11, ?1), (12, ?2)",
            rusqlite::params![account_uuid.as_bytes(), other_uuid.as_bytes()],
        )
        .unwrap();
        conn.execute("INSERT INTO ironwood_received_notes VALUES (3, 4, 11)", [])
            .unwrap();

        let active =
            account_has_note_activity(&conn, &AccountUuid::from_uuid(account_uuid)).unwrap();
        let inactive =
            account_has_note_activity(&conn, &AccountUuid::from_uuid(other_uuid)).unwrap();
        assert!(active);
        assert!(!inactive);
        assert!(!trailing_gap_limit_reached(
            &[preview(0, active), preview(1, inactive)],
            2
        ));
    }

    #[test]
    fn second_call_with_same_funded_account_does_not_re_emit() {
        // First call discovers sapling. Second call (e.g. another refresh
        // tick) must not re-emit the same (account, pool) discovery.
        let mut log = Vec::new();
        let snapshot = vec![account_with(0, 100, 0, 0)];
        append_new_discoveries(&mut log, &snapshot, 100);
        assert_eq!(log.len(), 1);
        append_new_discoveries(&mut log, &snapshot, 200);
        assert_eq!(log.len(), 1, "duplicate discovery must not be appended");
    }

    #[test]
    fn newly_funded_pool_on_existing_account_emits_one_discovery() {
        // Account 0 already has sapling discovered; second call shows
        // orchard funds appearing on the same account.
        let mut log = Vec::new();
        let first = vec![account_with(0, 100, 0, 0)];
        let second = vec![account_with(0, 100, 50, 0)];
        append_new_discoveries(&mut log, &first, 100);
        append_new_discoveries(&mut log, &second, 200);
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].pool, DiscoveryPool::Orchard);
        assert_eq!(log[1].zatoshis, 50);
    }

    #[test]
    fn balance_dropping_to_zero_does_not_remove_existing_discovery() {
        // First tick discovers Sapling 100; second tick shows it spent.
        // The existing discovery must remain (append-only).
        let mut log = vec![ScanDiscovery {
            account_index: 0,
            pool: DiscoveryPool::Sapling,
            zatoshis: 100,
            at_block_height: 50,
            address: "zs".to_owned(),
        }];
        let next = vec![account_with(0, 0, 0, 0)];
        append_new_discoveries(&mut log, &next, 75);
        assert_eq!(log.len(), 1, "previous discovery must be preserved");
        assert_eq!(log[0].zatoshis, 100, "stored zatoshis must not be mutated");
    }

    #[test]
    fn newly_appearing_account_emits_for_each_funded_pool() {
        // Gap-limit extension can introduce new accounts between calls.
        let mut log = Vec::new();
        let first = vec![account_with(0, 100, 0, 0)];
        let second = vec![account_with(0, 100, 0, 0), account_with(7, 0, 50, 0)];
        append_new_discoveries(&mut log, &first, 100);
        append_new_discoveries(&mut log, &second, 200);
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].account_index, 7);
        assert_eq!(log[1].pool, DiscoveryPool::Orchard);
    }

    #[test]
    fn initialize_accounts_zeroing_does_not_cause_duplicate_emission() {
        // Regression test for the gap-limit-extension bug. The real scan
        // loop calls initialize_accounts() between batches, which zeros
        // the in-memory snapshot. The dedup logic must not re-emit the
        // same (account, pool) just because the snapshot was wiped and
        // refilled.
        //
        // Scenario:
        //   1. Authoritative refresh observes account 0 with 500 sapling.
        //   2. Loop extends gap range; initialize_accounts wipes snapshot
        //      to zeros (this is what previous logic compared against).
        //   3. Next refresh observes account 0 still with 500 sapling
        //      (it didn't disappear from WalletDb).
        // Expected: only one Sapling discovery for account 0 in the log.
        let mut log = Vec::new();
        let funded = vec![account_with(0, 500, 0, 0)];
        append_new_discoveries(&mut log, &funded, 100);
        assert_eq!(log.len(), 1);
        // Step 2: snapshot was zeroed by initialize_accounts. Step 3:
        // refresh sees the same funded account again. Old logic would
        // see prev=0, current=500, and re-emit. New logic dedupes
        // against the existing discovery log.
        append_new_discoveries(&mut log, &funded, 200);
        assert_eq!(
            log.len(),
            1,
            "gap-limit extension must not produce duplicate discoveries"
        );
    }

    #[test]
    fn transparent_quick_probe_followed_by_authoritative_refresh_dedupes() {
        // Regression test for PR #13's invariant. The transparent quick
        // probe pushes ScanDiscovery::Transparent directly. The first
        // authoritative refresh then calls append_new_discoveries with
        // a snapshot that may or may not have transparent_zatoshis set.
        // Either way, the existing discovery in the log must dedupe it.
        let mut log = vec![ScanDiscovery {
            account_index: 0,
            pool: DiscoveryPool::Transparent,
            zatoshis: 500_000,
            at_block_height: 3_280_500,
            address: "t1".to_owned(),
        }];
        // Refresh sees the same balance authoritatively; must not duplicate.
        let snapshot = vec![account_with(0, 0, 0, 500_000)];
        append_new_discoveries(&mut log, &snapshot, 3_281_000);
        assert_eq!(
            log.len(),
            1,
            "authoritative refresh must not re-emit a probe discovery"
        );
    }

    fn derived_account(index: u32) -> DerivedAccount {
        DerivedAccount {
            index,
            sapling_path: String::new(),
            orchard_path: String::new(),
            transparent_receive_path: String::new(),
            transparent_change_path: String::new(),
            sapling_address: "zs".to_owned(),
            unified_address: "u".to_owned(),
            transparent_receive_address: "t1".to_owned(),
            transparent_change_address: "t2".to_owned(),
        }
    }

    #[test]
    fn gap_extension_reinit_preserves_already_refreshed_balances() {
        // Regression for the discovery-banner vs account-table discrepancy.
        // On each gap-extension iteration the scan loop re-derives the full
        // account set and calls initialize_accounts over all of it. Accounts
        // already refreshed in a prior batch (with authoritative balances and
        // a sticky discovery banner) must not be blanked back to zero
        // "Waiting for sync" previews for the entire duration of the next
        // (long) shielded batch — otherwise the table contradicts the banner.
        let refreshed = vec![account_with(0, 12_645_600, 0, 0)];
        let derived = vec![derived_account(0), derived_account(1)];

        let merged = merge_account_previews(refreshed, &derived);

        assert_eq!(merged.len(), 2);
        // Account 0 keeps its authoritative sapling balance and status.
        assert_eq!(merged[0].account_index, 0);
        assert_eq!(merged[0].sapling_zatoshis, 12_645_600);
        assert!(merged[0].has_activity);
        // The genuinely-new account 1 gets a fresh zero preview.
        assert_eq!(merged[1].account_index, 1);
        assert_eq!(merged[1].sapling_zatoshis, 0);
        assert!(merged[1].status.contains("Waiting for"));
    }

    #[test]
    fn merge_account_previews_orders_by_derived_set_not_prior_snapshot() {
        // The returned rows must follow the freshly-derived account order,
        // and a preview whose index is no longer in the derived set is dropped.
        let stale = vec![account_with(5, 1, 0, 0), account_with(0, 2, 0, 0)];
        let derived = vec![derived_account(0), derived_account(1), derived_account(2)];

        let merged = merge_account_previews(stale, &derived);

        let indices: Vec<u32> = merged.iter().map(|a| a.account_index).collect();
        assert_eq!(indices, vec![0, 1, 2]);
        assert_eq!(merged[0].sapling_zatoshis, 2, "account 0 balance preserved");
    }

    /// Cancel-then-resume workspace persistence tests.
    ///
    /// These tests exercise the invariants that:
    ///   1. `import_accounts` leaves a persistent SQLite wallet DB on disk
    ///      (matching what happens when a scan task is `abort()`-ed mid-flight).
    ///   2. A second scan started with the same `RuntimeScanConfig` resolves to
    ///      the same workspace directory and does not duplicate already-imported
    ///      accounts.
    ///   3. `scan_cached_blocks` advances `fully_scanned_height` in the wallet DB,
    ///      that the cursor survives a workspace handle drop + reopen, and that
    ///      `suggest_scan_ranges` on the reopened wallet starts strictly above the
    ///      preserved cursor — i.e. a resume scan skips already-scanned blocks
    ///      instead of restarting from the birthday.
    ///
    /// (3) covers the end-to-end resume contract directly at the
    /// `zcash_client_backend::data_api::chain::scan_cached_blocks` layer rather
    /// than going through `run_wallet_sync_with_retry`, which would require a
    /// mock tonic `CompactTxStreamer` gRPC server. The cursor advancement and
    /// persistence behaviour we want to pin is the same in either case — it
    /// lives in the wallet DB, not the gRPC client — so testing one layer down
    /// gets us the same coverage with no new infrastructure.
    mod cancel_resume {
        use std::sync::Arc;

        use secrecy::{ExposeSecret, SecretString};
        use tokio::sync::Mutex;
        use zcash_client_backend::{
            data_api::{
                chain::{scan_cached_blocks, ChainState},
                wallet::ConfirmationsPolicy,
                Account as _, AccountBirthday, WalletCommitmentTrees, WalletRead, WalletWrite,
            },
            proto::compact_formats::{ChainMetadata, CompactBlock},
        };
        use zcash_client_sqlite::{util::SystemClock, WalletDb};
        use zcash_keys::{address::TransparentReceiver, keys::transparent::AccountPrivKey};
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::consensus::BlockHeight;

        use super::super::{
            import_accounts, import_accounts_scoped, prepare_scan_accounts, register_mixed_keys,
            AccountPreparation, MemoryBlockCache, ScanTaskState, TrackedSpendAuthority,
            TransparentImportMode,
        };
        use crate::{
            derivation::{
                derive_accounts, derive_accounts_from_seed, legacy_transparent_account_key,
                legacy_transparent_account_key_from_seed, mnemonic_seed,
            },
            key_source::SeedKeySource,
            models::{RuntimeScanConfig, ScanHandle, ZeckNetwork},
            workspace::{consensus_network, open_wallet_db, RecoveryWorkspace},
        };

        const TEST_SEED: &str = "abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon abandon art";

        fn test_seed_phrase() -> SecretString {
            SecretString::new(TEST_SEED.to_owned())
        }

        /// A zcashd `wallet.dat` holds flat, individually-stored keys with
        /// no HD seed behind them. The scanner walks HD-derived account
        /// slots, so it has nothing to enumerate for such a source — and
        /// the dangerous outcome is not an error but a *successful* scan
        /// that finds nothing, which a user recovering real funds would
        /// read as "my money is gone".
        ///
        /// Pinned here because the refusal is the only thing standing
        /// between that user and a false negative. It fires before any
        /// network or filesystem work, so this test needs neither.
        #[tokio::test]
        async fn a_seedless_key_source_is_refused_rather_than_scanned_as_empty() {
            use crate::key_source::{ImportedKeySource, KeySource};
            // Genuinely empty: no seed, no keys of any kind. A
            // transparent-only wallet is *not* this case — it has a real
            // recovery route (see the test below), and treating it as a
            // refusal is the bug that dead-ended the GUI.
            let keys = argos_wallet_import::ImportedKeys::default();
            let source = ImportedKeySource::new(keys);
            // Non-vacuous: if this source ever grows a seed, the assertion
            // below would pass for the wrong reason.
            assert!(
                source.wallet_seed().expect("wallet_seed").is_none(),
                "fixture must be genuinely seedless or this test proves nothing"
            );

            let tempdir = tempfile::tempdir().expect("temp dir");
            let mut config = test_config(tempdir.path().to_owned());
            config.key_source = Arc::new(source);

            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let err = super::super::run_recovery_scan_inner(state, config)
                .await
                .expect_err("a key source with nothing in it must not scan successfully");

            let rendered = err.to_string();
            assert!(
                rendered.contains("nothing to scan"),
                "the refusal must say why, got: {rendered}"
            );
        }

        /// A transparent-only wallet must be routed, not refused.
        ///
        /// This is the most common legacy zcashd shape. Core used to refuse
        /// it with a message naming a transparent-only path that only the CLI
        /// implemented, at its own front end — so the GUI handed the same file
        /// here and told the user their recoverable funds were unrecoverable.
        ///
        /// The scan itself needs a node, so what is pinned is the routing
        /// decision: it must not come back as the `InvalidConfig` refusal.
        /// Reaching the network and failing there is a pass — that is past the
        /// point where the old code gave up.
        #[tokio::test]
        async fn a_transparent_only_wallet_is_routed_rather_than_refused() {
            use argos_wallet_import::keys::{Provenance, TransparentKey};
            use secrecy::Secret;

            let mut keys = argos_wallet_import::ImportedKeys::default();
            keys.transparent.push(TransparentKey {
                secret: Secret::new([0x42; 32]),
                provenance: Provenance::Standalone,
                created_at: None,
            });
            assert_eq!(
                crate::key_source::classify_recovery_route(&keys),
                crate::key_source::RecoveryRoute::TransparentOnly,
                "fixture must classify as transparent-only or this test proves nothing"
            );

            let source = crate::key_source::ImportedKeySource::new(keys);
            let tempdir = tempfile::tempdir().expect("temp dir");
            let mut config = test_config(tempdir.path().to_owned());
            config.key_source = Arc::new(source);
            // Unroutable on purpose: the routing decision happens before any
            // connection, so this fails at the network rather than at config.
            config.lightwalletd_url = "https://127.0.0.1:1".to_owned();

            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let data_dir = config.data_dir.clone();
            let result = super::super::run_recovery_scan_inner(state, config).await;

            if let Err(err) = result {
                assert!(
                    !matches!(err, crate::error::ZeckError::InvalidConfig(_)),
                    "a transparent-only wallet must be routed to the transparent path, \
                     not refused as unscannable; got: {err}"
                );
            }

            // And it must leave a session behind. This path used to build the
            // workspace only after the network call succeeded, so a scan that
            // failed at the endpoint vanished entirely — no sidecar, nothing
            // in the resume list, the user with no record that it ran. The
            // endpoint here is unroutable, so this is exactly that case.
            let sidecars: Vec<_> = walkdir(&data_dir)
                .into_iter()
                .filter(|p| p.file_name().is_some_and(|n| n == "session.json"))
                .collect();
            assert!(
                !sidecars.is_empty(),
                "a failed transparent-only scan must still record a session under \
                 {}, or it disappears from the resume list",
                data_dir.display()
            );
        }

        /// Minimal recursive file listing; the workspace path contains
        /// hashes that the test has no business reconstructing.
        fn walkdir(root: &std::path::Path) -> Vec<std::path::PathBuf> {
            let mut out = Vec::new();
            let Ok(entries) = std::fs::read_dir(root) else {
                return out;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    out.extend(walkdir(&path));
                } else {
                    out.push(path);
                }
            }
            out
        }

        fn test_config(data_dir: std::path::PathBuf) -> RuntimeScanConfig {
            RuntimeScanConfig {
                key_source: Arc::new(SeedKeySource::new(test_seed_phrase())),
                birthday: 419_200,
                num_accounts: Some(2),
                gap_limit: 5,
                transparent_scan: None,
                lightwalletd_url: "https://example.invalid:443".to_owned(),
                confirmation_sources: Vec::new(),
                data_dir,
                network: ZeckNetwork::Mainnet,
                label: String::new(),
            }
        }

        fn test_birthday() -> AccountBirthday {
            // Sapling activation is at 419200; the prior chain state is block 419199.
            // ChainState::empty sets empty commitment trees — valid for a scan
            // that doesn't need real note data (account-import idempotency tests).
            AccountBirthday::from_parts(
                ChainState::empty(BlockHeight::from_u32(419_199), BlockHash([0u8; 32])),
                None,
            )
        }

        /// A chain double for the standalone leg: hands out an empty-tree
        /// birthday at whatever height is asked, and records what the leg
        /// asked for and synced from. No network.
        #[derive(Default)]
        struct RecordingChain {
            birthdays_at: Vec<u32>,
            synced_from: Vec<u32>,
        }

        impl super::super::StandaloneChain for RecordingChain {
            async fn birthday_at(
                &mut self,
                height: u32,
            ) -> crate::error::ZeckResult<AccountBirthday> {
                self.birthdays_at.push(height);
                Ok(AccountBirthday::from_parts(
                    ChainState::empty(BlockHeight::from_u32(height - 1), BlockHash([0u8; 32])),
                    None,
                ))
            }

            async fn sync_from(&mut self, start: u32) -> crate::error::ZeckResult<()> {
                self.synced_from.push(start);
                Ok(())
            }
        }

        fn standalone_sapling(seed: u8) -> argos_wallet_import::SaplingKey {
            argos_wallet_import::SaplingKey {
                extsk: secrecy::Secret::new(
                    sapling_crypto::zip32::ExtendedSpendingKey::master(&[seed; 32])
                        .expect("valid fixture Sapling key")
                        .to_bytes()
                        .to_vec(),
                ),
                provenance: argos_wallet_import::Provenance::Standalone,
                created_at: None,
            }
        }

        /// A ZecWallet Lite shape: the seed plus one imported Sapling key,
        /// with the wallet-tail birthday the file recorded.
        fn mixed_keys(birthday_height: Option<u32>) -> argos_wallet_import::ImportedKeys {
            argos_wallet_import::ImportedKeys {
                mnemonic: Some(test_seed_phrase()),
                sapling: vec![standalone_sapling(0x61)],
                birthday_height,
                ..Default::default()
            }
        }

        /// Review finding 3 on #275: the Combined branch of
        /// `run_recovery_scan_inner` must register the standalone keys and
        /// sync them. Driven through the leg the scan itself runs, with the
        /// chain replaced by a recorder.
        #[tokio::test]
        async fn a_combined_scan_registers_and_syncs_its_standalone_keys() {
            use crate::key_source::ImportedKeySource;
            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.birthday = 1_000_000;
            config.key_source = Arc::new(ImportedKeySource::new(mixed_keys(Some(600_000))));
            let seed = config.key_source.wallet_seed().unwrap().unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize_from_source(config.network, config.key_source.as_ref())
                .unwrap();
            let hd = derive_accounts_from_seed(&seed, config.network, 1).unwrap();
            let t_account =
                legacy_transparent_account_key_from_seed(config.network, &seed).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts(
                &workspace,
                config.network,
                &seed,
                &test_birthday(),
                &t_account,
                &hd,
                &state,
            )
            .await
            .unwrap();

            let mut chain = RecordingChain::default();
            let ran = super::super::run_standalone_leg(
                super::super::StandaloneLeg {
                    state: &state,
                    workspace: &workspace,
                    config: &config,
                    seed: &seed,
                    hd_birthday: &test_birthday(),
                    hd_start: 1_000_000,
                    sapling_floor: 419_201,
                    hd_accounts: 1,
                },
                &mut chain,
            )
            .await
            .unwrap();

            assert!(ran, "a Combined source has a standalone leg");
            let guard = state.lock().await;
            assert_eq!(guard.standalone_sapling_indices, vec![0]);
            let imported: Vec<_> = guard
                .tracked_accounts
                .iter()
                .filter(|row| {
                    matches!(
                        row.spend_authority,
                        TrackedSpendAuthority::ImportedSapling { .. }
                    )
                })
                .collect();
            assert_eq!(imported.len(), 1, "the standalone key is tracked");
            assert_eq!(chain.synced_from, vec![600_000], "and synced, once");

            // Review finding 1: registered from the file's birthday, below
            // the seed's, not from the HD birthday.
            assert_eq!(chain.birthdays_at, vec![600_000]);
            let db = open_wallet_db(
                workspace.wallet_db_path(),
                consensus_network(config.network),
            )
            .unwrap();
            assert_eq!(
                db.get_account_birthday(imported[0].wallet_account_id)
                    .unwrap(),
                BlockHeight::from_u32(600_000)
            );
        }

        /// Round-2 item A on #275: the scan's tail reaches the standalone
        /// leg for a Combined source before it reports Complete. Driven
        /// through `finish_seeded_scan`, the function
        /// `run_recovery_scan_inner` calls once the HD gap is resolved.
        #[tokio::test]
        async fn a_combined_scan_syncs_its_standalone_keys_before_completing() {
            use crate::key_source::ImportedKeySource;
            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.birthday = 1_000_000;
            config.key_source = Arc::new(ImportedKeySource::new(mixed_keys(Some(600_000))));
            let seed = config.key_source.wallet_seed().unwrap().unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize_from_source(config.network, config.key_source.as_ref())
                .unwrap();
            let hd = derive_accounts_from_seed(&seed, config.network, 1).unwrap();
            let t_account =
                legacy_transparent_account_key_from_seed(config.network, &seed).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts(
                &workspace,
                config.network,
                &seed,
                &test_birthday(),
                &t_account,
                &hd,
                &state,
            )
            .await
            .unwrap();
            state.lock().await.workspace = Some(workspace.clone());

            let mut chain = RecordingChain::default();
            super::super::finish_seeded_scan(
                super::super::StandaloneLeg {
                    state: &state,
                    workspace: &workspace,
                    config: &config,
                    seed: &seed,
                    hd_birthday: &test_birthday(),
                    hd_start: 1_000_000,
                    sapling_floor: 419_201,
                    hd_accounts: 1,
                },
                &mut chain,
            )
            .await
            .unwrap();

            assert_eq!(chain.synced_from, vec![600_000], "the standalone leg ran");
            let guard = state.lock().await;
            assert_eq!(guard.standalone_sapling_indices, vec![0]);
            assert!(matches!(guard.progress.phase, crate::ScanPhase::Complete));
        }

        #[tokio::test]
        async fn an_hd_only_source_has_no_standalone_leg() {
            let tempdir = tempfile::tempdir().unwrap();
            let config = test_config(tempdir.path().to_owned());
            let seed = config.key_source.wallet_seed().unwrap().unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let mut chain = RecordingChain::default();
            let ran = super::super::run_standalone_leg(
                super::super::StandaloneLeg {
                    state: &state,
                    workspace: &workspace,
                    config: &config,
                    seed: &seed,
                    hd_birthday: &test_birthday(),
                    hd_start: 1_000_000,
                    sapling_floor: 419_201,
                    hd_accounts: 2,
                },
                &mut chain,
            )
            .await
            .unwrap();
            assert!(!ran);
            assert!(chain.synced_from.is_empty() && chain.birthdays_at.is_empty());
        }

        #[test]
        fn standalone_keys_start_from_the_earlier_of_the_file_and_seed_birthdays() {
            use super::super::standalone_scan_start;
            let floor = 419_201;
            // The file's birthday below the seed's wins.
            assert_eq!(
                standalone_scan_start(&mixed_keys(Some(600_000)), 1_000_000, floor),
                600_000
            );
            // A file birthday above the seed's never raises the start.
            assert_eq!(
                standalone_scan_start(&mixed_keys(Some(1_200_000)), 1_000_000, floor),
                1_000_000
            );
            // Below Sapling activation is clamped to it (writers store 1).
            assert_eq!(
                standalone_scan_start(&mixed_keys(Some(1)), 1_000_000, floor),
                floor
            );
            // No birthday: the key is undated and scanned from activation.
            assert_eq!(
                standalone_scan_start(&mixed_keys(None), 1_000_000, floor),
                floor
            );
            // Standalone transparent keys only: GetAddressUtxos finds them at
            // any height, so the seed's start stands.
            let mut transparent_only = mixed_keys(None);
            transparent_only.sapling.clear();
            assert_eq!(
                standalone_scan_start(&transparent_only, 1_000_000, floor),
                1_000_000
            );
        }

        /// Review finding 8 on #275: ZecWallet Lite derives an account per
        /// address, so an HD key the file records at index 12 must be inside
        /// the scanned range even with a gap limit of 5.
        #[test]
        fn the_scan_covers_the_highest_hd_index_the_file_records() {
            use super::super::hd_scan_bounds;
            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.num_accounts = None;
            config.gap_limit = 5;
            let mut keys = mixed_keys(None);
            assert_eq!(hd_scan_bounds(&config, Some(&keys)).unwrap(), (500, 5));
            keys.highest_hd_index = Some(12);
            assert_eq!(hd_scan_bounds(&config, Some(&keys)).unwrap(), (500, 13));
            // An explicit account count is widened, never narrowed.
            config.num_accounts = Some(3);
            assert_eq!(hd_scan_bounds(&config, Some(&keys)).unwrap(), (13, 13));
            config.num_accounts = Some(20);
            assert_eq!(hd_scan_bounds(&config, Some(&keys)).unwrap(), (20, 20));
            // A hostile index cannot push past the scan's own ceiling.
            config.num_accounts = None;
            keys.highest_hd_index = Some(u32::MAX);
            assert_eq!(hd_scan_bounds(&config, Some(&keys)).unwrap(), (500, 500));
            assert_eq!(hd_scan_bounds(&config, None).unwrap(), (500, 5));
        }

        #[tokio::test]
        async fn mixed_writer_standalone_tkey_is_registered_with_hd_account() {
            use crate::key_source::ImportedKeySource;
            let mut bytes =
                include_bytes!("../../argos-wallet-import/tests/fixtures/zwl-mainnet-empty.dat")
                    .to_vec();
            assert_eq!(&bytes[102..106], &0u32.to_le_bytes());
            bytes[102..106].copy_from_slice(&1u32.to_le_bytes());
            // Replace the writer's HD secret/address pair with a distinct
            // public no-funds standalone key, retaining writer field layout.
            let secret = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
            let pubkey = secp256k1::PublicKey::from_secret_key(&secret);
            let address = crate::imported::encode_transparent_address(
                &zcash_transparent::address::TransparentAddress::from_pubkey(&pubkey),
                ZeckNetwork::Mainnet,
            );
            assert_eq!(address.len(), 35);
            bytes[108..140].copy_from_slice(&[0x42; 32]);
            bytes[148..183].copy_from_slice(address.as_bytes());
            let keys = argos_wallet_import::zwl::import_zwl(&bytes, None).unwrap();
            assert_eq!(keys.transparent.len(), 1);
            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.key_source = Arc::new(ImportedKeySource::new(keys));
            let seed = config.key_source.wallet_seed().unwrap().unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize_from_source(config.network, config.key_source.as_ref())
                .unwrap();
            let hd = derive_accounts_from_seed(&seed, config.network, 1).unwrap();
            let t_account =
                legacy_transparent_account_key_from_seed(config.network, &seed).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts(
                &workspace,
                config.network,
                &seed,
                &test_birthday(),
                &t_account,
                &hd,
                &state,
            )
            .await
            .unwrap();
            register_mixed_keys(
                &state,
                &workspace,
                config.key_source.imported_keys().unwrap(),
                &seed,
                &test_birthday(),
                config.network,
                1,
            )
            .await
            .unwrap();
            let guard = state.lock().await;
            assert_eq!(guard.standalone_transparent_indices, vec![0]);
            assert_eq!(guard.tracked_accounts.len(), 1);
            assert_eq!(
                guard.tracked_accounts[0]
                    .standalone_transparent_receivers
                    .len(),
                1
            );
            let db = open_wallet_db(
                workspace.wallet_db_path(),
                consensus_network(config.network),
            )
            .unwrap();
            let registered = db
                .get_transparent_receivers(guard.tracked_accounts[0].wallet_account_id, true, true)
                .unwrap();
            let address = guard.tracked_accounts[0].standalone_transparent_receivers[0];
            assert!(registered.contains_key(&TransparentReceiver::Legacy(address)));
            let account_id = guard.tracked_accounts[0].wallet_account_id;
            drop(guard);
            drop(db);

            use zcash_client_backend::wallet::WalletTransparentOutput;
            use zcash_protocol::value::Zatoshis;
            use zcash_transparent::bundle::{OutPoint, TxOut};
            let mut db = open_wallet_db(
                workspace.wallet_db_path(),
                consensus_network(config.network),
            )
            .unwrap();
            let utxo = WalletTransparentOutput::from_parts(
                OutPoint::new([0x55; 32], 0),
                TxOut::new(Zatoshis::const_from_u64(42_000), address.script().into()),
                Some(BlockHeight::from_u32(419_200)),
                Some(account_id),
                None,
                None,
            )
            .unwrap();
            db.put_sapling_subtree_roots(0, &[]).unwrap();
            db.put_orchard_subtree_roots(0, &[]).unwrap();
            db.update_chain_tip(BlockHeight::from_u32(419_200)).unwrap();
            let cache = MemoryBlockCache::new();
            let block = empty_compact_block(419_200, [0u8; 32], 0, 0);
            <MemoryBlockCache as super::super::BlockCache>::insert(&cache, vec![block])
                .await
                .unwrap();
            scan_cached_blocks(
                &consensus_network(config.network),
                &cache,
                &mut db,
                BlockHeight::from_u32(419_200),
                &ChainState::empty(BlockHeight::from_u32(419_199), BlockHash([0u8; 32])),
                1,
            )
            .unwrap();
            db.put_received_transparent_utxo(&utxo).unwrap();
            drop(db);
            super::super::refresh_scan_progress(&state, &workspace, config.network, 419_200)
                .await
                .unwrap();
            let guard = state.lock().await;
            assert_eq!(
                guard
                    .standalone_transparent_balances
                    .get(&0)
                    .unwrap()
                    .zatoshis,
                42_000
            );
            assert_eq!(guard.progress.accounts[0].transparent_zatoshis, 42_000);
            assert_eq!(guard.progress.accounts[0].total_zatoshis, 42_000);
            drop(guard);

            // A resumed range scan must not mistake the imported receiver
            // already stored in the DB for an HD-derived receiver.
            let resumed = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let range = crate::models::TransparentScanConfig {
                index_start: 0,
                index_count: 1,
                include_change: true,
            };
            import_accounts_scoped(
                &workspace,
                config.network,
                &seed,
                &test_birthday(),
                TransparentImportMode::Range {
                    account: &t_account,
                    config: &range,
                },
                &hd,
                &resumed,
            )
            .await
            .unwrap();
            assert!(!resumed.lock().await.tracked_accounts[0]
                .transparent_receivers
                .contains(&address));
            register_mixed_keys(
                &resumed,
                &workspace,
                config.key_source.imported_keys().unwrap(),
                &seed,
                &test_birthday(),
                config.network,
                1,
            )
            .await
            .unwrap();
            super::super::refresh_scan_progress(&resumed, &workspace, config.network, 419_200)
                .await
                .unwrap();
            let resumed_guard = resumed.lock().await;
            assert_eq!(resumed_guard.standalone_transparent_indices, vec![0]);
            assert_eq!(
                resumed_guard
                    .standalone_transparent_balances
                    .get(&0)
                    .unwrap()
                    .zatoshis,
                42_000
            );
            assert_eq!(resumed_guard.progress.accounts[0].total_zatoshis, 42_000);
            drop(resumed_guard);

            let standard_resume = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts_scoped(
                &workspace,
                config.network,
                &seed,
                &test_birthday(),
                TransparentImportMode::Standard,
                &hd,
                &standard_resume,
            )
            .await
            .unwrap();
            assert!(!standard_resume.lock().await.tracked_accounts[0]
                .transparent_receivers
                .contains(&address));
            register_mixed_keys(
                &standard_resume,
                &workspace,
                config.key_source.imported_keys().unwrap(),
                &seed,
                &test_birthday(),
                config.network,
                1,
            )
            .await
            .unwrap();
            super::super::refresh_scan_progress(
                &standard_resume,
                &workspace,
                config.network,
                419_200,
            )
            .await
            .unwrap();
            let standard_guard = standard_resume.lock().await;
            assert_eq!(standard_guard.standalone_transparent_indices, vec![0]);
            assert_eq!(standard_guard.progress.accounts[0].total_zatoshis, 42_000);
        }

        #[tokio::test]
        async fn mixed_sapling_identity_overlaps_are_registered_once() {
            use crate::key_source::ImportedKeySource;
            use argos_wallet_import::{ImportedKeys, Provenance, SaplingKey};
            use secrecy::Secret;
            use zcash_keys::keys::sapling;
            use zip32::AccountId;

            let mut keys = ImportedKeys {
                mnemonic: Some(test_seed_phrase()),
                ..Default::default()
            };
            let seed = mnemonic_seed(&test_seed_phrase()).unwrap();
            let hd_key = sapling::spending_key(
                seed.expose_secret(),
                ZeckNetwork::Mainnet.coin_type(),
                AccountId::try_from(0).unwrap(),
            )
            .expect("valid fixture Sapling key");
            let separate = sapling_crypto::zip32::ExtendedSpendingKey::master(&[0x71; 32])
                .expect("valid fixture Sapling key");
            for bytes in [
                hd_key.to_bytes().to_vec(),
                hd_key.to_bytes().to_vec(),
                separate.to_bytes().to_vec(),
                separate.to_bytes().to_vec(),
            ] {
                keys.sapling.push(SaplingKey {
                    extsk: Secret::new(bytes),
                    provenance: Provenance::Standalone,
                    created_at: None,
                });
            }
            let dir = tempfile::tempdir().unwrap();
            let mut config = test_config(dir.path().to_owned());
            config.key_source = Arc::new(ImportedKeySource::new(keys));
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize_from_source(config.network, config.key_source.as_ref())
                .unwrap();
            let hd = derive_accounts_from_seed(seed.expose_secret(), config.network, 1).unwrap();
            let t_account =
                legacy_transparent_account_key_from_seed(config.network, seed.expose_secret())
                    .unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts(
                &workspace,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                &t_account,
                &hd,
                &state,
            )
            .await
            .unwrap();
            register_mixed_keys(
                &state,
                &workspace,
                config.key_source.imported_keys().unwrap(),
                seed.expose_secret(),
                &test_birthday(),
                config.network,
                1,
            )
            .await
            .unwrap();
            let guard = state.lock().await;
            assert_eq!(guard.standalone_sapling_indices, vec![2]);
            assert_eq!(guard.tracked_accounts.len(), 2);
            assert_eq!(guard.tracked_accounts[1].derived.index, 1);
            assert_ne!(
                guard.tracked_accounts[0].wallet_account_id,
                guard.tracked_accounts[1].wallet_account_id
            );
        }

        #[tokio::test]
        async fn wallet_db_persists_after_workspace_handle_is_dropped() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let workspace = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            workspace
                .initialize(config.network, seed.expose_secret())
                .expect("workspace.initialize");
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network)
                    .expect("transparent account key");
            let accounts =
                derive_accounts(&test_seed_phrase(), config.network, 2).expect("accounts");
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));

            import_accounts(
                &workspace,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                &transparent_account,
                &accounts,
                &state,
            )
            .await
            .expect("import_accounts should succeed");

            let db_path = workspace.wallet_db_path().to_owned();
            // Simulated abort: drop all in-memory state.
            drop(workspace);
            drop(state);

            assert!(
                db_path.exists(),
                "wallet DB must persist on disk after the workspace handle is dropped (resume contract)"
            );
        }

        #[tokio::test]
        async fn exact_match_imports_the_actual_high_index_account_only() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let workspace = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            workspace
                .initialize(config.network, seed.expose_secret())
                .unwrap();
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network).unwrap();
            let account = crate::derivation::derive_exact_account_from_seed(
                seed.expose_secret(),
                config.network,
                511,
            )
            .unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts_scoped(
                &workspace,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                TransparentImportMode::Standard,
                std::slice::from_ref(&account),
                &state,
            )
            .await
            .unwrap();

            let db = crate::workspace::open_wallet_db(
                workspace.wallet_db_path(),
                consensus_network(config.network),
            )
            .unwrap();
            let fingerprint =
                zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).unwrap();
            let exact = zcash_client_backend::data_api::Zip32Derivation::new(
                fingerprint,
                zip32::AccountId::try_from(511).unwrap(),
            );
            let zero = zcash_client_backend::data_api::Zip32Derivation::new(
                fingerprint,
                zip32::AccountId::ZERO,
            );
            let imported = db
                .get_derived_account(&exact)
                .unwrap()
                .expect("account 511");
            assert!(db.get_derived_account(&zero).unwrap().is_none());
            let legacy_pubkey = crate::derivation::legacy_transparent_pubkey(
                &transparent_account,
                crate::models::AddressScope::External,
                511,
            )
            .unwrap();
            let legacy_address =
                zcash_transparent::address::TransparentAddress::from_pubkey(&legacy_pubkey);
            let receivers = db
                .get_transparent_receivers(imported.id(), true, true)
                .unwrap();
            assert!(!receivers.contains_key(&TransparentReceiver::Legacy(legacy_address)));
            assert_eq!(state.lock().await.tracked_accounts.len(), 1);
            assert_eq!(state.lock().await.tracked_accounts[0].derived.index, 511);
        }

        #[tokio::test]
        async fn transparent_range_registers_high_receive_and_change_indices() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let workspace = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            workspace
                .initialize(config.network, seed.expose_secret())
                .unwrap();
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network).unwrap();
            let account = crate::derivation::derive_exact_account_from_seed(
                seed.expose_secret(),
                config.network,
                0,
            )
            .unwrap();
            let range = crate::models::TransparentScanConfig {
                index_start: 997,
                index_count: 1,
                include_change: true,
            };
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts_scoped(
                &workspace,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                TransparentImportMode::Range {
                    account: &transparent_account,
                    config: &range,
                },
                std::slice::from_ref(&account),
                &state,
            )
            .await
            .unwrap();

            let guard = state.lock().await;
            let tracked = guard
                .tracked_accounts
                .first()
                .expect("account zero tracked");
            assert_eq!(tracked.transparent_key_coordinates.len(), 2);
            for scope in [
                crate::models::AddressScope::External,
                crate::models::AddressScope::Internal,
            ] {
                let expected = crate::derivation::transparent_address_from_seed(
                    config.network,
                    seed.expose_secret(),
                    0,
                    scope,
                    997,
                )
                .unwrap();
                assert!(tracked.transparent_receivers.contains(&expected));
                assert!(tracked.transparent_key_coordinates.iter().any(|key| {
                    key.address == expected && key.scope == scope && key.index == 997
                }));
            }
        }

        #[tokio::test]
        async fn default_transparent_range_is_complete_idempotent_and_account_zero_only() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let workspace = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            workspace
                .initialize(config.network, seed.expose_secret())
                .unwrap();
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network).unwrap();
            let accounts = (0..2)
                .map(|index| {
                    crate::derivation::derive_exact_account_from_seed(
                        seed.expose_secret(),
                        config.network,
                        index,
                    )
                })
                .collect::<crate::error::ZeckResult<Vec<_>>>()
                .unwrap();
            let range = crate::models::TransparentScanConfig::default();

            for _ in 0..2 {
                let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
                import_accounts_scoped(
                    &workspace,
                    config.network,
                    seed.expose_secret(),
                    &test_birthday(),
                    TransparentImportMode::Range {
                        account: &transparent_account,
                        config: &range,
                    },
                    &accounts,
                    &state,
                )
                .await
                .unwrap();
                let guard = state.lock().await;
                assert_eq!(guard.tracked_accounts.len(), 2);
                assert_eq!(
                    guard.tracked_accounts[0].transparent_key_coordinates.len(),
                    1000
                );
                assert!(guard.tracked_accounts[0]
                    .transparent_key_coordinates
                    .iter()
                    .any(|key| {
                        key.scope == crate::models::AddressScope::External && key.index == 997
                    }));
                assert!(guard.tracked_accounts[1]
                    .transparent_key_coordinates
                    .is_empty());
                let account_zero_id = guard.tracked_accounts[0].wallet_account_id;
                let legacy_slot_one = crate::derivation::transparent_address_from_seed(
                    config.network,
                    seed.expose_secret(),
                    0,
                    crate::models::AddressScope::External,
                    1,
                )
                .unwrap();
                assert!(!guard.tracked_accounts[1]
                    .transparent_receivers
                    .contains(&legacy_slot_one));
                drop(guard);
                let expected_997 = crate::derivation::transparent_address_from_seed(
                    config.network,
                    seed.expose_secret(),
                    0,
                    crate::models::AddressScope::External,
                    997,
                )
                .unwrap();
                let db = crate::workspace::open_wallet_db(
                    workspace.wallet_db_path(),
                    consensus_network(config.network),
                )
                .unwrap();
                assert!(db
                    .get_transparent_receivers(account_zero_id, true, true)
                    .unwrap()
                    .contains_key(&TransparentReceiver::Legacy(expected_997)));
            }
        }

        #[tokio::test]
        async fn transparent_range_registration_observes_mid_loop_cancellation() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let workspace = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            workspace
                .initialize(config.network, seed.expose_secret())
                .unwrap();
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network).unwrap();
            let account = crate::derivation::derive_exact_account_from_seed(
                seed.expose_secret(),
                config.network,
                0,
            )
            .unwrap();
            let range = crate::models::TransparentScanConfig::default();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let cancelled = state.lock().await.cancelled.clone();
            let birthday = test_birthday();
            let import = import_accounts_scoped(
                &workspace,
                config.network,
                seed.expose_secret(),
                &birthday,
                TransparentImportMode::Range {
                    account: &transparent_account,
                    config: &range,
                },
                std::slice::from_ref(&account),
                &state,
            );
            let cancel = async move {
                tokio::task::yield_now().await;
                cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
            };
            let (result, ()) = tokio::join!(import, cancel);
            assert!(matches!(result, Err(crate::error::ZeckError::Cancelled)));
            assert!(state.lock().await.tracked_accounts.is_empty());
            // A fresh run must safely finish a partially registered range.
            let resumed_state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            import_accounts_scoped(
                &workspace,
                config.network,
                seed.expose_secret(),
                &birthday,
                TransparentImportMode::Range {
                    account: &transparent_account,
                    config: &range,
                },
                std::slice::from_ref(&account),
                &resumed_state,
            )
            .await
            .unwrap();
            assert_eq!(
                resumed_state.lock().await.tracked_accounts[0]
                    .transparent_key_coordinates
                    .len(),
                1000
            );
        }

        #[tokio::test]
        async fn resume_reuses_same_workspace_and_does_not_duplicate_accounts() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network)
                    .expect("transparent account key");
            let accounts =
                derive_accounts(&test_seed_phrase(), config.network, 2).expect("accounts");
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));

            // ── First scan pass: import 2 accounts then simulate abort ──────────
            let workspace1 = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            workspace1
                .initialize(config.network, seed.expose_secret())
                .expect("workspace.initialize");
            import_accounts(
                &workspace1,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                &transparent_account,
                &accounts,
                &state,
            )
            .await
            .expect("first import_accounts should succeed");

            let root1 = workspace1.root().to_owned();
            let db_path = workspace1.wallet_db_path().to_owned();
            drop(workspace1);

            // ── Resume: same config must resolve to the same workspace ───────────
            let workspace2 = RecoveryWorkspace::from_runtime(&config).expect("workspace (resume)");
            assert_eq!(
                workspace2.root(),
                root1,
                "resume must reuse the same workspace directory"
            );
            workspace2
                .initialize(config.network, seed.expose_secret())
                .expect("workspace2.initialize");

            // Re-importing the same accounts must be idempotent.
            import_accounts(
                &workspace2,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                &transparent_account,
                &accounts,
                &state,
            )
            .await
            .expect("resume import_accounts should succeed");

            // Open the DB and verify account count is still 2, not 4.
            let wallet_db = WalletDb::for_path(
                db_path,
                consensus_network(config.network),
                SystemClock,
                crate::workspace::wallet_rng(),
            )
            .expect("WalletDb::for_path should succeed");

            let account_ids = wallet_db
                .get_account_ids()
                .expect("get_account_ids should succeed");
            assert_eq!(
                account_ids.len(),
                2,
                "re-importing the same 2 accounts must yield exactly 2 in the DB (not 4)"
            );
        }

        /// Builds an empty (no transactions) `CompactBlock` at the given height
        /// with the given prev-block hash. Tree sizes are unchanged from the
        /// previous block — appropriate for a block with no shielded outputs.
        fn empty_compact_block(
            height: u64,
            prev_hash: [u8; 32],
            sapling_tree_size: u32,
            orchard_tree_size: u32,
        ) -> CompactBlock {
            // Hash needs to be unique within a chain but is not validated for
            // PoW or merkle-root correctness by the scanner. A simple
            // height-derived hash is enough to keep the chain linkage
            // unambiguous for tests with a single-block chain.
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&height.to_le_bytes());
            CompactBlock {
                height,
                hash: hash.to_vec(),
                prev_hash: prev_hash.to_vec(),
                time: 0,
                header: vec![],
                vtx: vec![],
                chain_metadata: Some(ChainMetadata {
                    sapling_commitment_tree_size: sapling_tree_size,
                    orchard_commitment_tree_size: orchard_tree_size,
                    // These fixtures model blocks below Ironwood activation, so the
                    // Ironwood tree has not started growing yet.
                    ironwood_commitment_tree_size: 0,
                }),
            }
        }

        /// End-to-end resume contract test:
        ///   1. Import accounts into a fresh workspace.
        ///   2. Prime the wallet's view of subtree roots + chain tip, then call
        ///      `scan_cached_blocks` on a single empty block at birthday+1.
        ///   3. Verify `fully_scanned_height` advanced to the scanned height.
        ///   4. Drop all in-memory state (simulated cancel/abort).
        ///   5. Re-open the workspace with the same config and re-open the DB.
        ///   6. Verify the persisted `fully_scanned_height` matches step 3.
        ///   7. Bump the chain tip and check `suggest_scan_ranges` only returns
        ///      ranges starting strictly above the previous cursor — i.e. a
        ///      resume scan would skip the already-scanned block instead of
        ///      restarting from the birthday.
        #[tokio::test]
        async fn scan_advances_cursor_and_resume_skips_already_scanned_blocks() {
            let tempdir = tempfile::tempdir().expect("temp dir");
            let config = test_config(tempdir.path().to_owned());
            let seed = mnemonic_seed(&test_seed_phrase()).expect("seed");
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network)
                    .expect("transparent account key");
            let accounts =
                derive_accounts(&test_seed_phrase(), config.network, 1).expect("accounts");
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));

            let network = consensus_network(config.network);
            // Birthday is 419_200 (Sapling activation). The block prior is
            // 419_199 with empty Sapling/Orchard frontiers.
            let birthday_height: u32 = 419_200;
            let scan_height = BlockHeight::from_u32(birthday_height);
            let chain_state_before_scan = ChainState::empty(
                BlockHeight::from_u32(birthday_height - 1),
                BlockHash([0u8; 32]),
            );

            // ─── Initial scan: import + scan one empty block ─────────────────
            let workspace1 = RecoveryWorkspace::from_runtime(&config).expect("workspace");
            workspace1
                .initialize(config.network, seed.expose_secret())
                .expect("workspace.initialize");
            import_accounts(
                &workspace1,
                config.network,
                seed.expose_secret(),
                &test_birthday(),
                &transparent_account,
                &accounts,
                &state,
            )
            .await
            .expect("import_accounts should succeed");

            let wallet_db_path = workspace1.wallet_db_path().to_owned();

            {
                let cache = MemoryBlockCache::new();
                let mut wallet_db = WalletDb::for_path(
                    &wallet_db_path,
                    network,
                    SystemClock,
                    crate::workspace::wallet_rng(),
                )
                .expect("wallet_db");

                // Prime the wallet's commitment-tree state and chain tip — the
                // same calls that `zcash_client_backend::sync` issues before
                // its first `scan_cached_blocks` invocation.
                wallet_db
                    .put_sapling_subtree_roots(0, &[])
                    .expect("put_sapling_subtree_roots");
                wallet_db
                    .put_orchard_subtree_roots(0, &[])
                    .expect("put_orchard_subtree_roots");
                wallet_db
                    .update_chain_tip(scan_height)
                    .expect("update_chain_tip");

                let block = empty_compact_block(scan_height.into(), [0u8; 32], 0, 0);
                <MemoryBlockCache as super::super::BlockCache>::insert(&cache, vec![block])
                    .await
                    .expect("cache insert");

                scan_cached_blocks(
                    &network,
                    &cache,
                    &mut wallet_db,
                    scan_height,
                    &chain_state_before_scan,
                    1,
                )
                .expect("scan_cached_blocks");

                let summary = wallet_db
                    .get_wallet_summary(ConfirmationsPolicy::MIN)
                    .expect("get_wallet_summary")
                    .expect("wallet summary present after scan");
                assert_eq!(
                    summary.fully_scanned_height(),
                    scan_height,
                    "fully_scanned_height must advance to the scanned block"
                );
            }
            // Simulated cancel: every in-memory handle dropped.
            drop(workspace1);

            // ─── Resume: same config must reuse the on-disk wallet DB ────────
            let workspace2 = RecoveryWorkspace::from_runtime(&config).expect("workspace (resume)");
            workspace2
                .initialize(config.network, seed.expose_secret())
                .expect("workspace2.initialize");
            assert_eq!(
                workspace2.wallet_db_path(),
                wallet_db_path,
                "resume must resolve to the same wallet DB path"
            );

            let mut wallet_db = WalletDb::for_path(
                workspace2.wallet_db_path(),
                network,
                SystemClock,
                crate::workspace::wallet_rng(),
            )
            .expect("wallet_db reopen");

            let summary = wallet_db
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .expect("get_wallet_summary on reopen")
                .expect("wallet summary present after reopen");
            assert_eq!(
                summary.fully_scanned_height(),
                scan_height,
                "fully_scanned_height must be preserved across cancel/resume"
            );

            // Advance the wallet's view of the chain tip to mimic discovering
            // new blocks during the resume. The next suggested scan range must
            // start strictly above the preserved cursor, proving a resume
            // would not re-scan the already-scanned block.
            let resumed_tip = BlockHeight::from_u32(birthday_height + 100);
            wallet_db
                .update_chain_tip(resumed_tip)
                .expect("update_chain_tip on resume");

            let ranges = wallet_db
                .suggest_scan_ranges()
                .expect("suggest_scan_ranges on resume");
            assert!(
                !ranges.is_empty(),
                "with a chain tip above the cursor, resume should suggest at least one scan range"
            );
            for range in &ranges {
                let start = u32::from(range.block_range().start);
                assert!(
                    start > u32::from(scan_height),
                    "resume scan range must start above the preserved fully_scanned_height \
                     ({}); got {} for range {:?}",
                    u32::from(scan_height),
                    start,
                    range,
                );
            }
        }

        fn fake_hash(height: u32) -> [u8; 32] {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&u64::from(height).to_le_bytes());
            hash[31] = 0x5a;
            hash
        }

        fn field_bytes(n: u64) -> [u8; 32] {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(n + 1).to_le_bytes());
            b
        }

        /// Scan a fake chain of `count` blocks from `start`, where `activity(h)`
        /// gives the number of (Sapling outputs, Orchard actions) in block h.
        async fn scan_fake_chain(
            path: &std::path::Path,
            start: u32,
            count: u32,
            batch: u32,
            activity: &dyn Fn(u32) -> (u32, u32),
        ) {
            use zcash_client_backend::proto::compact_formats::{
                CompactOrchardAction, CompactSaplingOutput, CompactTx,
            };
            let params = consensus_network(ZeckNetwork::Mainnet);
            let tip = start + count - 1;
            let mut wallet_db = crate::workspace::open_wallet_db(path, params)
                .expect("open authorized wallet database");
            wallet_db.put_sapling_subtree_roots(0, &[]).unwrap();
            wallet_db.put_orchard_subtree_roots(0, &[]).unwrap();
            wallet_db
                .update_chain_tip(BlockHeight::from_u32(tip))
                .unwrap();

            let base = ChainState::empty(
                BlockHeight::from_u32(start - 1),
                BlockHash(fake_hash(start - 1)),
            );
            let mut sap = base.final_sapling_tree().clone();
            let mut orc = base.final_orchard_tree().clone();
            let iw = base.final_ironwood_tree().clone();
            let mut states = std::collections::BTreeMap::new();
            states.insert(start - 1, base.clone());
            let mut blocks = Vec::new();
            let mut counter = 0u64;
            for h in start..=tip {
                let (ns, no) = activity(h);
                let mut tx = CompactTx {
                    index: 0,
                    txid: fake_hash(h).to_vec(),
                    ..Default::default()
                };
                for _ in 0..ns {
                    counter += 1;
                    let cmu = field_bytes(counter);
                    let node = sapling_crypto::Node::from_cmu(
                        &sapling_crypto::note::ExtractedNoteCommitment::from_bytes(&cmu).unwrap(),
                    );
                    sap.append(node);
                    tx.outputs.push(CompactSaplingOutput {
                        cmu: cmu.to_vec(),
                        ephemeral_key: vec![0u8; 32],
                        ciphertext: vec![0u8; 52],
                    });
                }
                for _ in 0..no {
                    counter += 1;
                    let cmx = field_bytes(counter);
                    let node = orchard::tree::MerkleHashOrchard::from_cmx(
                        &orchard::note::ExtractedNoteCommitment::from_bytes(&cmx).unwrap(),
                    );
                    orc.append(node);
                    tx.actions.push(CompactOrchardAction {
                        nullifier: field_bytes(counter + 1_000_000).to_vec(),
                        cmx: cmx.to_vec(),
                        ephemeral_key: vec![0u8; 32],
                        ciphertext: vec![0u8; 52],
                    });
                }
                let vtx = if ns + no > 0 { vec![tx] } else { vec![] };
                blocks.push(CompactBlock {
                    height: u64::from(h),
                    hash: fake_hash(h).to_vec(),
                    prev_hash: fake_hash(h - 1).to_vec(),
                    time: 0,
                    header: vec![],
                    vtx,
                    chain_metadata: Some(ChainMetadata {
                        sapling_commitment_tree_size: u32::try_from(sap.tree_size()).unwrap(),
                        orchard_commitment_tree_size: u32::try_from(orc.tree_size()).unwrap(),
                        ironwood_commitment_tree_size: 0,
                    }),
                });
                states.insert(
                    h,
                    ChainState::new(
                        BlockHeight::from_u32(h),
                        BlockHash(fake_hash(h)),
                        sap.clone(),
                        orc.clone(),
                        iw.clone(),
                    ),
                );
            }
            let cache = MemoryBlockCache::new();
            <MemoryBlockCache as super::super::BlockCache>::insert(&cache, blocks)
                .await
                .unwrap();
            let mut from = start;
            while from <= tip {
                let n = (tip - from + 1).min(batch);
                scan_cached_blocks(
                    &params,
                    &cache,
                    &mut wallet_db,
                    BlockHeight::from_u32(from),
                    &states[&(from - 1)],
                    usize::try_from(n).unwrap(),
                )
                .expect("scan_cached_blocks");
                from += n;
            }
        }

        /// Post-NU6.3 (mainnet anchor retention is active), dense enough that
        /// the pruning window sits well above the birthday, and spanning
        /// several 100-block sync batches: the shape of the user's failing
        /// gap extension, which reached a mainnet tip of ~3_526_285.
        const DIVERGENCE_START: u32 = 3_500_000;
        const DIVERGENCE_BLOCKS: u32 = 450;

        /// Sapling output in every block, an Orchard action in roughly one in
        /// thirty — deterministic, so the failure below is reproducible.
        fn divergence_activity(height: u32) -> (u32, u32) {
            let x = u64::from(height)
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let x = x ^ (x >> 29);
            (1, u32::from((x >> 20) % 100 < 3))
        }

        fn divergence_birthday() -> AccountBirthday {
            AccountBirthday::from_parts(
                ChainState::empty(
                    BlockHeight::from_u32(DIVERGENCE_START - 1),
                    BlockHash(fake_hash(DIVERGENCE_START - 1)),
                ),
                None,
            )
        }

        struct ScannedWorkspace {
            _tempdir: tempfile::TempDir,
            workspace: RecoveryWorkspace,
            seed: secrecy::SecretVec<u8>,
            accounts: Vec<crate::models::DerivedAccount>,
            transparent_account: AccountPrivKey,
            state: crate::scan::SharedScanTaskState,
        }

        impl ScannedWorkspace {
            fn seed(&self) -> &[u8; 64] {
                self.seed.expose_secret().as_slice().try_into().unwrap()
            }

            fn wallet_db(
                &self,
            ) -> WalletDb<
                rusqlite::Connection,
                crate::workspace::ArgosParams,
                SystemClock,
                crate::workspace::WalletRng,
            > {
                crate::workspace::open_wallet_db(
                    self.workspace.wallet_db_path(),
                    consensus_network(ZeckNetwork::Mainnet),
                )
                .unwrap()
            }

            async fn prepare(
                &self,
                target: usize,
                new_from: usize,
            ) -> crate::error::ZeckResult<AccountPreparation> {
                prepare_scan_accounts(
                    &self.workspace,
                    ZeckNetwork::Mainnet,
                    self.seed(),
                    &divergence_birthday(),
                    TransparentImportMode::Legacy(&self.transparent_account),
                    &self.accounts[..target],
                    new_from,
                    &self.state,
                )
                .await
            }
        }

        /// A workspace holding accounts 0 and 1, synced over the divergence
        /// chain — the state the gap loop is in when it decides to extend.
        async fn scanned_workspace() -> ScannedWorkspace {
            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.birthday = DIVERGENCE_START;
            config.num_accounts = None;
            let seed = mnemonic_seed(&test_seed_phrase()).unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize(config.network, seed.expose_secret())
                .unwrap();
            let transparent_account =
                legacy_transparent_account_key(&test_seed_phrase(), config.network).unwrap();
            let accounts = derive_accounts(&test_seed_phrase(), config.network, 7).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let scanned = ScannedWorkspace {
                _tempdir: tempdir,
                workspace,
                seed: secrecy::SecretVec::new(seed.expose_secret().to_vec()),
                accounts,
                transparent_account,
                state,
            };
            assert_eq!(
                scanned.prepare(2, 0).await.unwrap(),
                AccountPreparation::Imported,
                "a fresh database must be imported into, not rebuilt"
            );
            scan_fake_chain(
                scanned.workspace.wallet_db_path(),
                DIVERGENCE_START,
                DIVERGENCE_BLOCKS,
                100,
                &divergence_activity,
            )
            .await;
            scanned
        }

        fn assert_holds_accounts(scanned: &ScannedWorkspace, count: usize) {
            let db = scanned.wallet_db();
            let fingerprint =
                zip32::fingerprint::SeedFingerprint::from_seed(scanned.seed()).unwrap();
            assert_eq!(db.get_account_ids().unwrap().len(), count);
            for account in &scanned.accounts[..count] {
                let derivation = zcash_client_backend::data_api::Zip32Derivation::new(
                    fingerprint,
                    zip32::AccountId::try_from(account.index).unwrap(),
                );
                assert!(
                    db.get_derived_account(&derivation).unwrap().is_some(),
                    "account {} missing",
                    account.index
                );
            }
        }

        /// Older SDKs failed the second post-NU6.3 rewind with divergent
        /// Sapling and Orchard checkpoints. Exercise the SDK directly here.
        #[tokio::test]
        async fn consecutive_imports_preserve_all_accounts_in_a_scanned_wallet() {
            let scanned = scanned_workspace().await;
            assert!(scanned.wallet_db().block_max_scanned().unwrap().is_some());
            import_accounts(
                &scanned.workspace,
                ZeckNetwork::Mainnet,
                scanned.seed(),
                &divergence_birthday(),
                &scanned.transparent_account,
                &scanned.accounts[2..6],
                &scanned.state,
            )
            .await
            .expect("consecutive imports should keep tree checkpoints aligned");
            assert_holds_accounts(&scanned, 6);
        }

        /// The fix: a gap extension over a scanned database rebuilds it with
        /// every account up front instead of importing into it, and the
        /// rebuilt database then rescans cleanly from the birthday.
        #[tokio::test]
        async fn gap_extension_rebuilds_a_scanned_wallet_instead_of_importing_into_it() {
            let scanned = scanned_workspace().await;
            assert!(
                scanned.wallet_db().block_max_scanned().unwrap().is_some(),
                "fixture must have scanned blocks or this test proves nothing"
            );
            let database_before = std::fs::File::open(scanned.workspace.wallet_db_path()).unwrap();
            let database_id_before =
                crate::private_fs::private_object_id(&database_before).unwrap();
            drop(database_before);
            let marker_path = scanned
                .workspace
                .wallet_db_path()
                .with_file_name("wallet.sqlite.argos-private-v1");
            let marker_before = std::fs::read(&marker_path).unwrap();
            let marker_file_before = std::fs::File::open(&marker_path).unwrap();
            let marker_id_before =
                crate::private_fs::private_object_id(&marker_file_before).unwrap();
            drop(marker_file_before);

            let preparation = scanned
                .prepare(6, 2)
                .await
                .expect("gap extension over a scanned wallet must succeed");
            assert_eq!(preparation, AccountPreparation::Rebuilt);

            let database_after = std::fs::File::open(scanned.workspace.wallet_db_path()).unwrap();
            assert_eq!(
                crate::private_fs::private_object_id(&database_after).unwrap(),
                database_id_before,
                "the rebuild must preserve the exact database object bound by private lineage"
            );
            let marker_file_after = std::fs::File::open(&marker_path).unwrap();
            assert_eq!(
                crate::private_fs::private_object_id(&marker_file_after).unwrap(),
                marker_id_before,
                "the rebuild must preserve the exact lineage-marker object"
            );
            assert_eq!(
                std::fs::read(&marker_path).unwrap(),
                marker_before,
                "the rebuild must preserve the database's lineage binding"
            );
            let authorized = crate::workspace::open_wallet_connection_read_only(
                scanned.workspace.wallet_db_path(),
            )
            .expect("the rebuilt database must reopen through private authority");
            let journal_mode: String = authorized
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
            drop(authorized);

            assert_holds_accounts(&scanned, 6);
            assert!(
                scanned.wallet_db().block_max_scanned().unwrap().is_none(),
                "the extension must import into a database with no scanned blocks"
            );
            // Old account ids point into the replaced database, so the tracked
            // set is replaced (6), not extended (2 + 6).
            let tracked = scanned.state.lock().await.tracked_accounts.clone();
            let indices: Vec<u32> = tracked.iter().map(|t| t.derived.index).collect();
            assert_eq!(indices, vec![0, 1, 2, 3, 4, 5]);
            let db_ids = scanned.wallet_db().get_account_ids().unwrap();
            for t in &tracked {
                assert!(db_ids.contains(&t.wallet_account_id), "stale tracked id");
            }
            let leftovers: Vec<_> = std::fs::read_dir(scanned.workspace.root())
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| {
                    n.contains("rebuild")
                        || n.ends_with("-journal")
                        || n.ends_with("-wal")
                        || n.ends_with("-shm")
                })
                .collect();
            assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");

            // The rebuilt database rescans from the birthday to the tip, and a
            // second extension over it works the same way.
            scan_fake_chain(
                scanned.workspace.wallet_db_path(),
                DIVERGENCE_START,
                DIVERGENCE_BLOCKS,
                100,
                &divergence_activity,
            )
            .await;
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|m| m.block_height()),
                Some(BlockHeight::from_u32(
                    DIVERGENCE_START + DIVERGENCE_BLOCKS - 1
                ))
            );
            assert_eq!(
                scanned.prepare(7, 6).await.expect("second extension"),
                AccountPreparation::Rebuilt
            );
            assert_holds_accounts(&scanned, 7);
        }

        #[tokio::test]
        async fn cancelled_rebuild_leaves_the_scanned_wallet_unchanged() {
            let scanned = scanned_workspace().await;
            let before_height = scanned
                .wallet_db()
                .block_max_scanned()
                .unwrap()
                .map(|metadata| metadata.block_height());
            let before_accounts = scanned.wallet_db().get_account_ids().unwrap();
            scanned
                .state
                .lock()
                .await
                .cancelled
                .store(true, std::sync::atomic::Ordering::SeqCst);

            let error = scanned.prepare(6, 2).await.unwrap_err();
            assert!(matches!(error, crate::error::ZeckError::Cancelled));
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|metadata| metadata.block_height()),
                before_height
            );
            assert_eq!(
                scanned.wallet_db().get_account_ids().unwrap(),
                before_accounts
            );
            assert!(
                std::fs::read_dir(scanned.workspace.root())
                    .unwrap()
                    .flatten()
                    .all(|entry| !entry.file_name().to_string_lossy().contains("rebuild")),
                "an in-memory rebuild must leave no disk staging artifacts"
            );
        }

        /// Resume invariant: a scanned database that already holds every
        /// requested account is reused, never thrown away.
        #[tokio::test]
        async fn a_scanned_wallet_holding_every_account_is_not_rebuilt() {
            let scanned = scanned_workspace().await;
            let before = scanned.wallet_db().block_max_scanned().unwrap();
            assert!(before.is_some());
            assert_eq!(
                scanned.prepare(2, 0).await.unwrap(),
                AccountPreparation::Imported
            );
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|m| m.block_height()),
                before.map(|m| m.block_height()),
                "resuming a complete workspace must keep its scan progress"
            );
        }

        /// The user's on-disk state: an earlier run imported one extension
        /// account into the scanned database and then failed on the next. On
        /// resume, the initial pass reuses it; the extension rebuilds it.
        #[tokio::test]
        async fn resume_after_a_failed_extension_rebuilds_rather_than_importing_again() {
            let scanned = scanned_workspace().await;
            import_accounts(
                &scanned.workspace,
                ZeckNetwork::Mainnet,
                scanned.seed(),
                &divergence_birthday(),
                &scanned.transparent_account,
                &scanned.accounts[2..3],
                &scanned.state,
            )
            .await
            .expect("the first import into a scanned wallet succeeds upstream");
            assert!(scanned.wallet_db().block_max_scanned().unwrap().is_some());

            // Fresh process: nothing tracked yet.
            scanned.state.lock().await.tracked_accounts.clear();
            assert_eq!(
                scanned.prepare(2, 0).await.unwrap(),
                AccountPreparation::Imported
            );
            assert_eq!(
                scanned.prepare(6, 2).await.expect("resumed extension"),
                AccountPreparation::Rebuilt
            );
            assert_holds_accounts(&scanned, 6);
            assert_eq!(scanned.state.lock().await.tracked_accounts.len(), 6);
        }
        /// Review on #279: the user's actual resume. An earlier run imported
        /// one extension account into the scanned database and failed on
        /// the next. The resumed first pass reuses that database and really
        /// syncs it (including the requeue the stray import left), and only
        /// then does the extension rebuild it, which must still work.
        #[tokio::test]
        async fn resume_syncs_the_half_extended_wallet_before_rebuilding_it() {
            let scanned = scanned_workspace().await;
            import_accounts(
                &scanned.workspace,
                ZeckNetwork::Mainnet,
                scanned.seed(),
                &divergence_birthday(),
                &scanned.transparent_account,
                &scanned.accounts[2..3],
                &scanned.state,
            )
            .await
            .expect("the first import into a scanned wallet succeeds upstream");

            // Fresh process: nothing tracked yet.
            scanned.state.lock().await.tracked_accounts.clear();
            assert_eq!(
                scanned.prepare(2, 0).await.unwrap(),
                AccountPreparation::Imported
            );
            scan_fake_chain(
                scanned.workspace.wallet_db_path(),
                DIVERGENCE_START,
                DIVERGENCE_BLOCKS,
                100,
                &divergence_activity,
            )
            .await;
            let tip = BlockHeight::from_u32(DIVERGENCE_START + DIVERGENCE_BLOCKS - 1);
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|m| m.block_height()),
                Some(tip),
                "the resumed first pass syncs the reused database to the tip"
            );
            assert_holds_accounts(&scanned, 3);

            assert_eq!(
                scanned.prepare(6, 2).await.expect("resumed extension"),
                AccountPreparation::Rebuilt
            );
            assert_holds_accounts(&scanned, 6);
            assert!(scanned.wallet_db().block_max_scanned().unwrap().is_none());
            let tracked = scanned.state.lock().await.tracked_accounts.clone();
            let indices: Vec<u32> = tracked.iter().map(|t| t.derived.index).collect();
            assert_eq!(indices, vec![0, 1, 2, 3, 4, 5]);

            scan_fake_chain(
                scanned.workspace.wallet_db_path(),
                DIVERGENCE_START,
                DIVERGENCE_BLOCKS,
                100,
                &divergence_activity,
            )
            .await;
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|m| m.block_height()),
                Some(tip)
            );
        }

        /// Review nit 3 on #279: a rebuild abandoned partway (here, the scan
        /// is cancelled while the accounts are being imported) deletes the
        /// half-built database, which holds viewing keys, and leaves the
        /// live one exactly as it was.
        #[tokio::test]
        async fn a_cancelled_rebuild_leaves_no_rebuild_file_and_keeps_the_old_wallet() {
            let scanned = scanned_workspace().await;
            let before = scanned
                .wallet_db()
                .block_max_scanned()
                .unwrap()
                .map(|m| m.block_height());
            assert!(before.is_some());
            scanned
                .state
                .lock()
                .await
                .cancelled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let range = crate::models::TransparentScanConfig {
                index_start: 0,
                index_count: 1,
                include_change: false,
            };
            let err = prepare_scan_accounts(
                &scanned.workspace,
                ZeckNetwork::Mainnet,
                scanned.seed(),
                &divergence_birthday(),
                TransparentImportMode::Range {
                    account: &scanned.transparent_account,
                    config: &range,
                },
                &scanned.accounts[..6],
                2,
                &scanned.state,
            )
            .await
            .expect_err("a cancelled rebuild must not commit");
            assert!(
                matches!(err, crate::error::ZeckError::Cancelled),
                "unexpected failure: {err}"
            );
            let leftovers: Vec<_> = std::fs::read_dir(scanned.workspace.root())
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains("rebuild"))
                .collect();
            assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");
            assert_holds_accounts(&scanned, 2);
            assert_eq!(
                scanned
                    .wallet_db()
                    .block_max_scanned()
                    .unwrap()
                    .map(|m| m.block_height()),
                before
            );
        }

        /// A Combined source (seed plus standalone Sapling keys) registers
        /// its standalone keys only after the HD gap is resolved, so by then
        /// the wallet database has scanned to the tip, often after a gap
        /// extension that already rebuilt it. Registering two standalone
        /// accounts into that scanned database is the same consecutive
        /// `add_account` that corrupts a gap extension, so the standalone leg
        /// must rebuild too, and the rebuild must carry both the HD accounts
        /// and every standalone account.
        #[tokio::test]
        async fn a_mixed_rebuild_after_gap_extension_keeps_the_standalone_accounts() {
            use crate::imported::{parse_sapling_extsk, sapling_ufvk};
            use crate::key_source::ImportedKeySource;
            use secrecy::ExposeSecret as _;

            let tempdir = tempfile::tempdir().unwrap();
            let mut config = test_config(tempdir.path().to_owned());
            config.birthday = DIVERGENCE_START;
            config.num_accounts = None;
            let keys = argos_wallet_import::ImportedKeys {
                mnemonic: Some(test_seed_phrase()),
                sapling: vec![standalone_sapling(0x61), standalone_sapling(0x62)],
                // At the HD birthday, so the leg registers with `hd_birthday`.
                birthday_height: Some(DIVERGENCE_START),
                ..Default::default()
            };
            let standalone_ufvks: Vec<_> = keys
                .sapling
                .iter()
                .map(|key| sapling_ufvk(&parse_sapling_extsk(key.extsk.expose_secret()).unwrap()))
                .collect::<Result<_, _>>()
                .unwrap();
            config.key_source = Arc::new(ImportedKeySource::new(keys));
            let seed = config.key_source.wallet_seed().unwrap().unwrap();
            let workspace = RecoveryWorkspace::from_runtime(&config).unwrap();
            workspace
                .initialize_from_source(config.network, config.key_source.as_ref())
                .unwrap();
            let accounts = derive_accounts_from_seed(&seed, config.network, 6).unwrap();
            let t_account =
                legacy_transparent_account_key_from_seed(config.network, &seed).unwrap();
            let state = Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())));
            let hd_birthday = divergence_birthday();
            let prepare = |target: usize, new_from: usize| {
                prepare_scan_accounts(
                    &workspace,
                    config.network,
                    &seed,
                    &hd_birthday,
                    TransparentImportMode::Legacy(&t_account),
                    &accounts[..target],
                    new_from,
                    &state,
                )
            };
            let activity: &dyn Fn(u32) -> (u32, u32) = &divergence_activity;
            let scan = || {
                scan_fake_chain(
                    workspace.wallet_db_path(),
                    DIVERGENCE_START,
                    DIVERGENCE_BLOCKS,
                    100,
                    activity,
                )
            };
            let db = || {
                open_wallet_db(
                    workspace.wallet_db_path(),
                    consensus_network(config.network),
                )
                .unwrap()
            };

            // The HD gap loop: first batch, scan, extend (rebuild), scan.
            assert_eq!(prepare(2, 0).await.unwrap(), AccountPreparation::Imported);
            scan().await;
            assert_eq!(prepare(6, 2).await.unwrap(), AccountPreparation::Rebuilt);
            scan().await;
            assert!(
                db().block_max_scanned().unwrap().is_some(),
                "the standalone leg must start from a scanned database or this proves nothing"
            );

            let mut chain = RecordingChain::default();
            let ran = super::super::run_standalone_leg(
                super::super::StandaloneLeg {
                    state: &state,
                    workspace: &workspace,
                    config: &config,
                    seed: &seed,
                    hd_birthday: &hd_birthday,
                    hd_start: DIVERGENCE_START,
                    sapling_floor: 419_201,
                    hd_accounts: 6,
                },
                &mut chain,
            )
            .await
            .expect("registering standalone keys after a scan must not corrupt the database");
            assert!(ran);
            assert_eq!(chain.synced_from, vec![DIVERGENCE_START]);

            let db_now = db();
            assert!(
                db_now.block_max_scanned().unwrap().is_none(),
                "standalone accounts must be registered into a rebuilt, unscanned database"
            );
            let db_ids = db_now.get_account_ids().unwrap();
            assert_eq!(db_ids.len(), 8, "6 HD accounts plus 2 standalone accounts");
            let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(&seed).unwrap();
            for account in &accounts {
                let derivation = zcash_client_backend::data_api::Zip32Derivation::new(
                    fingerprint,
                    zip32::AccountId::try_from(account.index).unwrap(),
                );
                assert!(
                    db_now.get_derived_account(&derivation).unwrap().is_some(),
                    "HD account {} lost in the rebuild",
                    account.index
                );
            }
            for (index, ufvk) in standalone_ufvks.iter().enumerate() {
                assert!(
                    db_now.get_account_for_ufvk(ufvk).unwrap().is_some(),
                    "standalone key {index} lost in the rebuild"
                );
            }

            let guard = state.lock().await;
            assert_eq!(guard.standalone_sapling_indices, vec![0, 1]);
            let hd: Vec<u32> = guard
                .tracked_accounts
                .iter()
                .filter_map(|row| match row.spend_authority {
                    TrackedSpendAuthority::Hd { zip32_index } => Some(zip32_index),
                    TrackedSpendAuthority::ImportedSapling { .. } => None,
                })
                .collect();
            assert_eq!(hd, vec![0, 1, 2, 3, 4, 5]);
            let standalone: Vec<_> = guard
                .tracked_accounts
                .iter()
                .filter_map(|row| match row.spend_authority {
                    TrackedSpendAuthority::ImportedSapling {
                        key_index,
                        wallet_account_id,
                    } => Some((key_index, wallet_account_id)),
                    TrackedSpendAuthority::Hd { .. } => None,
                })
                .collect();
            assert_eq!(standalone.len(), 2);
            for (key_index, wallet_account_id) in &standalone {
                assert_eq!(
                    db_now
                        .get_account_for_ufvk(&standalone_ufvks[*key_index])
                        .unwrap()
                        .map(|account| account.id()),
                    Some(*wallet_account_id),
                    "tracked standalone account {key_index} must point into the live database"
                );
            }
            for row in &guard.tracked_accounts {
                assert!(db_ids.contains(&row.wallet_account_id), "stale tracked id");
            }
            drop(guard);
            drop(db_now);

            // The rebuilt database rescans to the tip.
            scan().await;
            assert_eq!(
                db().block_max_scanned().unwrap().map(|m| m.block_height()),
                Some(BlockHeight::from_u32(
                    DIVERGENCE_START + DIVERGENCE_BLOCKS - 1
                ))
            );
        }
    }

    /// Pins the `BlockSource`/`BlockCache` semantics of `MemoryBlockCache`
    /// that `zcash_client_backend::sync::run` and `scan_cached_blocks` rely on.
    mod memory_block_cache {
        use zcash_client_backend::{
            data_api::{
                chain::{error::Error as ChainError, BlockCache, BlockSource},
                scanning::{ScanPriority, ScanRange},
            },
            proto::compact_formats::CompactBlock,
        };
        use zcash_protocol::consensus::BlockHeight;

        use super::super::{CacheError, MemoryBlockCache};

        fn test_block(height: u32) -> CompactBlock {
            CompactBlock {
                height: u64::from(height),
                ..Default::default()
            }
        }

        fn scan_range(start: u32, end: u32) -> ScanRange {
            ScanRange::from_parts(
                BlockHeight::from_u32(start)..BlockHeight::from_u32(end),
                ScanPriority::Historic,
            )
        }

        fn collect_heights(
            cache: &MemoryBlockCache,
            from_height: Option<u32>,
            limit: Option<usize>,
        ) -> Result<Vec<u32>, ChainError<std::convert::Infallible, CacheError>> {
            let mut heights = Vec::new();
            cache.with_blocks(from_height.map(BlockHeight::from_u32), limit, |block| {
                heights.push(u32::from(block.height()));
                Ok(())
            })?;
            Ok(heights)
        }

        /// The batch size trades speed for memory: the cache holds one batch.
        /// Out-of-range requests are clamped rather than refused, so a typo
        /// cannot make a scan take a thousand times longer or hold the chain.
        #[test]
        fn the_batch_size_is_settable_and_clamped() {
            use super::super::{set_sync_batch_size, sync_batch_size};
            assert_eq!(set_sync_batch_size(200), 200);
            assert_eq!(sync_batch_size(), 200);
            assert_eq!(set_sync_batch_size(1), 10, "floor");
            assert_eq!(set_sync_batch_size(1_000_000), 10_000, "ceiling");
            set_sync_batch_size(1_000);
            assert_eq!(sync_batch_size(), 1_000);
        }

        /// The OOM a user hit on a 16 GB machine (11 GiB resident). `sync::run`
        /// collects each batch's `delete` future in a Vec and awaits them only
        /// when the whole pass ends; its comment assumes a cache whose delete
        /// spawns work. A lazy delete therefore kept every block from the
        /// birthday to the tip in memory. Reproduce that exact pattern: insert
        /// a batch, create its delete without awaiting it, repeat.
        #[tokio::test]
        async fn a_delete_takes_effect_before_it_is_awaited() {
            let cache = MemoryBlockCache::new();
            let mut pending = Vec::new();
            for batch in 0..50u32 {
                let (start, end) = (1_000 + batch * 100, 1_000 + (batch + 1) * 100);
                cache
                    .insert((start..end).map(test_block).collect())
                    .await
                    .expect("insert");
                pending.push(cache.delete(scan_range(start, end)));
                let held = cache.lock().expect("lock").len();
                assert_eq!(
                    held, 0,
                    "batch {batch}: {held} blocks still held before the delete is awaited"
                );
            }
            for deletion in pending {
                deletion.await.expect("a late await still succeeds");
            }
        }

        #[tokio::test]
        async fn insert_then_with_blocks_yields_contiguous_ascending_blocks() {
            let cache = MemoryBlockCache::new();
            cache
                .insert(vec![test_block(102), test_block(100), test_block(101)])
                .await
                .expect("insert");
            let heights =
                collect_heights(&cache, Some(100), None).expect("with_blocks over full range");
            assert_eq!(heights, vec![100, 101, 102]);
        }

        #[tokio::test]
        async fn with_blocks_respects_limit() {
            let cache = MemoryBlockCache::new();
            cache
                .insert((100..110).map(test_block).collect())
                .await
                .expect("insert");
            let heights = collect_heights(&cache, Some(100), Some(3)).expect("limited iteration");
            assert_eq!(heights, vec![100, 101, 102]);
        }

        #[tokio::test]
        async fn with_blocks_errors_on_gap() {
            let cache = MemoryBlockCache::new();
            cache
                .insert(vec![test_block(100), test_block(102)])
                .await
                .expect("insert");
            let err = collect_heights(&cache, Some(100), None)
                .expect_err("gap at 101 must surface as an error");
            assert!(
                matches!(
                    err,
                    ChainError::BlockSource(CacheError::MissingBlock(height))
                        if height == BlockHeight::from_u32(101)
                ),
                "expected MissingBlock(101), got {err:?}"
            );
        }

        #[tokio::test]
        async fn with_blocks_errors_when_start_height_is_absent() {
            let cache = MemoryBlockCache::new();
            cache.insert(vec![test_block(200)]).await.expect("insert");
            let err = collect_heights(&cache, Some(100), None)
                .expect_err("absent start height must surface as an error");
            assert!(
                matches!(
                    err,
                    ChainError::BlockSource(CacheError::MissingBlock(height))
                        if height == BlockHeight::from_u32(100)
                ),
                "expected MissingBlock(100), got {err:?}"
            );
        }

        #[tokio::test]
        async fn read_returns_contiguous_prefix_of_range() {
            let cache = MemoryBlockCache::new();
            cache
                .insert(vec![test_block(100), test_block(101)])
                .await
                .expect("insert");
            let blocks = cache.read(&scan_range(100, 105)).await.expect("read");
            let heights: Vec<u32> = blocks.iter().map(|b| u32::from(b.height())).collect();
            assert_eq!(heights, vec![100, 101]);
        }

        #[tokio::test]
        async fn read_errors_when_range_start_is_missing() {
            let cache = MemoryBlockCache::new();
            cache.insert(vec![test_block(101)]).await.expect("insert");
            let err = cache
                .read(&scan_range(100, 102))
                .await
                .expect_err("missing range start must error");
            assert!(
                matches!(err, CacheError::MissingBlock(height)
                    if height == BlockHeight::from_u32(100)),
                "expected MissingBlock(100), got {err:?}"
            );
        }

        #[tokio::test]
        async fn get_tip_height_scopes_to_range() {
            let cache = MemoryBlockCache::new();
            cache
                .insert(vec![test_block(100), test_block(101), test_block(500)])
                .await
                .expect("insert");
            let overall = cache.get_tip_height(None).expect("tip overall");
            assert_eq!(overall, Some(BlockHeight::from_u32(500)));
            let range = scan_range(100, 200);
            let scoped = cache.get_tip_height(Some(&range)).expect("tip scoped");
            assert_eq!(scoped, Some(BlockHeight::from_u32(101)));
            let empty_range = scan_range(600, 700);
            let empty = cache
                .get_tip_height(Some(&empty_range))
                .expect("tip of empty range");
            assert_eq!(empty, None);
        }

        #[tokio::test]
        async fn delete_removes_exactly_the_range() {
            let cache = MemoryBlockCache::new();
            cache
                .insert((100..106).map(test_block).collect())
                .await
                .expect("insert");
            cache
                .delete(scan_range(102, 104))
                .await
                .expect("delete range");
            assert_eq!(
                collect_heights(&cache, Some(100), Some(2)).expect("prefix survives"),
                vec![100, 101]
            );
            assert_eq!(
                collect_heights(&cache, Some(104), None).expect("suffix survives"),
                vec![104, 105]
            );
            let err = collect_heights(&cache, Some(102), Some(1))
                .expect_err("deleted heights must read as missing");
            assert!(matches!(
                err,
                ChainError::BlockSource(CacheError::MissingBlock(_))
            ));
        }
    }

    // ─── stall watchdog (covers R-N15 production behaviour) ──────────────
    //
    // These tests run under tokio's paused-time clock so the 60 s threshold
    // doesn't burn wall-clock. We construct a `SharedScanTaskState` by hand
    // (without spinning up a real scan), mutate `progress.synced_to_height`
    // from a sibling task to simulate ProgressPoller's behaviour, and
    // observe whether the watchdog tripped or not.
    mod stall_watchdog_tests {
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::sync::Mutex;

        use super::super::{
            stall_watchdog, ScanTaskState, SharedScanTaskState, SANDBLASTING_STALL_TIMEOUT_SECS,
            STALL_CHECK_INTERVAL_SECS, STALL_TIMEOUT_SECS,
        };
        use crate::ScanHandle;

        fn empty_state() -> SharedScanTaskState {
            Arc::new(Mutex::new(ScanTaskState::new(ScanHandle::new())))
        }

        async fn set_height(state: &SharedScanTaskState, h: u64) {
            state.lock().await.progress.synced_to_height = Some(h);
        }

        async fn set_sandblasting(state: &SharedScanTaskState, value: bool) {
            state.lock().await.progress.in_sandblasting_zone = value;
        }

        /// Inside the sandblasting window a batch is bound by local
        /// trial-decryption CPU, not by network latency, and routinely runs
        /// past the normal budget. Tripping there is a livelock: the retry
        /// restarts the same batch, which is killed at the same point, so the
        /// scan can never cross the era.
        #[tokio::test(start_paused = true)]
        async fn does_not_fire_at_the_normal_budget_inside_the_sandblasting_zone() {
            let state = empty_state();
            set_height(&state, 2_000_000).await;
            set_sandblasting(&state, true).await;

            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            tokio::time::advance(Duration::from_secs(
                STALL_TIMEOUT_SECS * 4 + STALL_CHECK_INTERVAL_SECS,
            ))
            .await;
            tokio::task::yield_now().await;

            assert!(
                !watchdog.is_finished(),
                "watchdog tripped at the normal budget inside the sandblasting zone"
            );
            watchdog.abort();
        }

        /// The extended budget is still a budget — a genuinely hung stream in
        /// the zone must eventually surface rather than hang forever.
        #[tokio::test(start_paused = true)]
        async fn fires_at_the_extended_budget_inside_the_sandblasting_zone() {
            let state = empty_state();
            set_height(&state, 2_000_000).await;
            set_sandblasting(&state, true).await;

            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            tokio::time::advance(Duration::from_secs(
                SANDBLASTING_STALL_TIMEOUT_SECS + STALL_CHECK_INTERVAL_SECS,
            ))
            .await;
            tokio::task::yield_now().await;

            assert!(
                watchdog
                    .await
                    .expect("watchdog task did not panic")
                    .to_string()
                    .contains("scan stalled"),
                "watchdog must still trip at the extended budget"
            );
        }

        /// The watchdog observes only that a batch has not committed. It has
        /// no evidence about the network, so it must not invent any — a
        /// fabricated transport error sends users chasing servers for what is
        /// usually local scanning cost.
        #[tokio::test(start_paused = true)]
        async fn stall_error_does_not_fabricate_a_network_failure() {
            let state = empty_state();
            set_height(&state, 100).await;

            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            tokio::time::advance(Duration::from_secs(
                STALL_TIMEOUT_SECS + STALL_CHECK_INTERVAL_SECS,
            ))
            .await;
            tokio::task::yield_now().await;

            let msg = watchdog
                .await
                .expect("watchdog task did not panic")
                .to_string();
            assert!(msg.contains("scan stalled"), "got: {msg}");
            for lie in [
                "h2 protocol error",
                "hung stream",
                "lightwalletd probe failed",
            ] {
                assert!(
                    !msg.contains(lie),
                    "stall error must not claim {lie:?} — nothing observed the network; got: {msg}"
                );
            }
        }

        /// Dropping the fabricated "h2 protocol error" marker must not cost
        /// the stall its place in the retry loop.
        #[test]
        fn stall_error_is_still_classified_as_retryable() {
            assert!(crate::lightwalletd::is_transient_network_error(
                "scan stalled: no block committed for 60s"
            ));
        }

        #[tokio::test(start_paused = true)]
        async fn fires_after_threshold_when_height_never_advances() {
            let state = empty_state();
            set_height(&state, 100).await;

            // Spawn the watchdog; it must trip within the threshold + one
            // poll interval of paused-time advancement.
            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            // Advance paused time by STALL_TIMEOUT + one full check interval
            // to give the loop body time to observe the final stalled tick.
            tokio::time::advance(Duration::from_secs(
                STALL_TIMEOUT_SECS + STALL_CHECK_INTERVAL_SECS,
            ))
            .await;
            tokio::task::yield_now().await;

            let err = watchdog.await.expect("watchdog task did not panic");
            let msg = err.to_string();
            assert!(
                msg.contains("scan stalled"),
                "watchdog error must include the stall marker; got: {msg}"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn does_not_fire_when_height_advances_each_tick() {
            let state = empty_state();
            set_height(&state, 0).await;

            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            // Make the height advance every STALL_CHECK_INTERVAL_SECS for
            // twice the trip threshold. The watchdog should never fire.
            let ticks_to_run = (STALL_TIMEOUT_SECS / STALL_CHECK_INTERVAL_SECS) * 2 + 4;
            for tick in 1..=ticks_to_run {
                tokio::time::advance(Duration::from_secs(STALL_CHECK_INTERVAL_SECS)).await;
                tokio::task::yield_now().await;
                set_height(&state, tick).await;
            }

            // Watchdog must still be awaiting — it returns *only* on stall.
            assert!(
                !watchdog.is_finished(),
                "watchdog tripped while height was advancing every tick"
            );
            watchdog.abort();
        }

        #[tokio::test(start_paused = true)]
        async fn resets_on_resumed_progress_after_partial_stall() {
            let state = empty_state();
            set_height(&state, 50).await;

            let watchdog = {
                let state = state.clone();
                tokio::spawn(async move { stall_watchdog(&state).await })
            };

            // Stall for half the threshold, then resume advancing.
            let half_ticks = (STALL_TIMEOUT_SECS / STALL_CHECK_INTERVAL_SECS) / 2;
            for _ in 0..half_ticks {
                tokio::time::advance(Duration::from_secs(STALL_CHECK_INTERVAL_SECS)).await;
                tokio::task::yield_now().await;
            }

            // Resume advancement for past the original threshold.
            let resumed_ticks = (STALL_TIMEOUT_SECS / STALL_CHECK_INTERVAL_SECS) + 4;
            for tick in 1..=resumed_ticks {
                tokio::time::advance(Duration::from_secs(STALL_CHECK_INTERVAL_SECS)).await;
                tokio::task::yield_now().await;
                set_height(&state, 50 + tick).await;
            }

            assert!(
                !watchdog.is_finished(),
                "watchdog tripped after stall was resolved by resumed progress"
            );
            watchdog.abort();
        }
    }

    // ─── retry-budget reset (issue #174) ─────────────────────────────────
    //
    // The retry loop in `run_wallet_sync_with_retry` must bound *consecutive*
    // failures with no forward progress, not the lifetime total. These tests
    // exercise the pure decision helper directly.
    mod retry_budget_tests {
        use super::super::{retry_budget_after_failure, MAX_SYNC_RETRIES};

        #[test]
        fn resets_when_height_advanced_since_last_failure() {
            // 9 consecutive stalls, then the sync advanced before the next
            // failure — the intervening stall recovered, so the budget resets.
            assert_eq!(retry_budget_after_failure(9, Some(1_000), Some(1_500)), 0);
        }

        #[test]
        fn preserves_budget_when_stuck_at_same_height() {
            // No forward progress between the two failures — budget carries.
            assert_eq!(retry_budget_after_failure(5, Some(1_000), Some(1_000)), 5);
        }

        #[test]
        fn preserves_budget_on_first_failure_before_any_progress() {
            // No prior failure height and no progress yet: nothing to reset.
            assert_eq!(retry_budget_after_failure(0, None, None), 0);
            assert_eq!(retry_budget_after_failure(3, None, Some(1_000)), 3);
        }

        #[test]
        fn a_scan_that_makes_progress_between_stalls_never_exhausts_budget() {
            // Simulate many isolated stalls, each preceded by real progress.
            // Without the reset this would blow past MAX_SYNC_RETRIES; with it,
            // the budget never climbs above 1.
            let mut attempts = 0u32;
            let mut last_failure_height: Option<u64> = None;
            for i in 0..(MAX_SYNC_RETRIES as u64 * 5) {
                let current = Some(1_000 + i * 100); // advanced every time
                attempts = retry_budget_after_failure(attempts, last_failure_height, current);
                assert!(
                    attempts < MAX_SYNC_RETRIES,
                    "budget exhausted despite forward progress between stalls"
                );
                last_failure_height = current;
                attempts += 1;
            }
        }

        #[test]
        fn consecutive_stalls_with_no_progress_still_exhaust_budget() {
            // A genuinely hung server (no progress) must still hit the cap.
            let mut attempts = 0u32;
            let mut last_failure_height: Option<u64> = None;
            let mut bailed = false;
            for _ in 0..(MAX_SYNC_RETRIES + 5) {
                let current = Some(2_000); // stuck forever
                attempts = retry_budget_after_failure(attempts, last_failure_height, current);
                if attempts >= MAX_SYNC_RETRIES {
                    bailed = true;
                    break;
                }
                last_failure_height = current;
                attempts += 1;
            }
            assert!(bailed, "hung server never hit the retry cap");
        }
    }
}
