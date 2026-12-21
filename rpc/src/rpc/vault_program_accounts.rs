//! Opt-in Vault account scans. Ordinary RPC, including its index policy, is unchanged.
use {
    super::*,
    bulk_lane::{BulkLane, Cancelled},
    solana_accounts_db::{
        accounts_db::vault_program_accounts::VaultProgramRule, accounts_scan::ScanError,
    },
    solana_runtime::bank_forks::SharableBanks,
    std::time::{Duration, Instant},
    tokio::sync::Semaphore,
};

mod bulk_lane;

// Reserve capacity for small requests. A parked bulk scan retains its
// bank and one permit while the next bulk scan runs.
static SCANS: Semaphore = Semaphore::const_new(2);

// Serialize bulk scans and allow a smaller request to run at a checkpoint.
static BULK: BulkLane = BulkLane::new();
const BULK_CANDIDATES: usize = 8192;
// Bound deliberate delay while a scan pins a root. Persistent lag must
// not multiply the duration of a multi-million-key scan indefinitely.
const MAX_PINNED_PAUSE: Duration = Duration::from_secs(2);

struct ScanPressure {
    banks: SharableBanks,
    cluster: Arc<ClusterInfo>,
    schedule: Arc<LeaderScheduleCache>,
    health: Arc<RpcHealth>,
}

impl ScanPressure {
    fn busy(&self) -> bool {
        // Do not hold BankForks or compute a schedule on behalf of a scan.
        let working = self.banks.working();
        let slot = working.slot();
        let identity = self.cluster.id();
        *working.leader_id() == identity
            || self
                .schedule
                .slot_leader_at(slot.saturating_add(1), None)
                .is_some_and(|leader| leader.id == identity)
            || self.health.replay_behind(slot)
    }
}

fn covers(
    rule: &VaultProgramRule,
    filters: &[RpcFilterType],
    slice: Option<UiDataSliceConfig>,
) -> bool {
    // Every indexing predicate must occur in the query. A slice restricts
    // output only and can never supply a missing filter.
    if rule
        .data_slice
        .is_some_and(|required| slice.map(|s| (s.offset, s.length)) != Some(required))
    {
        return false;
    }
    if rule
        .data_size
        .is_some_and(|size| !filters.contains(&RpcFilterType::DataSize(size)))
    {
        return false;
    }
    rule.memcmp.iter().all(|(offset, bytes)| {
        filters.iter().any(|filter| match filter {
            RpcFilterType::Memcmp(m) => {
                m.offset() == *offset && m.raw_bytes_as_ref() == Some(bytes.as_slice())
            }
            _ => false,
        })
    })
}

fn mint_at(filters: &[RpcFilterType], offset: usize) -> Option<Pubkey> {
    filters.iter().find_map(|f| match f {
        RpcFilterType::Memcmp(m) if m.offset() == offset => {
            Pubkey::try_from(m.raw_bytes_as_ref()?).ok()
        }
        _ => None,
    })
}

fn scan_error(message: impl Into<String>) -> Error {
    RpcCustomError::ScanError {
        message: message.into(),
    }
    .into()
}

impl JsonRpcRequestProcessor {
    pub(super) async fn get_vault_mev_program_accounts(
        &self,
        program: Pubkey,
        config: RpcProgramAccountsConfig,
    ) -> Result<OptionalContext<Vec<RpcKeyedAccount>>> {
        let RpcAccountInfoConfig {
            encoding,
            data_slice,
            commitment,
            min_context_slot,
        } = config.account_config;
        let encoding = encoding.unwrap_or(UiAccountEncoding::Base64);
        if !matches!(
            encoding,
            UiAccountEncoding::Base64 | UiAccountEncoding::Base64Zstd
        ) || data_slice.is_some_and(|s| s.offset.checked_add(s.length).is_none())
        {
            return Err(Error::invalid_params(
                "Vault scans require base64 or base64+zstd and a valid data slice",
            ));
        }
        let mut filters = config.filters.unwrap_or_default();
        verify_filters(&filters)?;
        optimize_filters(&mut filters);
        // filter_allows applies TokenAccountState to the visible bytes,
        // exactly as the native getTokenAccountsByOwner implementation does.
        let banks = self.bank_forks.read().unwrap().sharable_banks();
        let candidates = banks
            .working()
            .accounts()
            .accounts_db
            .vault_program_candidate_count(
                &program,
                |rule| covers(rule, &filters, data_slice),
                |offset| mint_at(&filters, offset),
            )
            .map_err(|e| scan_error(e.to_string()))?;
        let pressure = ScanPressure {
            banks,
            cluster: self.cluster_info.clone(),
            schedule: self.leader_schedule_cache.clone(),
            health: self.health.clone(),
        };
        let bulk = if candidates >= BULK_CANDIDATES {
            let turn = BULK.admit(candidates).await;
            // Wait before selecting a bank, pinning a root or occupying a
            // blocking worker. Bound the wait if replay is persistently behind.
            let start = Instant::now();
            while pressure.busy() && start.elapsed() < Duration::from_secs(2) {
                let delay = {
                    let _enter = self.runtime.enter();
                    tokio::time::sleep(Duration::from_millis(25))
                };
                delay.await;
            }
            Some(turn)
        } else {
            None
        };
        let permit = SCANS
            .acquire()
            .await
            .map_err(|_| scan_error("Vault scan service unavailable"))?;
        let limit = self.config.scan_results_limit_bytes;
        let processor = self.clone();
        // Dropping the request future closes the receiver. A detached blocking
        // worker should then promptly release its bank and scan permit.
        let (cancel, _lifetime) = tokio::sync::oneshot::channel::<()>();
        self.runtime
            .spawn_blocking(move || {
                let started = Instant::now();
                let _permit = permit;
                let mut bulk_turn = bulk;
                if cancel.is_closed() {
                    return Err(scan_error("Vault RPC request cancelled"));
                }
                // A saturated blocking pool must not pin an old bank while queued.
                let bank = processor.get_bank_with_config(RpcContextConfig {
                    commitment,
                    min_context_slot,
                })?;
                if !bank.is_frozen() {
                    return Err(scan_error("Vault scan requires a frozen RPC bank"));
                }
                let mut loaded = 0usize;
                let mut rows = Vec::new();
                let mut total = 0usize;
                let mut next_check = started;
                let mut busy = false;
                let mut paused = Duration::ZERO;
                let checkpoint = || {
                    // Once pressure is detected, stop loading accounts until
                    // it clears or the pinned-root budget runs out. Sleeping
                    // just once per batch still issued 256 reads every 5 ms.
                    loop {
                        if cancel.is_closed() {
                            return Err(ScanError::Aborted("Vault RPC request cancelled".into()));
                        }
                        let Some(turn) = bulk_turn.as_mut() else {
                            return Ok(());
                        };
                        let now = Instant::now();
                        if now >= next_check {
                            busy = pressure.busy();
                            next_check = now + Duration::from_millis(20);
                            // Parking keeps this blocking worker occupied. The next
                            // scan needs a second worker to run and return the turn.
                            if processor.config.rpc_blocking_threads > 1 {
                                match turn.hand_over(|| cancel.is_closed()) {
                                    Ok(Some(handover)) => {
                                        info!(
                                            "Vault bulk scan owner={program} candidates={candidates} handed its turn to a scan of {} candidates, parked_ms={}",
                                            handover.to,
                                            handover.parked.as_millis(),
                                        );
                                        continue;
                                    }
                                    Ok(None) => {}
                                    Err(Cancelled) => {
                                        return Err(ScanError::Aborted(
                                            "Vault RPC request cancelled".into(),
                                        ));
                                    }
                                }
                            }
                        }
                        if !busy {
                            return Ok(());
                        }
                        let budget = MAX_PINNED_PAUSE.saturating_sub(paused);
                        if budget.is_zero() {
                            std::thread::yield_now();
                            return Ok(());
                        }
                        std::thread::sleep(budget.min(Duration::from_millis(5)));
                        paused += now.elapsed();
                    }
                };
                bank.accounts()
                    .accounts_db
                    .scan_vault_program_accounts(
                        &bank.ancestors,
                        bank.bank_id(),
                        &program,
                        |rule| covers(rule, &filters, data_slice),
                        |offset| mint_at(&filters, offset),
                        config.sort_results.unwrap_or(true),
                        checkpoint,
                        |key, account| {
                            loaded += 1;
                            if !filters.iter().all(|f| filter_allows(f, account)) {
                                return Ok(());
                            }
                            // Match Accounts::calc_scan_result_size even for sliced responses.
                            total = total.saturating_add(
                                account.data().len()
                                    + std::mem::size_of::<AccountSharedData>()
                                    + std::mem::size_of::<Pubkey>(),
                            );
                            if limit.is_some_and(|max| total > max) {
                                return Err(ScanError::Aborted(
                                    "The accumulated scan results exceeded the limit".into(),
                                ));
                            }
                            // Discard the full account immediately. A global ALT request only
                            // needs eight bytes of each potentially multi-kilobyte table.
                            let ui = encode_ui_account(key, account, encoding, None, data_slice);
                            rows.push(RpcKeyedAccount { pubkey: key.to_string(), account: ui });
                            Ok(())
                        },
                    )
                    .map_err(|e| scan_error(e.to_string()))?;
                let (parks, parked) = bulk_turn
                    .as_ref()
                    .map_or((0, Duration::ZERO), |turn| (turn.parks(), turn.parked()));
                debug!("Vault program scan owner={} slot={} candidates={} loaded={} returned={} bytes={} paused_us={} parks={} parked_us={} elapsed_us={}",
                    program, bank.slot(), candidates, loaded, rows.len(), total, paused.as_micros(), parks, parked.as_micros(), started.elapsed().as_micros());
                Ok(if config.with_context.unwrap_or(false) {
                    OptionalContext::Context(new_response(&bank, rows))
                } else {
                    OptionalContext::NoContext(rows)
                })
            })
            .await
            .map_err(|e| scan_error(format!("Vault scan worker failed: {e}")))?
    }
}
