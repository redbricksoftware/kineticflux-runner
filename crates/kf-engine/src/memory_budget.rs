use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{watch, Notify};

pub const DEFAULT_CGROUP_BUDGET_PERCENT: usize = 45;
pub const DEFAULT_BUDGET_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error, Clone)]
pub enum MemoryBudgetError {
    #[error("memory budget exceeded (requested {requested} B, used {used} B, limit {limit} B)")]
    Exceeded {
        requested: usize,
        used: usize,
        limit: usize,
    },
    #[error("timed out waiting for memory budget (requested {requested} B, used {used} B, limit {limit} B)")]
    WaitTimeout {
        requested: usize,
        used: usize,
        limit: usize,
    },
    #[error("cancelled while waiting for memory budget")]
    Cancelled,
}

struct BudgetState {
    used_bytes: usize,
    peak_bytes: usize,
    held_by_run: HashMap<u64, usize>,
    active_runs: BTreeSet<u64>,
    privileged_waiting: Option<u64>,
}

/// Process-wide memory coordinator enforcing three invariants:
/// 1. Who does not fit waits before asking (admission control).
/// 2. One can always go on (the oldest active run is privileged and never starved).
/// 3. Nobody waits for himself (if no other run holds memory, fail immediately; if a
///    non-privileged run hits the ceiling while holding memory, fail promptly to break deadlock).
pub struct MemoryBudget {
    limit_bytes: usize,
    next_run_id: AtomicU64,
    state: Mutex<BudgetState>,
    notify: Notify,
}

impl std::fmt::Debug for MemoryBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBudget")
            .field("limit_bytes", &self.limit_bytes)
            .finish()
    }
}

impl MemoryBudget {
    pub fn new(limit_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            limit_bytes,
            next_run_id: AtomicU64::new(1),
            state: Mutex::new(BudgetState {
                used_bytes: 0,
                peak_bytes: 0,
                held_by_run: HashMap::new(),
                active_runs: BTreeSet::new(),
                privileged_waiting: None,
            }),
            notify: Notify::new(),
        })
    }

    pub fn unlimited() -> Arc<Self> {
        Self::new(usize::MAX)
    }

    /// Build a budget from an explicit MB override, `KF_MEMORY_BUDGET_MB`, or the Linux cgroup limit (55%).
    pub fn from_cgroup_or_mb(explicit_mb: Option<usize>) -> Arc<Self> {
        if let Some(mb) = explicit_mb {
            return Self::new(mb.saturating_mul(1024 * 1024));
        }
        if let Ok(val) = std::env::var("KF_MEMORY_BUDGET_MB") {
            if let Ok(mb) = val.trim().parse::<usize>() {
                if mb > 0 {
                    return Self::new(mb.saturating_mul(1024 * 1024));
                }
            }
        }
        if let Some(cgroup_bytes) = read_cgroup_memory_limit() {
            let budget = (cgroup_bytes / 100).saturating_mul(DEFAULT_CGROUP_BUDGET_PERCENT);
            return Self::new(budget.max(16 * 1024 * 1024));
        }
        Self::unlimited()
    }

    pub fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }

    pub fn used_bytes(&self) -> usize {
        self.state.lock().expect("budget lock").used_bytes
    }

    pub fn peak_bytes(&self) -> usize {
        self.state.lock().expect("budget lock").peak_bytes
    }

    pub fn active_run_count(&self) -> usize {
        self.state.lock().expect("budget lock").active_runs.len()
    }

    pub fn next_run_id(&self) -> u64 {
        self.next_run_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register a run for privileged-ordering tracking. Unregisters automatically on drop.
    pub fn register_run(self: &Arc<Self>, run_id: u64) -> RunBudgetGuard {
        let mut st = self.state.lock().expect("budget lock");
        st.active_runs.insert(run_id);
        drop(st);
        RunBudgetGuard {
            budget: Arc::clone(self),
            run_id,
        }
    }

    /// Non-blocking lease acquisition (used by synchronous paths such as `RawJson` copy/slice,
    /// `EventSink`, and decompression).
    pub fn try_alloc(self: &Arc<Self>, run_id: u64, bytes: usize) -> Result<MemoryLease, MemoryBudgetError> {
        if bytes == 0 {
            return Ok(MemoryLease::empty(Arc::clone(self), run_id));
        }
        let mut st = self.state.lock().expect("budget lock");
        let new_used = st.used_bytes.saturating_add(bytes);
        if new_used > self.limit_bytes {
            return Err(MemoryBudgetError::Exceeded {
                requested: bytes,
                used: st.used_bytes,
                limit: self.limit_bytes,
            });
        }
        // Respect a waiting privileged run if this caller is not privileged.
        if let Some(priv_id) = st.privileged_waiting {
            if priv_id != run_id && st.used_bytes > 0 {
                return Err(MemoryBudgetError::Exceeded {
                    requested: bytes,
                    used: st.used_bytes,
                    limit: self.limit_bytes,
                });
            }
        }
        st.used_bytes = new_used;
        if new_used > st.peak_bytes {
            st.peak_bytes = new_used;
        }
        *st.held_by_run.entry(run_id).or_insert(0) += bytes;
        drop(st);
        Ok(MemoryLease {
            budget: Arc::clone(self),
            run_id,
            bytes,
        })
    }

    /// Async admission wait: wait BEFORE issuing an outbound request if `estimate_bytes` does not fit.
    /// Guarantees the oldest active run is privileged and never starved.
    pub async fn acquire_admission(
        self: &Arc<Self>,
        run_id: u64,
        estimate_bytes: usize,
        cancel_rx: Option<&watch::Receiver<bool>>,
        wait_timeout: Duration,
    ) -> Result<MemoryLease, MemoryBudgetError> {
        if estimate_bytes == 0 {
            return Ok(MemoryLease::empty(Arc::clone(self), run_id));
        }
        let deadline = Instant::now() + wait_timeout;
        let _clear_priv = ClearPrivilegedOnDrop {
            budget: Arc::clone(self),
            run_id,
            active: false,
        };
        let mut clear_priv = _clear_priv;

        loop {
            if cancel_rx.is_some_and(|rx| *rx.borrow()) {
                return Err(MemoryBudgetError::Cancelled);
            }
            let notified = self.notify.notified();
            {
                let mut st = self.state.lock().expect("budget lock");
                let is_priv = st.active_runs.iter().next().copied() == Some(run_id);
                let my_held = st.held_by_run.get(&run_id).copied().unwrap_or(0);
                let others_held = st.used_bytes.saturating_sub(my_held);
                let blocked_by_priv = st.privileged_waiting.is_some_and(|p| p != run_id);

                let fits = st.used_bytes.saturating_add(estimate_bytes) <= self.limit_bytes;
                if fits && (!blocked_by_priv || is_priv) {
                    let new_used = st.used_bytes + estimate_bytes;
                    st.used_bytes = new_used;
                    if new_used > st.peak_bytes {
                        st.peak_bytes = new_used;
                    }
                    *st.held_by_run.entry(run_id).or_insert(0) += estimate_bytes;
                    if st.privileged_waiting == Some(run_id) {
                        st.privileged_waiting = None;
                        clear_priv.active = false;
                    }
                    return Ok(MemoryLease {
                        budget: Arc::clone(self),
                        run_id,
                        bytes: estimate_bytes,
                    });
                }

                // Single run alone cannot fit: never wait for yourself!
                if estimate_bytes > self.limit_bytes || (my_held > 0 && others_held == 0) {
                    return Err(MemoryBudgetError::Exceeded {
                        requested: estimate_bytes,
                        used: st.used_bytes,
                        limit: self.limit_bytes,
                    });
                }

                // Non-privileged run that already holds memory cannot wait on a full budget
                // (prevents A/B deadlock where both hold half and wait for the other).
                if !is_priv && my_held > 0 {
                    return Err(MemoryBudgetError::Exceeded {
                        requested: estimate_bytes,
                        used: st.used_bytes,
                        limit: self.limit_bytes,
                    });
                }

                if is_priv && st.privileged_waiting != Some(run_id) {
                    st.privileged_waiting = Some(run_id);
                    clear_priv.active = true;
                }
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let used = self.used_bytes();
                return Err(MemoryBudgetError::WaitTimeout {
                    requested: estimate_bytes,
                    used,
                    limit: self.limit_bytes,
                });
            }

            wait_or_cancel(notified, cancel_rx, rem).await?;
        }
    }

    /// The same for the answer to a request. A long wait is reported.
    pub async fn acquire_for_answer(
        self: &Arc<Self>,
        run_id: u64,
        estimate_bytes: usize,
        cancel_rx: Option<&watch::Receiver<bool>>,
        wait_timeout: Duration,
    ) -> Result<MemoryLease, MemoryBudgetError> {
        let since = Instant::now();
        let outcome = self.acquire_admission(run_id, estimate_bytes, cancel_rx, wait_timeout).await;
        report_wait(since, outcome.as_ref().err());
        outcome
    }

    /// Async mid-run growth: enforces "nobody waits for himself" and breaks deadlocks between runs.
    pub async fn grow_wait(
        self: &Arc<Self>,
        lease: &mut MemoryLease,
        add_bytes: usize,
        cancel_rx: Option<&watch::Receiver<bool>>,
        wait_timeout: Duration,
    ) -> Result<(), MemoryBudgetError> {
        let since = Instant::now();
        let outcome = self.grow_when_there_is_room(lease, add_bytes, cancel_rx, wait_timeout).await;
        report_wait(since, outcome.as_ref().err());
        outcome
    }

    async fn grow_when_there_is_room(
        self: &Arc<Self>,
        lease: &mut MemoryLease,
        add_bytes: usize,
        cancel_rx: Option<&watch::Receiver<bool>>,
        wait_timeout: Duration,
    ) -> Result<(), MemoryBudgetError> {
        if add_bytes == 0 {
            return Ok(());
        }
        let run_id = lease.run_id;
        let deadline = Instant::now() + wait_timeout;
        let mut clear_priv = ClearPrivilegedOnDrop {
            budget: Arc::clone(self),
            run_id,
            active: false,
        };

        loop {
            if cancel_rx.is_some_and(|rx| *rx.borrow()) {
                return Err(MemoryBudgetError::Cancelled);
            }
            let notified = self.notify.notified();
            {
                let mut st = self.state.lock().expect("budget lock");
                let is_priv = st.active_runs.iter().next().copied() == Some(run_id);
                let my_held = st.held_by_run.get(&run_id).copied().unwrap_or(0);
                let others_held = st.used_bytes.saturating_sub(my_held);
                let blocked_by_priv = st.privileged_waiting.is_some_and(|p| p != run_id);

                let fits = st.used_bytes.saturating_add(add_bytes) <= self.limit_bytes;
                if fits && (!blocked_by_priv || is_priv) {
                    let new_used = st.used_bytes + add_bytes;
                    st.used_bytes = new_used;
                    if new_used > st.peak_bytes {
                        st.peak_bytes = new_used;
                    }
                    *st.held_by_run.entry(run_id).or_insert(0) += add_bytes;
                    lease.bytes += add_bytes;
                    if st.privileged_waiting == Some(run_id) {
                        st.privileged_waiting = None;
                        clear_priv.active = false;
                    }
                    return Ok(());
                }

                // Nobody waits for himself!
                if others_held == 0 || my_held.saturating_add(add_bytes) > self.limit_bytes {
                    return Err(MemoryBudgetError::Exceeded {
                        requested: add_bytes,
                        used: st.used_bytes,
                        limit: self.limit_bytes,
                    });
                }

                // Only the privileged (oldest) active run waits while holding memory.
                // Non-privileged runs fail promptly to release their leases and unblock progress.
                if !is_priv {
                    return Err(MemoryBudgetError::Exceeded {
                        requested: add_bytes,
                        used: st.used_bytes,
                        limit: self.limit_bytes,
                    });
                }

                if st.privileged_waiting != Some(run_id) {
                    st.privileged_waiting = Some(run_id);
                    clear_priv.active = true;
                }
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let used = self.used_bytes();
                return Err(MemoryBudgetError::WaitTimeout {
                    requested: add_bytes,
                    used,
                    limit: self.limit_bytes,
                });
            }

            wait_or_cancel(notified, cancel_rx, rem).await?;
        }
    }

    fn release_bytes(&self, run_id: u64, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut st = self.state.lock().expect("budget lock");
        st.used_bytes = st.used_bytes.saturating_sub(bytes);
        if let Some(entry) = st.held_by_run.get_mut(&run_id) {
            *entry = entry.saturating_sub(bytes);
            if *entry == 0 {
                st.held_by_run.remove(&run_id);
            }
        }
        drop(st);
        self.notify.notify_waiters();
    }
}

/// The outcomes are those of Node.
fn report_wait(since: Instant, refused: Option<&MemoryBudgetError>) {
    let outcome = match refused {
        None => "read",
        Some(MemoryBudgetError::Exceeded { .. }) => "step",
        Some(MemoryBudgetError::WaitTimeout { .. }) => "busy",
        Some(MemoryBudgetError::Cancelled) => "cancelled",
    };
    crate::telemetry::answer_waited(since.elapsed(), outcome);
}

async fn wait_or_cancel(
    notified: tokio::sync::futures::Notified<'_>,
    cancel_rx: Option<&watch::Receiver<bool>>,
    rem: Duration,
) -> Result<(), MemoryBudgetError> {
    if let Some(rx) = cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = async {
                while !*crx.borrow() {
                    if crx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => Err(MemoryBudgetError::Cancelled),
            _ = tokio::time::timeout(rem, notified) => Ok(()),
        }
    } else {
        let _ = tokio::time::timeout(rem, notified).await;
        Ok(())
    }
}

struct ClearPrivilegedOnDrop {
    budget: Arc<MemoryBudget>,
    run_id: u64,
    active: bool,
}

impl Drop for ClearPrivilegedOnDrop {
    fn drop(&mut self) {
        if self.active {
            let mut st = self.budget.state.lock().expect("budget lock");
            if st.privileged_waiting == Some(self.run_id) {
                st.privileged_waiting = None;
            }
            drop(st);
            self.budget.notify.notify_waiters();
        }
    }
}

/// RAII guard unregistering a run from `active_runs` on exit.
pub struct RunBudgetGuard {
    budget: Arc<MemoryBudget>,
    run_id: u64,
}

impl RunBudgetGuard {
    pub fn run_id(&self) -> u64 {
        self.run_id
    }
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }
}

impl Drop for RunBudgetGuard {
    fn drop(&mut self) {
        let mut st = self.budget.state.lock().expect("budget lock");
        st.active_runs.remove(&self.run_id);
        if st.privileged_waiting == Some(self.run_id) {
            st.privileged_waiting = None;
        }
        drop(st);
        self.budget.notify.notify_waiters();
    }
}

/// RAII lease tracking bytes held by one buffer or event sink inside a `MemoryBudget`.
#[derive(Debug)]
pub struct MemoryLease {
    budget: Arc<MemoryBudget>,
    run_id: u64,
    bytes: usize,
}

impl MemoryLease {
    pub fn empty(budget: Arc<MemoryBudget>, run_id: u64) -> Self {
        Self {
            budget,
            run_id,
            bytes: 0,
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    /// Synchronously grow this lease.
    pub fn try_grow(&mut self, add_bytes: usize) -> Result<(), MemoryBudgetError> {
        if add_bytes == 0 {
            return Ok(());
        }
        let extra = self.budget.try_alloc(self.run_id, add_bytes)?;
        self.bytes += extra.bytes;
        std::mem::forget(extra); // bytes transferred directly into `self`
        Ok(())
    }

    /// Adjust lease to match actual retained byte count (shrinking releases immediately).
    pub fn resize(&mut self, new_bytes: usize) -> Result<(), MemoryBudgetError> {
        if new_bytes == self.bytes {
            return Ok(());
        }
        if new_bytes < self.bytes {
            let diff = self.bytes - new_bytes;
            self.bytes = new_bytes;
            self.budget.release_bytes(self.run_id, diff);
            Ok(())
        } else {
            self.try_grow(new_bytes - self.bytes)
        }
    }

    /// Split off `amount` bytes into a separate lease (never double-charges).
    pub fn split_off(&mut self, amount: usize) -> MemoryLease {
        let take = amount.min(self.bytes);
        self.bytes -= take;
        MemoryLease {
            budget: Arc::clone(&self.budget),
            run_id: self.run_id,
            bytes: take,
        }
    }

    /// Allocate a small lease for a detached slice on the same budget/run.
    /// If the tiny detached copy hits the ceiling, returns `None` rather than failing a detach.
    pub fn try_fork_detached(&self, bytes: usize) -> Option<MemoryLease> {
        self.budget.try_alloc(self.run_id, bytes).ok()
    }
}

impl Drop for MemoryLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.release_bytes(self.run_id, self.bytes);
            self.bytes = 0;
        }
    }
}

/// Read Linux cgroup v2 (`memory.max`) or v1 (`memory.limit_in_bytes`) limit.
pub fn read_cgroup_memory_limit() -> Option<usize> {
    for path in [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        if let Ok(txt) = std::fs::read_to_string(path) {
            let trimmed = txt.trim();
            if trimmed == "max" {
                continue;
            }
            if let Ok(val) = trimmed.parse::<u64>() {
                if val > 0 && val < (1u64 << 60) {
                    return Some(val as usize);
                }
            }
        }
    }
    None
}
