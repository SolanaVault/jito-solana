//! Admission for Vault scans of at least `BULK_CANDIDATES` candidates.
//!
//! Only one bulk scan runs at a time. At a checkpoint the active scan can
//! yield to a smaller waiting scan while retaining the same bank.
//!
//! A parked scan still pins its root. To limit further delays, a scan parks
//! only after holding its turn for `MIN_TURN`, and no longer once it has
//! spent `MAX_PARKED` parked. At most one scan is parked at a time. A parked
//! scan keeps its `SCANS` permit. With two such permits, the scan holding
//! the turn can always get one once the small scans holding them finish.
//! A waiter that has waited `MAX_WAIT` goes before smaller ones, so a stream
//! of small scans cannot starve a large one.
use {
    std::{
        sync::{
            Arc, Mutex, MutexGuard, PoisonError,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    },
    tokio::sync::Notify,
};

const MIN_TURN: Duration = Duration::from_millis(100);
const MAX_PARKED: Duration = Duration::from_secs(30);
const MAX_WAIT: Duration = Duration::from_secs(60);
// A parked scan polls from a blocking worker. Handing the turn back costs at
// most this much latency.
const PARK_POLL: Duration = Duration::from_millis(2);

pub(super) struct BulkLane {
    state: Mutex<State>,
}

struct State {
    /// A scan holds the turn, or it has been granted and not yet taken.
    busy: bool,
    parked: bool,
    next_ticket: u64,
    waiting: Vec<Waiter>,
}

struct Waiter {
    ticket: u64,
    candidates: usize,
    since: Instant,
    grant: Arc<Grant>,
}

#[derive(Default)]
struct Grant {
    granted: AtomicBool,
    notify: Notify,
}

impl State {
    /// The waiter that goes next: the oldest overdue waiter, otherwise the
    /// smallest, the oldest among equals.
    fn next(&self, now: Instant) -> Option<usize> {
        self.waiting
            .iter()
            .enumerate()
            .min_by_key(|(_, waiter)| {
                let overdue = now.saturating_duration_since(waiter.since) >= MAX_WAIT;
                (
                    !overdue,
                    if overdue { 0 } else { waiter.candidates },
                    waiter.ticket,
                )
            })
            .map(|(index, _)| index)
    }

    /// Pass the turn to the next waiter, or free the lane.
    fn release(&mut self, now: Instant) {
        match self.next(now) {
            Some(index) => {
                let waiter = self.waiting.swap_remove(index);
                waiter.grant.granted.store(true, Ordering::Release);
                waiter.grant.notify.notify_one();
            }
            None => self.busy = false,
        }
    }

    /// Remove a waiter. `false` means it was already granted the turn.
    fn withdraw(&mut self, ticket: u64) -> bool {
        let Some(index) = self.waiting.iter().position(|w| w.ticket == ticket) else {
            return false;
        };
        self.waiting.swap_remove(index);
        true
    }
}

impl BulkLane {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                busy: false,
                parked: false,
                next_ticket: 0,
                waiting: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Nothing panics while the lock is held. Never wedge bulk scans on poison.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for the turn. Dropping the future gives up the place in the queue,
    /// or passes the turn on if it was granted in the meantime.
    pub(super) async fn admit(&self, candidates: usize) -> BulkTurn<'_> {
        let (ticket, grant) = {
            let mut state = self.lock();
            let ticket = state.next_ticket;
            state.next_ticket += 1;
            if !state.busy {
                state.busy = true;
                return BulkTurn::new(self, ticket, candidates);
            }
            let grant = Arc::<Grant>::default();
            state.waiting.push(Waiter {
                ticket,
                candidates,
                since: Instant::now(),
                grant: Arc::clone(&grant),
            });
            (ticket, grant)
        };
        let mut pending = Pending {
            lane: self,
            ticket,
            armed: true,
        };
        // `notify_one` stores a permit, so a grant between the check and the
        // await is not lost.
        while !grant.granted.load(Ordering::Acquire) {
            grant.notify.notified().await;
        }
        pending.armed = false;
        BulkTurn::new(self, ticket, candidates)
    }
}

/// Cleans up after an `admit` future dropped while waiting.
struct Pending<'a> {
    lane: &'a BulkLane,
    ticket: u64,
    armed: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self.lane.lock();
        if !state.withdraw(self.ticket) {
            // Granted but never taken.
            state.release(Instant::now());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Cancelled;

#[derive(Debug)]
pub(super) struct Handover {
    /// Candidates of the scan that received the turn.
    pub(super) to: usize,
    pub(super) parked: Duration,
}

/// The right to run a bulk scan. Dropping it passes the turn on.
pub(super) struct BulkTurn<'a> {
    lane: &'a BulkLane,
    ticket: u64,
    candidates: usize,
    since: Instant,
    parked: Duration,
    parks: u32,
    held: bool,
}

impl<'a> BulkTurn<'a> {
    fn new(lane: &'a BulkLane, ticket: u64, candidates: usize) -> Self {
        Self {
            lane,
            ticket,
            candidates,
            since: Instant::now(),
            parked: Duration::ZERO,
            parks: 0,
            held: true,
        }
    }

    pub(super) fn parks(&self) -> u32 {
        self.parks
    }

    pub(super) fn parked(&self) -> Duration {
        self.parked
    }

    /// From the blocking scan worker, at a checkpoint: if the next waiter is
    /// smaller, hand it the turn and block until the turn comes back. The
    /// worker keeps its bank and root pin while parked. `Ok(None)`: no
    /// hand-over. `Err`: cancelled while parked. The turn is then either
    /// given up or held, and dropping this passes it on.
    pub(super) fn hand_over(
        &mut self,
        cancelled: impl Fn() -> bool,
    ) -> Result<Option<Handover>, Cancelled> {
        let started = Instant::now();
        if !self.held
            || started.saturating_duration_since(self.since) < MIN_TURN
            || self.parked >= MAX_PARKED
        {
            return Ok(None);
        }
        let (to, grant) = {
            let mut state = self.lane.lock();
            if state.parked {
                return Ok(None);
            }
            let Some(next) = state.next(started) else {
                return Ok(None);
            };
            let to = state.waiting[next].candidates;
            if to >= self.candidates {
                return Ok(None);
            }
            // Release before queueing, so the turn goes to that smaller scan.
            state.release(started);
            state.parked = true;
            let grant = Arc::<Grant>::default();
            state.waiting.push(Waiter {
                ticket: self.ticket,
                candidates: self.candidates,
                since: started,
                grant: Arc::clone(&grant),
            });
            (to, grant)
        };
        self.held = false;
        while !grant.granted.load(Ordering::Acquire) {
            if cancelled() {
                let mut state = self.lane.lock();
                state.parked = false;
                // Granted in the meantime: hold it, so drop passes it on.
                self.held = !state.withdraw(self.ticket);
                return Err(Cancelled);
            }
            std::thread::sleep(PARK_POLL);
        }
        self.lane.lock().parked = false;
        self.held = true;
        let resumed = Instant::now();
        let parked = resumed.saturating_duration_since(started);
        self.parked += parked;
        self.parks += 1;
        self.since = resumed;
        Ok(Some(Handover { to, parked }))
    }
}

impl Drop for BulkTurn<'_> {
    fn drop(&mut self) {
        if self.held {
            self.lane.lock().release(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::{future::Future, pin::pin, sync::atomic::AtomicUsize},
        tokio::{sync::mpsc, time::timeout},
    };

    const LIMIT: Duration = Duration::from_secs(10);

    fn lane() -> &'static BulkLane {
        Box::leak(Box::new(BulkLane::new()))
    }

    fn waiting(lane: &BulkLane) -> usize {
        lane.lock().waiting.len()
    }

    fn idle(lane: &BulkLane) -> bool {
        let state = lane.lock();
        !state.busy && !state.parked && state.waiting.is_empty()
    }

    async fn until(condition: impl Fn() -> bool) {
        timeout(LIMIT, async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("condition not reached");
    }

    /// Ready to hand over: held for longer than `MIN_TURN`.
    fn seasoned(mut turn: BulkTurn<'static>) -> BulkTurn<'static> {
        turn.since = Instant::now().checked_sub(MIN_TURN).unwrap();
        turn
    }

    /// Queue a scan that records its turn and holds it for `hold`.
    async fn queue(
        lane: &'static BulkLane,
        candidates: usize,
        hold: Duration,
        order: mpsc::UnboundedSender<usize>,
    ) {
        let before = waiting(lane);
        tokio::spawn(async move {
            let turn = lane.admit(candidates).await;
            order.send(candidates).unwrap();
            tokio::time::sleep(hold).await;
            drop(turn);
        });
        until(|| waiting(lane) == before + 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_smallest_waiting_scan_goes_next() {
        let lane = lane();
        let first = lane.admit(65_536).await;
        let (order, mut turns) = mpsc::unbounded_channel();
        // Enqueue out of size order.
        for candidates in [131_072, 16_384, 32_768] {
            queue(lane, candidates, Duration::from_millis(5), order.clone()).await;
        }
        drop(first);
        let mut got = Vec::new();
        for _ in 0..3 {
            got.push(timeout(LIMIT, turns.recv()).await.unwrap().unwrap());
        }
        assert_eq!(got, [16_384, 32_768, 131_072]);
        until(|| idle(lane)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_overdue_waiter_goes_before_smaller_ones() {
        let lane = lane();
        let first = lane.admit(1).await;
        let (order, mut turns) = mpsc::unbounded_channel();
        queue(lane, 131_072, Duration::ZERO, order.clone()).await;
        queue(lane, 16_384, Duration::ZERO, order.clone()).await;
        {
            let mut state = lane.lock();
            let big = state
                .waiting
                .iter_mut()
                .find(|w| w.candidates == 131_072)
                .unwrap();
            big.since = big.since.checked_sub(MAX_WAIT).unwrap();
        }
        drop(first);
        assert_eq!(turns.recv().await, Some(131_072));
        assert_eq!(turns.recv().await, Some(16_384));
        until(|| idle(lane)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_long_scan_hands_its_turn_to_a_smaller_one_and_resumes() {
        let lane = lane();
        let mut large = seasoned(lane.admit(131_072).await);
        assert!(large.hand_over(|| false).unwrap().is_none(), "nobody waits");
        let (order, mut turns) = mpsc::unbounded_channel();
        queue(lane, 32_768, Duration::from_millis(30), order).await;
        let (handover, large) = tokio::task::spawn_blocking(move || {
            let handover = large.hand_over(|| false);
            (handover, large)
        })
        .await
        .unwrap();
        let handover = handover.unwrap().expect("handed over");
        assert_eq!(handover.to, 32_768);
        assert!(handover.parked >= Duration::from_millis(30));
        assert_eq!(turns.recv().await, Some(32_768));
        assert!(large.held);
        assert_eq!(large.parks(), 1);
        assert_eq!(large.parked(), handover.parked);
        {
            let state = lane.lock();
            assert!(state.busy && !state.parked && state.waiting.is_empty());
        }
        drop(large);
        assert!(idle(lane));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_hand_over_to_a_larger_scan_early_over_budget_or_while_another_is_parked() {
        let lane = lane();
        let (order, _turns) = mpsc::unbounded_channel();

        let mut small = seasoned(lane.admit(32_768).await);
        queue(lane, 131_072, Duration::ZERO, order.clone()).await;
        assert!(
            small.hand_over(|| false).unwrap().is_none(),
            "larger waiter"
        );
        drop(small);
        until(|| idle(lane)).await;

        let mut large = lane.admit(131_072).await;
        queue(lane, 16_384, Duration::ZERO, order.clone()).await;
        assert!(
            large.hand_over(|| false).unwrap().is_none(),
            "before MIN_TURN"
        );
        large.since = Instant::now().checked_sub(MIN_TURN).unwrap();
        large.parked = MAX_PARKED;
        assert!(large.hand_over(|| false).unwrap().is_none(), "budget spent");
        large.parked = Duration::ZERO;
        lane.lock().parked = true;
        assert!(
            large.hand_over(|| false).unwrap().is_none(),
            "another parked"
        );
        lane.lock().parked = false;
        drop(large);
        until(|| idle(lane)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_waiter_leaves_the_queue_without_taking_the_turn() {
        let lane = lane();
        let first = lane.admit(1).await;
        let waiter = tokio::spawn(async move {
            let _turn = lane.admit(2).await;
            unreachable!("aborted while waiting");
        });
        until(|| waiting(lane) == 1).await;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(waiting(lane), 0);
        drop(first);
        assert!(idle(lane));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_granted_turn_dropped_before_it_is_taken_passes_on() {
        let lane = lane();
        let first = lane.admit(1).await;
        let (order, mut turns) = mpsc::unbounded_channel();
        {
            let mut granted = pin!(lane.admit(2));
            // Poll once to join the queue.
            assert!(
                timeout(Duration::from_millis(5), granted.as_mut())
                    .await
                    .is_err()
            );
            queue(lane, 3, Duration::ZERO, order).await;
            drop(first);
            assert!(lane.lock().waiting.iter().all(|w| w.candidates != 2));
        }
        assert_eq!(timeout(LIMIT, turns.recv()).await.unwrap(), Some(3));
        until(|| idle(lane)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_scan_cancelled_while_parked_withdraws() {
        let lane = lane();
        let large = seasoned(lane.admit(131_072).await);
        let holding = Arc::new(AtomicBool::new(true));
        let small = {
            let holding = Arc::clone(&holding);
            tokio::spawn(async move {
                let _turn = lane.admit(32_768).await;
                while holding.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
        };
        until(|| waiting(lane) == 1).await;
        let polls = Arc::new(AtomicUsize::new(0));
        let (result, large) = {
            let polls = Arc::clone(&polls);
            tokio::task::spawn_blocking(move || {
                let mut large = large;
                // The smaller scan holds its turn until cancellation.
                let result = large.hand_over(|| polls.fetch_add(1, Ordering::Relaxed) >= 5);
                (result, large)
            })
            .await
            .unwrap()
        };
        assert_eq!(result.unwrap_err(), Cancelled);
        assert!(!large.held);
        {
            let state = lane.lock();
            assert!(state.busy && !state.parked && state.waiting.is_empty());
        }
        drop(large);
        holding.store(false, Ordering::Release);
        small.await.unwrap();
        assert!(idle(lane));
    }

    #[test]
    fn the_admit_future_is_send() {
        fn send(_: impl Future + Send) {}
        send(lane().admit(1));
    }
}
