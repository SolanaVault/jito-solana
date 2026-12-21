//! Protocol v10 orders queued requests by descending priority and then by arrival time.

use std::{
    cmp::{Ordering, Reverse},
    collections::BinaryHeap,
    sync::{Condvar, Mutex},
    time::Duration,
};

struct Queued<T> {
    key: (u64, Reverse<u64>),
    item: T,
}

impl<T> PartialEq for Queued<T> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl<T> Eq for Queued<T> {}

impl<T> PartialOrd for Queued<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Queued<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key.cmp(&other.key)
    }
}

struct QueueState<T> {
    heap: BinaryHeap<Queued<T>>,
    next_seq: u64,
}

/// A bounded multi-consumer priority queue.
pub struct PriorityQueue<T> {
    state: Mutex<QueueState<T>>,
    ready: Condvar,
    capacity: usize,
}

impl<T> PriorityQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                heap: BinaryHeap::new(),
                next_seq: 0,
            }),
            ready: Condvar::new(),
            capacity,
        }
    }

    /// Queue `item`, or hand it back when the queue is full.
    pub fn try_push(&self, priority: u64, item: T) -> Result<(), T> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.heap.len() >= self.capacity {
            return Err(item);
        }
        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.heap.push(Queued {
            key: (priority, Reverse(seq)),
            item,
        });
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    /// Take the highest-priority item, waiting at most `timeout` for one.
    pub fn pop_timeout(&self, timeout: Duration) -> Option<T> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (mut state, _) = self
            .ready
            .wait_timeout_while(state, timeout, |state| state.heap.is_empty())
            .unwrap_or_else(|p| p.into_inner());
        state.heap.pop().map(|queued| queued.item)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.state.lock().unwrap().heap.len()
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::sync::Arc};

    #[test]
    fn pops_the_highest_priority_first_then_in_arrival_order() {
        let queue = PriorityQueue::new(16);
        for (priority, name) in [
            (1, "first"),
            (0, "low"),
            (0, "low2"),
            (20, "high"),
        ] {
            queue.try_push(priority, name).unwrap();
        }
        queue.try_push(1, "second").unwrap();
        let order: Vec<_> = std::iter::from_fn(|| queue.pop_timeout(Duration::ZERO)).collect();
        assert_eq!(order, ["high", "first", "second", "low", "low2"]);
    }

    #[test]
    fn a_full_queue_hands_the_item_back() {
        let queue = PriorityQueue::new(2);
        queue.try_push(0, 1).unwrap();
        queue.try_push(0, 2).unwrap();
        assert_eq!(queue.try_push(9, 3), Err(3));
        assert_eq!(queue.len(), 2);
    }

    #[test]
    fn a_waiting_consumer_wakes_on_push_and_times_out_on_none() {
        let queue = Arc::new(PriorityQueue::new(4));
        assert_eq!(queue.pop_timeout(Duration::from_millis(5)), None::<u32>);
        let consumer = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.pop_timeout(Duration::from_secs(10)))
        };
        std::thread::sleep(Duration::from_millis(5));
        queue.try_push(3, 7).unwrap();
        assert_eq!(consumer.join().unwrap(), Some(7));
    }
}
