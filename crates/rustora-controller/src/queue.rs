//! Bounded, coalescing reconciliation queue.

use std::collections::{HashSet, VecDeque};

/// Result of attempting to enqueue a reconcile key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueResult {
    Queued,
    Coalesced,
    Overflow,
}

/// In-memory work queue. Overflow requires a full relist; the queue is not durable.
#[derive(Debug)]
pub struct WorkQueue {
    pending: VecDeque<String>,
    queued: HashSet<String>,
    capacity: usize,
}

impl WorkQueue {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            pending: VecDeque::new(),
            queued: HashSet::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn enqueue(&mut self, key: String) -> EnqueueResult {
        if self.queued.contains(&key) {
            return EnqueueResult::Coalesced;
        }
        if self.pending.len() >= self.capacity {
            return EnqueueResult::Overflow;
        }
        self.queued.insert(key.clone());
        self.pending.push_back(key);
        EnqueueResult::Queued
    }

    pub fn pop(&mut self) -> Option<String> {
        let key = self.pending.pop_front()?;
        self.queued.remove(&key);
        Some(key)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.queued.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_duplicates_and_bounds_capacity() {
        let mut queue = WorkQueue::new(2);
        assert_eq!(queue.enqueue("a".to_owned()), EnqueueResult::Queued);
        assert_eq!(queue.enqueue("a".to_owned()), EnqueueResult::Coalesced);
        assert_eq!(queue.enqueue("b".to_owned()), EnqueueResult::Queued);
        assert_eq!(queue.enqueue("c".to_owned()), EnqueueResult::Overflow);
        assert_eq!(queue.pop().as_deref(), Some("a"));
        assert_eq!(queue.enqueue("c".to_owned()), EnqueueResult::Queued);
    }
}
