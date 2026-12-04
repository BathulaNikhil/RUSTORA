//! RUSTORA Control Plane Event Engine (`ADR-021`).
//!
//! Delivers correlated resource-change and leadership events with:
//! - Strict per-`partition_key` FIFO ordering per consumer.
//! - Bounded exponential backoff retry on transient consumer failures.
//! - Immediate dead-letter isolation on permanent or exhausted failures.
//! - Prometheus metrics for publication, delivery, retry, and dead-letter counts.

pub mod engine;
pub mod types;

pub use engine::{
    ConsumerConfig, ConsumerError, DeadLetterRecord, DeadLetterSink, EventConsumer, EventEngine,
    TracingDeadLetterSink,
};
pub use types::{DomainEvent, EventType};
