//! Modular RUSTORA Linux worker node agent daemon library (`ADR-022`).
//!
//! Strictly decoupled from `rustora-state` (`etcd-client`), `rustora-events`, and PostgreSQL.
//! Modules:
//! - [`config`]: Validated worker daemon configuration and resource reservations.
//! - [`state`]: Atomic local checkpoint store for restart recovery without inventing desired state.
//! - [`executor`]: Bounded concurrent async task supervisor with per-task timeouts.
//! - [`diagnostics`]: Loopback `/healthz`, `/readyz`, and `/metrics` HTTP server.
//! - [`daemon`]: Orchestrated worker daemon startup, supervision, and graceful shutdown.

pub mod client;
pub mod config;
pub mod credentials;
pub mod daemon;
pub mod diagnostics;
pub mod executor;
pub mod heartbeat;
pub mod runtime;
pub mod state;

pub use client::NodeControlPlaneClient;
pub use config::{AgentConfig, ResourceReservationConfig};
pub use credentials::{
    CredentialManager, LiveCredentialStatus, RotationJournal, RotationPhase, StagedCredentialMeta,
};
pub use daemon::{WorkerDaemon, WorkerDaemonHandle};
pub use executor::BoundedTaskExecutor;
pub use heartbeat::run_liveness_loop;
pub use runtime::WorkerRuntime;
pub use state::{AgentCheckpoint, LocalStateStore, atomic_write_private_bytes};
