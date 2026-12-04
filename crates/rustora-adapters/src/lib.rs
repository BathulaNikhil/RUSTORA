//! Replaceable infrastructure integration adapter contracts (`ADR-004`, `ADR-006`, `ADR-009`).
//!
//! Core RUSTORA orchestration logic MUST interact with container runtimes, networking,
//! storage, and cloud/infrastructure providers exclusively through these versioned contracts:
//! - [`runtime`]: CRI boundary (initial candidate: `containerd`; preserving `CRI-O` portability)
//! - [`network`]: CNI boundary (primary candidate: `Cilium`; alternative: `Calico`)
//! - [`storage`]: CSI boundary (initial candidate: `Longhorn`; generic CSI support)
//! - [`provider`]: Universal deployment boundary (AWS, Azure, GCP, on-prem, bare metal, VM, edge)
//!
//! Concrete adapter implementations belong to Phases 2, 5, 6, and 11 after version matrices
//! (`UD-02`..`UD-05`, `UD-09`) are validated. No fake/stub production adapters exist here.

pub mod network;
pub mod provider;
pub mod runtime;
pub mod storage;

use std::future::Future;
use std::pin::Pin;

/// Object-safe boxed future alias for async adapter contracts.
pub type AdapterFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
