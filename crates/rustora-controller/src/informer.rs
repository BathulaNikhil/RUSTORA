//! List/watch informer. Watches are not a durable event queue.

use rustora_core::{ErrorCode, ResourceVersion, Result};
use rustora_state::{ListOptions, StateStore, StoredObject};

const LIST_PAGE_LIMIT: usize = 500;

/// Snapshot of a collection plus the revision that subsequent watches must start after.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub objects: Vec<StoredObject>,
    pub revision: ResourceVersion,
}

/// Lists every page of `prefix`, pinning the first-page revision.
pub async fn list_snapshot(store: &dyn StateStore, prefix: &str) -> Result<Snapshot> {
    let mut objects = Vec::new();
    let mut continue_after_key = None;
    let mut pinned = None;
    loop {
        let page = store
            .list_page(
                prefix,
                ListOptions {
                    limit: LIST_PAGE_LIMIT,
                    revision: pinned,
                    continue_after_key: continue_after_key.clone(),
                },
            )
            .await?;
        if pinned.is_none() {
            pinned = Some(page.revision);
        }
        if let Some(last) = page.objects.last() {
            continue_after_key = Some(last.key.clone());
        }
        let more = page.more;
        objects.extend(page.objects);
        if !more {
            break;
        }
    }
    Ok(Snapshot {
        objects,
        revision: pinned.unwrap_or(ResourceVersion::UNSET),
    })
}

/// Watch start revision is snapshot revision + 1 because etcd `start_revision` is inclusive.
#[must_use]
pub fn watch_start_revision(snapshot: ResourceVersion) -> ResourceVersion {
    ResourceVersion(snapshot.as_u64().saturating_add(1))
}

/// Compaction and stream loss require a full relist.
#[must_use]
pub fn watch_requires_relist(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::FailedPrecondition | ErrorCode::Unavailable | ErrorCode::Timeout
    )
}
