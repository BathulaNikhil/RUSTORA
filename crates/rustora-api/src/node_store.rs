//! Authoritative Node persistence through `StateStore` (`G2D-PRE-02`, `G2D-PRE-07`).

use std::sync::Arc;

use crate::catalog_routes::{decode_stamped, encode_object};
use jiff::Timestamp;
use rustora_core::{
    NODE_CAS_MAX_ATTEMPTS, NODE_OBJECT_KIND, Node, NodeHeartbeatInput, NodeHeartbeatResponse,
    NodePhase, NodeRegistrationInput, NodeRegistrationOutcome, ResourceVersion, Result,
    RustoraError, apply_node_heartbeat, create_registered_node, heartbeat_response,
    mark_node_revoked, reconnect_registered_node, record_outstanding_serial,
    reregister_after_revocation, validate_node_stored,
};
use rustora_security::EnrollmentState;
use rustora_state::{CompareAndSwap, Keyspace, ListOptions, StateStore};

use crate::enrollment_store::EnrollmentService;

/// Loads a stored Node by name.
pub async fn get_node(
    store: &dyn StateStore,
    keyspace: &Keyspace,
    name: &str,
) -> Result<Option<(Node, ResourceVersion)>> {
    let key = keyspace.catalog_resource_key(NODE_OBJECT_KIND, None, name)?;
    let Some(stored) = store.get(&key).await.map_err(map_store_error)? else {
        return Ok(None);
    };
    let node: Node = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_node_stored(&node)?;
    Ok(Some((node, stored.resource_version)))
}

/// Registers or reconnects a node with bounded CAS retries.
pub async fn register_node(
    store: Arc<dyn StateStore>,
    enrollment: &EnrollmentService,
    keyspace: &Keyspace,
    name: &str,
    session_uid: uuid::Uuid,
    serial_hex: Option<String>,
    input: &NodeRegistrationInput,
) -> Result<NodeRegistrationOutcome> {
    input.validate()?;
    if input.node_uid != session_uid {
        return Err(RustoraError::permission_denied(
            "registration nodeUid does not match certificate identity",
        )
        .with_detail("nodeUid", "must match the authenticated worker identity"));
    }
    let key = keyspace.catalog_resource_key(NODE_OBJECT_KIND, None, name)?;
    for _ in 0..NODE_CAS_MAX_ATTEMPTS {
        let now = Timestamp::now();
        match store.get(&key).await.map_err(map_store_error)? {
            None => {
                let node =
                    create_registered_node(name, session_uid, serial_hex.clone(), input, now)?;
                match store
                    .put(&key, encode_object(&node)?, CompareAndSwap::MustNotExist)
                    .await
                {
                    Ok(rv) => {
                        let mut stored = node;
                        stored.metadata.resource_version = rv;
                        return Ok(NodeRegistrationOutcome {
                            node: stored,
                            created: true,
                        });
                    }
                    Err(err) if is_conflict(&err) => {}
                    Err(err) => return Err(map_store_error(err)),
                }
            }
            Some(existing) => {
                let current: Node = decode_stamped(&existing.payload, existing.resource_version)?;
                validate_node_stored(&current)?;
                if current.spec.node_uid != session_uid {
                    return Err(RustoraError::conflict(
                        "node name is bound to a different node_uid",
                    )
                    .with_detail("nodeUid", "must match the existing Node identity"));
                }
                let next = if current
                    .status
                    .as_ref()
                    .is_some_and(|status| status.phase == NodePhase::Revoked)
                {
                    require_new_enrollment_after_revocation(
                        enrollment,
                        &current,
                        name,
                        session_uid,
                        serial_hex.as_deref(),
                    )
                    .await?;
                    reregister_after_revocation(
                        &current,
                        session_uid,
                        serial_hex.clone(),
                        input,
                        now,
                    )?
                } else {
                    reconnect_registered_node(
                        &current,
                        session_uid,
                        serial_hex.clone(),
                        input,
                        now,
                    )?
                };
                match store
                    .put(
                        &key,
                        encode_object(&next)?,
                        CompareAndSwap::ExpectedVersion(existing.resource_version),
                    )
                    .await
                {
                    Ok(rv) => {
                        let mut stored = next;
                        stored.metadata.resource_version = rv;
                        return Ok(NodeRegistrationOutcome {
                            node: stored,
                            created: false,
                        });
                    }
                    Err(err) if is_conflict(&err) => {}
                    Err(err) => return Err(map_store_error(err)),
                }
            }
        }
    }
    Err(RustoraError::conflict(
        "node registration conflicted with a concurrent update",
    ))
}

/// Applies a heartbeat with bounded CAS retries.
pub async fn heartbeat_node(
    store: Arc<dyn StateStore>,
    keyspace: &Keyspace,
    name: &str,
    session_uid: uuid::Uuid,
    input: &NodeHeartbeatInput,
    next_heartbeat_secs: u64,
) -> Result<NodeHeartbeatResponse> {
    input.validate()?;
    if input.node_uid != session_uid {
        return Err(RustoraError::permission_denied(
            "heartbeat nodeUid does not match certificate identity",
        )
        .with_detail("nodeUid", "must match the authenticated worker identity"));
    }
    let key = keyspace.catalog_resource_key(NODE_OBJECT_KIND, None, name)?;
    for _ in 0..NODE_CAS_MAX_ATTEMPTS {
        let now = Timestamp::now();
        let Some(existing) = store.get(&key).await.map_err(map_store_error)? else {
            return Err(RustoraError::not_found(format!(
                "node '{name}' is not registered"
            )));
        };
        let current: Node = decode_stamped(&existing.payload, existing.resource_version)?;
        let next = apply_node_heartbeat(&current, session_uid, input, now)?;
        match store
            .put(
                &key,
                encode_object(&next)?,
                CompareAndSwap::ExpectedVersion(existing.resource_version),
            )
            .await
        {
            Ok(rv) => return Ok(heartbeat_response(&next, rv, next_heartbeat_secs, now)),
            Err(err) if is_conflict(&err) => {}
            Err(err) => return Err(map_store_error(err)),
        }
    }
    Err(RustoraError::conflict(
        "node heartbeat conflicted with a concurrent update",
    ))
}

/// Marks an existing Node `Revoked`. Missing nodes are left absent.
pub async fn revoke_node_if_present(
    store: Arc<dyn StateStore>,
    keyspace: &Keyspace,
    name: &str,
    outstanding_serials: &[String],
) -> Result<()> {
    let key = keyspace.catalog_resource_key(NODE_OBJECT_KIND, None, name)?;
    for _ in 0..NODE_CAS_MAX_ATTEMPTS {
        let Some(existing) = store.get(&key).await.map_err(map_store_error)? else {
            return Ok(());
        };
        let current: Node = decode_stamped(&existing.payload, existing.resource_version)?;
        let mut next = mark_node_revoked(&current, Timestamp::now())?;
        if let Some(status) = next.status.as_mut() {
            for serial in outstanding_serials {
                record_outstanding_serial(status, serial);
            }
        }
        match store
            .put(
                &key,
                encode_object(&next)?,
                CompareAndSwap::ExpectedVersion(existing.resource_version),
            )
            .await
        {
            Ok(_) => return Ok(()),
            Err(err) if is_conflict(&err) => {}
            Err(err) => return Err(map_store_error(err)),
        }
    }
    Err(RustoraError::conflict(
        "node revocation conflicted with a concurrent update",
    ))
}

/// Lists stored Node objects for operator reads.
pub async fn list_nodes(
    store: &dyn StateStore,
    keyspace: &Keyspace,
    limit: usize,
    continue_token: Option<String>,
    resource_version: Option<u64>,
) -> Result<(Vec<Node>, ResourceVersion, Option<String>)> {
    let prefix = keyspace.catalog_kind_prefix(NODE_OBJECT_KIND)?;
    // The token becomes the start of an etcd range, so it must stay inside this collection.
    if continue_token
        .as_deref()
        .is_some_and(|token| !token.starts_with(&prefix))
    {
        return Err(
            RustoraError::invalid_argument("invalid continue token").with_detail(
                "continueToken",
                "must be a token returned by this collection",
            ),
        );
    }
    let page = store
        .list_page(
            &prefix,
            ListOptions {
                limit,
                revision: resource_version.map(ResourceVersion),
                continue_after_key: continue_token,
            },
        )
        .await
        .map_err(map_store_error)?;
    let mut items = Vec::with_capacity(page.objects.len());
    let mut last_key = None;
    for object in page.objects {
        let node: Node = decode_stamped(&object.payload, object.resource_version)?;
        validate_node_stored(&node)?;
        last_key = Some(object.key);
        items.push(node);
    }
    Ok((
        items,
        page.revision,
        if page.more { last_key } else { None },
    ))
}

async fn require_new_enrollment_after_revocation(
    enrollment: &EnrollmentService,
    current: &Node,
    name: &str,
    session_uid: uuid::Uuid,
    serial_hex: Option<&str>,
) -> Result<()> {
    let Some(incoming) = serial_hex.filter(|value| !value.is_empty()) else {
        return Err(revoked_conflict());
    };
    let status = current
        .status
        .as_ref()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    if current.spec.enrollment_serial_hex.as_deref() == Some(incoming)
        || status
            .serials_outstanding_at_revocation
            .iter()
            .any(|serial| serial == incoming)
    {
        return Err(revoked_conflict());
    }
    let issued = enrollment
        .get_issued_certificate_record(incoming)
        .await
        .map_err(map_store_error)?
        .ok_or_else(revoked_conflict)?;
    if issued.node_name != name || issued.node_uid != session_uid {
        return Err(revoked_conflict());
    }
    let record = enrollment
        .get_enrollment_record(issued.enrollment_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(revoked_conflict)?;
    if record.state != EnrollmentState::Issued
        || record.node_name != name
        || record.node_uid != session_uid
        || record.issued_serial_hex.as_deref() != Some(incoming)
    {
        return Err(revoked_conflict());
    }
    let revoked_at = status.revoked_at.unwrap_or(status.last_transition_time);
    if issued.issued_at_unix <= revoked_at.as_second() {
        return Err(revoked_conflict());
    }
    Ok(())
}

fn revoked_conflict() -> RustoraError {
    RustoraError::conflict("node is revoked").with_detail(
        "status.phase",
        "Revoked nodes require a new Issued enrollment before re-registration",
    )
}

fn is_conflict(err: &RustoraError) -> bool {
    matches!(
        err.code(),
        rustora_core::ErrorCode::Conflict | rustora_core::ErrorCode::AlreadyExists
    )
}

fn map_store_error(err: RustoraError) -> RustoraError {
    match err.code() {
        rustora_core::ErrorCode::Unavailable | rustora_core::ErrorCode::Timeout => {
            RustoraError::unavailable("authoritative node store is unavailable")
        }
        _ => err,
    }
}
