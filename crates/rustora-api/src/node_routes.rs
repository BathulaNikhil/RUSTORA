//! Typed operator Node list/get routes (`G2D-PRE-08`).

use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::StatusCode;
use rustora_core::{
    CatalogListRequest, NODE_OBJECT_KIND, Node, ResourceVersion, Result, RustoraError,
    validate_catalog_list_request, validate_dns_subdomain,
};
use rustora_security::{Action, PrincipalKind, ResourceRef};
use serde::{Deserialize, Serialize};

use crate::catalog_routes::sanitize_store_error;
use crate::node_store::{get_node, list_nodes};
use crate::rest::{
    ApiState, enforce_authn_authz, error_response, extract_request_id, record_response_metrics,
    require_state_store,
};

const NODE_COLLECTION_ROUTE: &str = "/api/v1alpha1/nodes";
const NODE_ITEM_ROUTE: &str = "/api/v1alpha1/nodes/{name}";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeListQuery {
    limit: Option<usize>,
    continue_token: Option<String>,
    resource_version: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NodeListResponse {
    resource_version: ResourceVersion,
    items: Vec<Node>,
    #[serde(skip_serializing_if = "Option::is_none")]
    continue_token: Option<String>,
}

/// Mounts OIDC/RBAC operator Node reads. These paths are not worker mTLS routes.
pub fn node_operator_routes() -> Router<ApiState> {
    Router::new()
        .route(NODE_COLLECTION_ROUTE, get(list_operator_nodes))
        .route(NODE_ITEM_ROUTE, get(get_operator_node))
}

fn node_resource(name: Option<String>) -> ResourceRef {
    ResourceRef {
        api_group: "nodes.rustora.io".to_owned(),
        resource: "nodes".to_owned(),
        namespace: None,
        name,
    }
}

async fn list_operator_nodes(
    State(state): State<ApiState>,
    Query(query): Query<NodeListQuery>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match list_operator_nodes_inner(&state, query, &headers, &request_id).await {
        Ok(list) => {
            record_response_metrics(
                &state,
                "GET",
                NODE_COLLECTION_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(list)).into_response()
        }
        Err(err) => error_response(
            &state,
            "GET",
            NODE_COLLECTION_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn list_operator_nodes_inner(
    state: &ApiState,
    query: NodeListQuery,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<NodeListResponse> {
    let principal = enforce_authn_authz(
        state,
        headers,
        request_id,
        Action::List,
        node_resource(None),
    )
    .await?;
    if principal.kind == PrincipalKind::WorkerNode {
        return Err(RustoraError::permission_denied(
            "worker principals cannot list cluster nodes",
        ));
    }
    let limit = validate_catalog_list_request(&CatalogListRequest {
        limit: query.limit,
        continue_token: query.continue_token.clone(),
        resource_version: query.resource_version,
    })?;
    let store = require_state_store(state)?;
    let (items, resource_version, continue_token) = list_nodes(
        store.as_ref(),
        &state.keyspace,
        limit,
        query.continue_token,
        query.resource_version,
    )
    .await?;
    Ok(NodeListResponse {
        resource_version,
        items,
        continue_token,
    })
}

async fn get_operator_node(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match get_operator_node_inner(&state, &name, &headers, &request_id).await {
        Ok(node) => {
            record_response_metrics(
                &state,
                "GET",
                NODE_ITEM_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(node)).into_response()
        }
        Err(err) => error_response(
            &state,
            "GET",
            NODE_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn get_operator_node_inner(
    state: &ApiState,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<Node> {
    validate_dns_subdomain(name, "metadata.name")?;
    let principal = enforce_authn_authz(
        state,
        headers,
        request_id,
        Action::Get,
        node_resource(Some(name.to_owned())),
    )
    .await?;
    if principal.kind == PrincipalKind::WorkerNode {
        return Err(RustoraError::permission_denied(
            "worker principals cannot get cluster nodes",
        ));
    }
    let _ = NODE_OBJECT_KIND;
    let store = require_state_store(state)?;
    let (node, _) = get_node(store.as_ref(), &state.keyspace, name)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("node '{name}' not found")))?;
    Ok(node)
}
