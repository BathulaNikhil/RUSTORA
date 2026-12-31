//! Cross-namespace authorization regression tests for typed catalog lists.
//!
//! A list request authorizes the namespace in the path, so a `continueToken` must never move the
//! read outside that namespace. `payroll` sorts before `team-a`, which makes it reachable by any
//! token that is used as an unchecked etcd range start.
//!
//! Every namespaced catalog kind gets its own module of individually named tests.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use jiff::Timestamp;
use rustora_api::{ApiState, build_router};
use rustora_core::{
    ErrorCode, NODE_OBJECT_KIND, NodeRegistrationInput, NodeResources, NodeSystemInfo, ObjectMeta,
    ResourceVersion, catalog_discovery, create_registered_node,
};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    Role, RoleBinding, RoleRefKind, Subject,
};
use rustora_state::{CompareAndSwap, Keyspace, ListOptions, StateStore};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEAM: &str = "team-a";
const PAYROLL: &str = "payroll";
/// Shares the string prefix `team-a` and sorts before `team-a/`.
const NEIGHBOUR: &str = "team-a-x";
/// Is a string prefix of `team-a` and sorts after `team-a/`.
const SHORT: &str = "team";
/// Sorts after `team-a`.
const LATER: &str = "zeta";

const PAYROLL_NAMES: [&str; 3] = ["payroll-secret-1", "payroll-secret-2", "payroll-secret-3"];
/// Every object that `alice` must not see has one of these markers in its name.
const FOREIGN_MARKERS: [&str; 5] = [
    "payroll-secret",
    "neighbour-secret",
    "short-secret",
    "zeta-secret",
    "sibling-secret",
];
const LARGE_LIMIT: usize = 500;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Kind table
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct KindCase {
    kind: &'static str,
    group: &'static str,
    plural: &'static str,
    /// `NodeWorkload` create is HTTP 501, so it is seeded through the store.
    created_through_api: bool,
    spec: fn() -> Value,
}

impl KindCase {
    fn collection(self, namespace: &str) -> String {
        format!("/api/v1alpha1/namespaces/{namespace}/{}", self.plural)
    }

    fn item(self, namespace: &str, name: &str) -> String {
        format!("{}/{name}", self.collection(namespace))
    }

    fn list_uri(self, namespace: &str, limit: usize, token: Option<&[u8]>) -> String {
        let mut uri = format!("{}?limit={limit}", self.collection(namespace));
        if let Some(token) = token {
            uri.push_str("&continueToken=");
            uri.push_str(&percent_encode(token));
        }
        uri
    }

    fn body(self, namespace: &str, name: &str) -> TestResult<Value> {
        Ok(json!({
            "apiVersion": format!("{}/v1alpha1", self.group),
            "kind": self.kind,
            "metadata": ObjectMeta::new(name, Some(namespace.to_owned()))?,
            "spec": (self.spec)(),
        }))
    }
}

fn pod_spec(restart_policy: &str) -> Value {
    json!({
        "containers": [{ "name": "app", "image": "docker.io/library/busybox:1.36" }],
        "restartPolicy": restart_policy
    })
}

fn template(restart_policy: &str) -> Value {
    json!({
        "metadata": { "labels": { "app": "web" } },
        "spec": pod_spec(restart_policy)
    })
}

fn workload_spec() -> Value {
    pod_spec("Always")
}

fn node_workload_spec() -> Value {
    let mut spec = pod_spec("Always");
    spec["nodeName"] = json!("worker-a");
    spec
}

fn replicated_spec() -> Value {
    json!({
        "replicas": 1,
        "selector": { "matchLabels": { "app": "web" } },
        "template": template("Always")
    })
}

fn deployment_spec() -> Value {
    let mut spec = replicated_spec();
    spec["strategy"] = json!({ "rollingUpdate": { "maxSurge": 1, "maxUnavailable": 0 } });
    spec["revisionHistoryLimit"] = json!(10);
    spec
}

fn daemonset_spec() -> Value {
    json!({
        "selector": { "matchLabels": { "app": "web" } },
        "nodeSelector": { "pool": "batch" },
        "template": template("Always")
    })
}

fn job_spec() -> Value {
    json!({
        "completions": 1,
        "parallelism": 1,
        "backoffLimit": 6,
        "selector": { "matchLabels": { "app": "web" } },
        "template": template("Never")
    })
}

fn cronjob_spec() -> Value {
    json!({
        "schedule": "* * * * *",
        "concurrencyPolicy": "Forbid",
        "jobTemplate": job_spec()
    })
}

fn configmap_spec() -> Value {
    json!({ "data": { "MODE": "prod" } })
}

const WORKLOAD: KindCase = KindCase {
    kind: "Workload",
    group: "workloads.rustora.io",
    plural: "workloads",
    created_through_api: true,
    spec: workload_spec,
};
const NODE_WORKLOAD: KindCase = KindCase {
    kind: "NodeWorkload",
    group: "nodes.rustora.io",
    plural: "nodeworkloads",
    created_through_api: false,
    spec: node_workload_spec,
};
const REPLICASET: KindCase = KindCase {
    kind: "ReplicaSet",
    group: "apps.rustora.io",
    plural: "replicasets",
    created_through_api: true,
    spec: replicated_spec,
};
const DEPLOYMENT: KindCase = KindCase {
    kind: "Deployment",
    group: "apps.rustora.io",
    plural: "deployments",
    created_through_api: true,
    spec: deployment_spec,
};
const JOB: KindCase = KindCase {
    kind: "Job",
    group: "batch.rustora.io",
    plural: "jobs",
    created_through_api: true,
    spec: job_spec,
};
const CRONJOB: KindCase = KindCase {
    kind: "CronJob",
    group: "batch.rustora.io",
    plural: "cronjobs",
    created_through_api: true,
    spec: cronjob_spec,
};
/// First collection in key order, so its keys sort before those of every other kind.
const DAEMONSET: KindCase = KindCase {
    kind: "DaemonSet",
    group: "apps.rustora.io",
    plural: "daemonsets",
    created_through_api: true,
    spec: daemonset_spec,
};
const STATEFULSET: KindCase = KindCase {
    kind: "StatefulSet",
    group: "apps.rustora.io",
    plural: "statefulsets",
    created_through_api: true,
    spec: replicated_spec,
};
const CONFIGMAP: KindCase = KindCase {
    kind: "ConfigMap",
    group: "config.rustora.io",
    plural: "configmaps",
    created_through_api: true,
    spec: configmap_spec,
};

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// Percent-encodes everything except RFC 3986 unreserved bytes, including non-UTF-8 input.
fn percent_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn all_kinds_role(name: &str, namespace: &str) -> Role {
    Role {
        name: name.to_owned(),
        namespace: namespace.to_owned(),
        rules: KINDS
            .iter()
            .map(|case| PolicyRule {
                api_groups: vec![case.group.to_owned()],
                resources: vec![case.plural.to_owned()],
                verbs: vec![
                    Action::Create,
                    Action::Get,
                    Action::List,
                    Action::Update,
                    Action::Delete,
                    Action::Watch,
                ],
            })
            .collect(),
    }
}

fn bind(user: &str, namespace: &str, role_name: &str) -> RoleBinding {
    RoleBinding {
        name: format!("bind-{user}-{namespace}"),
        namespace: namespace.to_owned(),
        role_kind: RoleRefKind::Role,
        role_name: role_name.to_owned(),
        subjects: vec![Subject::user(format!("{user}@rustora.io"))],
    }
}

/// `alice` and `bob` may use `team-a` only, `carol` may use `payroll` only.
fn rbac_policy(alice_is_bound: bool) -> RbacPolicy {
    let mut role_bindings = vec![
        bind("bob", TEAM, "team-a-editor"),
        bind("carol", PAYROLL, "payroll-editor"),
    ];
    if alice_is_bound {
        role_bindings.push(bind("alice", TEAM, "team-a-editor"));
    }
    RbacPolicy {
        roles: vec![
            all_kinds_role("team-a-editor", TEAM),
            all_kinds_role("payroll-editor", PAYROLL),
        ],
        role_bindings,
        cluster_roles: vec![ClusterRole {
            name: "platform-admin".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["*".to_owned()],
                resources: vec!["*".to_owned()],
                verbs: vec![Action::Create, Action::Get, Action::List],
            }],
        }],
        cluster_role_bindings: vec![ClusterRoleBinding {
            name: "bind-admins".to_owned(),
            cluster_role_name: "platform-admin".to_owned(),
            subjects: vec![Subject::group("platform-admins")],
        }],
    }
}

struct Reply {
    status: StatusCode,
    text: String,
    /// `Null` when the body is not JSON.
    json: Value,
}

impl Reply {
    fn items(&self) -> &[Value] {
        self.json["items"].as_array().map_or(&[], Vec::as_slice)
    }

    fn names(&self) -> Vec<&str> {
        self.items()
            .iter()
            .map(|item| item["metadata"]["name"].as_str().unwrap_or("<unnamed>"))
            .collect()
    }

    fn token(&self) -> Option<&str> {
        self.json["continueToken"].as_str()
    }

    fn required_token(&self) -> TestResult<String> {
        Ok(self
            .token()
            .ok_or_else(|| format!("expected a continueToken in: {}", self.text))?
            .to_owned())
    }

    /// Error body without the per-request correlation ID.
    fn error_without_request_id(&self) -> Value {
        let mut body = self.json.clone();
        if let Some(object) = body.as_object_mut() {
            object.remove("requestId");
        }
        body
    }
}

/// UIDs of the `team-a` objects that a list may return. Everything else is foreign.
struct Allowed(BTreeSet<String>);

impl Allowed {
    /// Describes every object in the reply that `team-a` readers must not receive.
    ///
    /// This looks only at the body, never at the status code.
    fn foreign_in(&self, reply: &Reply) -> Vec<String> {
        let mut found: Vec<String> = reply
            .items()
            .iter()
            .filter(|item| {
                item["metadata"]["namespace"] != TEAM
                    || !item["metadata"]["uid"]
                        .as_str()
                        .is_some_and(|uid| self.0.contains(uid))
            })
            .map(|item| {
                format!(
                    "{}/{}",
                    item["metadata"]["namespace"].as_str().unwrap_or("<none>"),
                    item["metadata"]["name"].as_str().unwrap_or("<unnamed>")
                )
            })
            .collect();
        for marker in FOREIGN_MARKERS {
            if reply.text.contains(marker) && !found.iter().any(|entry| entry.contains(marker)) {
                found.push(format!("raw body mentions '{marker}'"));
            }
        }
        found
    }
}

/// Collects findings over many requests so one run documents every attack.
#[derive(Default)]
struct Findings {
    leaks: Vec<String>,
    wrong_status: Vec<String>,
}

impl Findings {
    fn expect_rejected(&mut self, allowed: &Allowed, attack: &str, limit: usize, reply: &Reply) {
        let foreign = allowed.foreign_in(reply);
        if !foreign.is_empty() {
            let shown = foreign
                .iter()
                .take(5)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            self.leaks.push(format!(
                "attack '{attack}' limit={limit} -> HTTP {} leaked {} foreign: {shown}",
                reply.status.as_u16(),
                foreign.len()
            ));
        }
        if reply.status != StatusCode::BAD_REQUEST {
            let detail = if reply.status.is_success() {
                format!("{} items", reply.items().len())
            } else {
                reply.text.chars().take(300).collect()
            };
            self.wrong_status.push(format!(
                "attack '{attack}' limit={limit} -> HTTP {} instead of 400: {detail}",
                reply.status.as_u16()
            ));
        }
    }

    /// Checks leaks first so that a leak is never reported as a mere status mismatch.
    fn assert_clean(&self, kind: &str) {
        assert!(
            self.leaks.is_empty(),
            "{kind}: LEAK REPRODUCED\n  {}\n{kind}: tokens that were not rejected\n  {}",
            self.leaks.join("\n  "),
            self.wrong_status.join("\n  ")
        );
        assert!(
            self.wrong_status.is_empty(),
            "{kind}: no leak, but tokens were not rejected\n  {}",
            self.wrong_status.join("\n  ")
        );
    }
}

struct Harness {
    app: axum::Router,
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    authorizer: Arc<RbacAuthorizer>,
    alice: String,
    bob: String,
    carol: String,
    admin: String,
}

impl Harness {
    async fn start(label: &str) -> TestResult<Self> {
        let metrics = PlatformMetrics::new("phase3-xns");
        let (etcd_store, _cfg) = common::connect_real_etcd(label, metrics.clone()).await?;
        let keyspace = etcd_store.keyspace().clone();
        let store: Arc<dyn StateStore> = Arc::new(etcd_store);
        let oidc = common::TestOidcIssuer::generate()?;
        let user = |name: &str, groups: &[&str]| {
            oidc.issue_token(
                &format!("{name}@rustora.io"),
                groups,
                PrincipalKind::HumanOidc,
                300,
            )
        };
        let authorizer = Arc::new(RbacAuthorizer::new(rbac_policy(true)));
        let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
            .with_authenticator(oidc.authenticator.clone())
            .with_authorizer(authorizer.clone())
            .with_state_store(store.clone(), keyspace.clone());
        Ok(Self {
            app: build_router(state, Duration::from_secs(10)),
            store,
            keyspace,
            authorizer,
            alice: user("alice", &[])?,
            bob: user("bob", &[])?,
            carol: user("carol", &[])?,
            admin: user("admin", &["platform-admins"])?,
        })
    }

    async fn send(&self, request: Request<Body>) -> TestResult<Reply> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY_BYTES).await?;
        Ok(Reply {
            status,
            text: String::from_utf8_lossy(&bytes).into_owned(),
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        })
    }

    async fn get(&self, bearer: Option<&str>, uri: &str) -> TestResult<Reply> {
        let mut request = Request::builder().uri(uri);
        if let Some(bearer) = bearer {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        self.send(request.body(Body::empty())?).await
    }

    async fn list(
        &self,
        bearer: &str,
        case: KindCase,
        namespace: &str,
        limit: usize,
        token: Option<&[u8]>,
    ) -> TestResult<Reply> {
        self.get(Some(bearer), &case.list_uri(namespace, limit, token))
            .await
    }

    fn key(&self, case: KindCase, namespace: &str, name: &str) -> TestResult<String> {
        Ok(self
            .keyspace
            .catalog_resource_key(case.kind, Some(namespace), name)?
            .as_str()
            .to_owned())
    }

    /// Creates one object and returns its UID.
    async fn seed(&self, case: KindCase, namespace: &str, name: &str) -> TestResult<String> {
        let body = case.body(namespace, name)?;
        let stored = if case.created_through_api {
            let reply = self
                .send(
                    Request::builder()
                        .method("POST")
                        .uri(case.collection(namespace))
                        .header(
                            http::header::AUTHORIZATION,
                            format!("Bearer {}", self.admin),
                        )
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))?,
                )
                .await?;
            if reply.status != StatusCode::CREATED {
                return Err(format!(
                    "seeding {} {namespace}/{name} failed: {} {}",
                    case.kind, reply.status, reply.text
                )
                .into());
            }
            reply.json
        } else {
            let key = self
                .keyspace
                .catalog_resource_key(case.kind, Some(namespace), name)?;
            self.store
                .put(
                    &key,
                    serde_json::to_vec(&body)?,
                    CompareAndSwap::MustNotExist,
                )
                .await?;
            body
        };
        Ok(stored["metadata"]["uid"]
            .as_str()
            .ok_or("seeded object has no uid")?
            .to_owned())
    }

    async fn seed_all(
        &self,
        case: KindCase,
        namespace: &str,
        names: &[&str],
    ) -> TestResult<Allowed> {
        let mut uids = BTreeSet::new();
        for name in names {
            uids.insert(self.seed(case, namespace, name).await?);
        }
        Ok(Allowed(uids))
    }

    /// Proves that `payroll` has objects and that the leak detector recognizes them.
    async fn assert_payroll_is_populated(
        &self,
        case: KindCase,
        allowed: &Allowed,
    ) -> TestResult<()> {
        let visible = self
            .list(&self.admin, case, PAYROLL, LARGE_LIMIT, None)
            .await?;
        assert_eq!(visible.status, StatusCode::OK, "{}", visible.text);
        assert_eq!(
            visible.names(),
            PAYROLL_NAMES,
            "{}: payroll must hold objects, otherwise an empty result proves nothing",
            case.kind
        );
        assert_eq!(
            allowed.foreign_in(&visible).len(),
            PAYROLL_NAMES.len(),
            "{}: the leak detector must flag every payroll object",
            case.kind
        );
        Ok(())
    }

    /// Follows tokens to the end and returns the names of every page.
    async fn walk(
        &self,
        case: KindCase,
        limit: usize,
        allowed: &Allowed,
    ) -> TestResult<Vec<Vec<String>>> {
        let mut pages = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..20 {
            let page = self
                .list(
                    &self.alice,
                    case,
                    TEAM,
                    limit,
                    token.as_deref().map(str::as_bytes),
                )
                .await?;
            assert_eq!(
                allowed.foreign_in(&page),
                Vec::<String>::new(),
                "{} limit={limit}",
                case.kind
            );
            assert_eq!(page.status, StatusCode::OK, "{}", page.text);
            pages.push(page.names().into_iter().map(str::to_owned).collect());
            token = page.token().map(str::to_owned);
            if token.is_none() {
                return Ok(pages);
            }
        }
        Err(format!("{} limit={limit}: pagination did not terminate", case.kind).into())
    }
}

// ---------------------------------------------------------------------------------------------
// Scenarios shared by all kinds
// ---------------------------------------------------------------------------------------------

/// A: no token that points into `payroll` may return `payroll` objects through `team-a`.
async fn cross_namespace_token(case: KindCase) -> TestResult {
    let h = Harness::start("xns-token").await?;
    let allowed = h.seed_all(case, TEAM, &["app-1", "app-2", "app-3"]).await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let page1 = h.list(&h.alice, case, TEAM, 1, None).await?;
    assert_eq!(page1.status, StatusCode::OK, "{}", page1.text);
    assert_eq!(page1.names(), ["app-1"]);
    let genuine = page1.required_token()?;
    let revision = page1.json["resourceVersion"]
        .as_u64()
        .ok_or("list has no resourceVersion")?;
    let substituted = genuine.replacen("/namespaces/team-a/", "/namespaces/payroll/", 1);
    assert_ne!(
        genuine, substituted,
        "the token no longer holds a namespace segment; update this attack"
    );
    let replayed = h
        .list(&h.admin, case, PAYROLL, 1, None)
        .await?
        .required_token()?;

    let attacks = [
        ("team-a token with namespace set to payroll", substituted),
        ("admin payroll token replayed on team-a", replayed),
        (
            "constructed key before all payroll objects",
            h.key(case, PAYROLL, "a")?,
        ),
        (
            "kind prefix without a namespace",
            h.keyspace.catalog_kind_prefix(case.kind)?,
        ),
    ];
    let mut findings = Findings::default();
    for (attack, token) in &attacks {
        for limit in [1, LARGE_LIMIT] {
            let reply = h
                .list(&h.alice, case, TEAM, limit, Some(token.as_bytes()))
                .await?;
            findings.expect_rejected(&allowed, attack, limit, &reply);

            // Pinning a revision must not skip the token check.
            let uri = case.list_uri(TEAM, limit, Some(token.as_bytes()));
            let pinned = h
                .get(Some(&h.alice), &format!("{uri}&resourceVersion={revision}"))
                .await?;
            findings.expect_rejected(&allowed, &format!("{attack}, pinned"), limit, &pinned);

            // The path decides the scope even for a caller who may read both namespaces.
            let by_admin = h
                .list(&h.admin, case, TEAM, limit, Some(token.as_bytes()))
                .await?;
            findings.expect_rejected(&allowed, &format!("{attack}, by admin"), limit, &by_admin);
        }
    }
    findings.assert_clean(case.kind);
    Ok(())
}

/// B: the path namespace is authorized on its own, with or without a token.
async fn direct_authorization(case: KindCase) -> TestResult {
    let h = Harness::start("xns-direct").await?;
    let allowed = h.seed_all(case, TEAM, &["app-1", "app-2"]).await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let own_list = h.list(&h.alice, case, TEAM, 1, None).await?;
    assert_eq!(own_list.status, StatusCode::OK, "{}", own_list.text);
    assert_eq!(own_list.names(), ["app-1"]);
    let token = own_list.required_token()?;
    let own_get = h.get(Some(&h.alice), &case.item(TEAM, "app-1")).await?;
    assert_eq!(own_get.status, StatusCode::OK, "{}", own_get.text);
    assert_eq!(own_get.json["metadata"]["name"], "app-1");
    assert_eq!(own_get.json["metadata"]["namespace"], TEAM);

    let existing = case.item(PAYROLL, PAYROLL_NAMES[0]);
    let missing = case.item(PAYROLL, "payroll-secret-404");
    let payroll_uris = [
        case.collection(PAYROLL),
        case.list_uri(PAYROLL, LARGE_LIMIT, Some(token.as_bytes())),
        existing.clone(),
        missing.clone(),
    ];
    for uri in &payroll_uris {
        let denied = h.get(Some(&h.alice), uri).await?;
        assert_eq!(
            allowed.foreign_in(&denied),
            Vec::<String>::new(),
            "alice GET {uri}"
        );
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "alice GET {uri}");
    }
    assert_eq!(
        h.get(Some(&h.alice), &existing)
            .await?
            .error_without_request_id(),
        h.get(Some(&h.alice), &missing)
            .await?
            .error_without_request_id(),
        "a denied get must not reveal whether the object exists"
    );

    let team_uris = [
        case.collection(TEAM),
        case.list_uri(TEAM, 1, Some(token.as_bytes())),
        case.item(TEAM, "app-1"),
    ];
    for uri in payroll_uris.iter().chain(&team_uris) {
        let anonymous = h.get(None, uri).await?;
        assert_eq!(
            allowed.foreign_in(&anonymous),
            Vec::<String>::new(),
            "anonymous GET {uri}"
        );
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "anonymous GET {uri}"
        );
        assert_eq!(anonymous.items(), &[] as &[Value], "anonymous GET {uri}");
    }
    Ok(())
}

/// C: pagination inside one namespace loses nothing, repeats nothing, and stays sorted.
async fn same_namespace_pagination(case: KindCase) -> TestResult {
    let h = Harness::start("xns-pages").await?;
    // Creation order differs from key order. `app-10` sorts before `app-2`.
    let allowed = h
        .seed_all(case, TEAM, &["zz", "app-2", "b.app", "app-10", "app-1"])
        .await?;
    let expected = ["app-1", "app-10", "app-2", "b.app", "zz"];
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.seed_all(
        case,
        NEIGHBOUR,
        &["neighbour-secret-1", "neighbour-secret-2"],
    )
    .await?;
    h.seed_all(case, SHORT, &["short-secret-1", "short-secret-2"])
        .await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    for (limit, page_sizes) in [
        (1, vec![1, 1, 1, 1, 1]),
        (2, vec![2, 2, 1]),
        (LARGE_LIMIT, vec![5]),
    ] {
        let pages = h.walk(case, limit, &allowed).await?;
        assert_eq!(
            pages.iter().map(Vec::len).collect::<Vec<_>>(),
            page_sizes,
            "{} limit={limit}",
            case.kind
        );
        assert_eq!(pages.concat(), expected, "{} limit={limit}", case.kind);
    }
    Ok(())
}

/// D: only a key of the authorized collection is a valid token.
async fn token_tampering(case: KindCase) -> TestResult {
    let h = Harness::start("xns-tamper").await?;
    let allowed = h.seed_all(case, TEAM, &["app-1", "app-2"]).await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.seed(case, NEIGHBOUR, "neighbour-secret-1").await?;
    h.seed(case, LATER, "zeta-secret-1").await?;
    // DaemonSet keys sort before all other kinds. Only DaemonSet itself has no earlier sibling.
    let sibling = if case.kind == DAEMONSET.kind {
        DEPLOYMENT
    } else {
        DAEMONSET
    };
    h.seed(sibling, TEAM, "sibling-secret-1").await?;
    let generic = |name: &str| {
        h.keyspace
            .resource_key("platform.rustora.io", "widgets", Some(TEAM), name)
    };
    h.store
        .put(
            &generic("sibling-secret-widget")?,
            serde_json::to_vec(&json!({ "note": "sibling-secret-widget" }))?,
            CompareAndSwap::MustNotExist,
        )
        .await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let first = h.key(case, TEAM, "app-1")?;
    let prefix = first
        .strip_suffix("app-1")
        .ok_or("unexpected key layout")?
        .to_owned();
    let default_root = format!(
        "/rustora/v1/{}/{}/namespaces/{TEAM}/app-1",
        case.group, case.plural
    );
    let tokens: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("single slash", b"/".to_vec()),
        ("random garbage", b"zq!7#garbage".to_vec()),
        ("base64-looking garbage", b"eyJrIjoiYXBwLTEifQ==".to_vec()),
        ("invalid UTF-8", vec![0xFF, 0xFE]),
        ("NUL byte", vec![0]),
        ("whitespace", b" ".to_vec()),
        ("over 1024 bytes", vec![b'a'; 1025]),
        (
            "over 1024 bytes in the collection",
            format!("{prefix}{}", "a".repeat(1025)).into(),
        ),
        ("collection prefix, empty name", prefix.clone().into()),
        ("uppercase name", format!("{prefix}App-1").into()),
        ("name with slash", format!("{prefix}app/1").into()),
        ("name with trailing slash", format!("{first}/").into()),
        ("name with trailing space", format!("{first} ").into()),
        ("name with trailing NUL", format!("{first}\0").into()),
        ("path traversal", format!("{prefix}../../payroll/x").into()),
        (
            "earlier or sibling kind in team-a",
            h.key(sibling, TEAM, "a")?.into(),
        ),
        ("generic resource key", generic("a")?.as_str().into()),
        ("key of another keyspace root", default_root.into()),
        (
            "namespace sharing a string prefix",
            h.key(case, NEIGHBOUR, "a")?.into(),
        ),
        ("later namespace", h.key(case, LATER, "a")?.into()),
    ];
    let mut findings = Findings::default();
    for (attack, token) in &tokens {
        for limit in [1, LARGE_LIMIT] {
            let reply = h.list(&h.alice, case, TEAM, limit, Some(token)).await?;
            findings.expect_rejected(&allowed, attack, limit, &reply);
        }
    }
    findings.assert_clean(case.kind);
    Ok(())
}

/// D: a rejected token must not work as an existence oracle.
async fn uniform_foreign_token_error(case: KindCase) -> TestResult {
    let h = Harness::start("xns-oracle").await?;
    let allowed = h.seed_all(case, TEAM, &["app-1", "app-2"]).await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let tokens = [
        (
            "existing payroll object",
            h.key(case, PAYROLL, PAYROLL_NAMES[0])?,
        ),
        (
            "missing payroll object",
            h.key(case, PAYROLL, "payroll-secret-404")?,
        ),
        (
            "namespace without objects",
            h.key(case, "nosuch", "payroll-secret-1")?,
        ),
    ];
    let mut findings = Findings::default();
    let mut errors = Vec::new();
    for (attack, token) in &tokens {
        let reply = h
            .list(&h.alice, case, TEAM, LARGE_LIMIT, Some(token.as_bytes()))
            .await?;
        findings.expect_rejected(&allowed, attack, LARGE_LIMIT, &reply);
        errors.push(reply.error_without_request_id());
    }
    findings.assert_clean(case.kind);
    assert_eq!(
        errors[0], errors[1],
        "{}: object existence is visible",
        case.kind
    );
    assert_eq!(
        errors[0], errors[2],
        "{}: namespace existence is visible",
        case.kind
    );
    Ok(())
}

/// D: a token stays valid when its object is gone or the page size changes.
async fn vanished_cursor(case: KindCase) -> TestResult {
    let h = Harness::start("xns-cursor").await?;
    let allowed = h
        .seed_all(case, TEAM, &["app-1", "app-2", "app-3", "app-4"])
        .await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let token = h
        .list(&h.alice, case, TEAM, 1, None)
        .await?
        .required_token()?;
    let deleted = h
        .keyspace
        .catalog_resource_key(case.kind, Some(TEAM), "app-1")?;
    h.store.delete(&deleted, ResourceVersion::UNSET).await?;
    assert_eq!(
        h.get(Some(&h.alice), &case.item(TEAM, "app-1"))
            .await?
            .status,
        StatusCode::NOT_FOUND
    );

    let never_existed = h.key(case, TEAM, "app-2-never-existed")?;
    let expectations: [(&str, &str, usize, &[&str]); 4] = [
        ("deleted object", &token, 1, &["app-2"]),
        ("deleted object", &token, 2, &["app-2", "app-3"]),
        (
            "deleted object",
            &token,
            LARGE_LIMIT,
            &["app-2", "app-3", "app-4"],
        ),
        (
            "object that never existed",
            &never_existed,
            LARGE_LIMIT,
            &["app-3", "app-4"],
        ),
    ];
    for (label, token, limit, names) in expectations {
        let page = h
            .list(&h.alice, case, TEAM, limit, Some(token.as_bytes()))
            .await?;
        assert_eq!(
            allowed.foreign_in(&page),
            Vec::<String>::new(),
            "{} {label} limit={limit}",
            case.kind
        );
        assert_eq!(page.status, StatusCode::OK, "{label}: {}", page.text);
        assert_eq!(page.names(), names, "{} {label} limit={limit}", case.kind);
        assert_eq!(
            page.token().is_some(),
            names.last() != Some(&"app-4"),
            "{} {label} limit={limit}",
            case.kind
        );
    }
    Ok(())
}

/// E: every page is authorized for the caller. A token carries no authority.
async fn revocation_between_pages(case: KindCase) -> TestResult {
    let h = Harness::start("xns-revoke").await?;
    let allowed = h.seed_all(case, TEAM, &["app-1", "app-2", "app-3"]).await?;
    h.seed_all(case, PAYROLL, &PAYROLL_NAMES).await?;
    h.assert_payroll_is_populated(case, &allowed).await?;

    let token = h
        .list(&h.alice, case, TEAM, 1, None)
        .await?
        .required_token()?;
    let page2 = case.list_uri(TEAM, LARGE_LIMIT, Some(token.as_bytes()));

    let before = h.get(Some(&h.alice), &page2).await?;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text);
    assert_eq!(before.names(), ["app-2", "app-3"]);

    let by_carol = h.get(Some(&h.carol), &page2).await?;
    assert_eq!(by_carol.items(), &[] as &[Value], "{}", by_carol.text);
    assert_eq!(by_carol.status, StatusCode::FORBIDDEN);

    h.authorizer.replace_policy(rbac_policy(false))?;

    let after = h.get(Some(&h.alice), &page2).await?;
    assert_eq!(after.items(), &[] as &[Value], "{}", after.text);
    assert!(
        !after.text.contains("app-2") && !after.text.contains("app-3"),
        "{}",
        after.text
    );
    assert_eq!(after.status, StatusCode::FORBIDDEN);

    // bob is still bound, so the denial above comes from the revocation.
    let by_bob = h.get(Some(&h.bob), &page2).await?;
    assert_eq!(allowed.foreign_in(&by_bob), Vec::<String>::new());
    assert_eq!(by_bob.status, StatusCode::OK, "{}", by_bob.text);
    assert_eq!(by_bob.names(), ["app-2", "app-3"]);
    Ok(())
}

/// Declares the tested kinds once and emits one test module per kind.
macro_rules! kind_suites {
    ($($module:ident => $case:ident),+ $(,)?) => {
        const KINDS: &[KindCase] = &[$($case),+];

        $(
            mod $module {
                use super::TestResult;

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn cross_namespace_token_never_returns_payroll() -> TestResult {
                    super::cross_namespace_token(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn direct_authorization_is_enforced() -> TestResult {
                    super::direct_authorization(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn same_namespace_pagination_is_complete() -> TestResult {
                    super::same_namespace_pagination(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn token_tampering_is_rejected() -> TestResult {
                    super::token_tampering(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn foreign_token_error_is_uniform() -> TestResult {
                    super::uniform_foreign_token_error(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn token_survives_deletion_and_limit_change() -> TestResult {
                    super::vanished_cursor(super::$case).await
                }

                #[tokio::test]
                #[ignore = "requires live etcd server; run with -- --include-ignored"]
                async fn revocation_between_pages_is_enforced() -> TestResult {
                    super::revocation_between_pages(super::$case).await
                }
            }
        )+
    };
}

kind_suites! {
    workload => WORKLOAD,
    nodeworkload => NODE_WORKLOAD,
    replicaset => REPLICASET,
    deployment => DEPLOYMENT,
    job => JOB,
    cronjob => CRONJOB,
    daemonset => DAEMONSET,
    statefulset => STATEFULSET,
    configmap => CONFIGMAP,
}

// ---------------------------------------------------------------------------------------------
// Tests that are not per kind
// ---------------------------------------------------------------------------------------------

/// A new namespaced kind must be added to `kind_suites!` before this passes again.
#[test]
fn every_enabled_namespaced_catalog_kind_is_tested() {
    let catalog: BTreeSet<(String, String, String)> = catalog_discovery()
        .into_iter()
        .filter(|entry| entry.namespaced && entry.enabled)
        .map(|entry| (entry.kind, entry.group, entry.plural))
        .collect();
    let tested: BTreeSet<(String, String, String)> = KINDS
        .iter()
        .map(|case| {
            (
                case.kind.to_owned(),
                case.group.to_owned(),
                case.plural.to_owned(),
            )
        })
        .collect();
    assert_eq!(catalog, tested);
    assert_eq!(KINDS.len(), 9);
}

/// Needs no etcd, so a plain `cargo test` also guards the token check for every kind.
///
/// No store is attached: an accepted token gets 503 and a rejected one gets 400 before that.
#[tokio::test]
async fn foreign_tokens_are_rejected_before_store_access() -> TestResult {
    let oidc = common::TestOidcIssuer::generate()?;
    let alice = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let state = ApiState::new(
        "rustora-control-plane",
        HealthRegistry::new(),
        PlatformMetrics::new("phase3-xns-no-store"),
    )
    .with_authenticator(oidc.authenticator.clone())
    .with_authorizer(Arc::new(RbacAuthorizer::new(rbac_policy(true))));
    let app = build_router(state, Duration::from_secs(10));
    let keyspace = Keyspace::default_rustora();

    for case in KINDS.iter().copied() {
        for (namespace, expected) in [
            (TEAM, StatusCode::SERVICE_UNAVAILABLE),
            (PAYROLL, StatusCode::BAD_REQUEST),
            (NEIGHBOUR, StatusCode::BAD_REQUEST),
            (LATER, StatusCode::BAD_REQUEST),
        ] {
            let token = keyspace.catalog_resource_key(case.kind, Some(namespace), "app-1")?;
            let request = Request::builder()
                .uri(case.list_uri(TEAM, 1, Some(token.as_str().as_bytes())))
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?;
            let status = app.clone().oneshot(request).await?.status();
            assert_eq!(status, expected, "{} token in {namespace}", case.kind);
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn store_list_page_rejects_continue_key_outside_prefix() -> TestResult {
    let (store, _cfg) =
        common::connect_real_etcd("xns-store", PlatformMetrics::new("phase3-xns-store")).await?;
    let keyspace = store.keyspace().clone();
    let key = |namespace: &str, name: &str| {
        keyspace.catalog_resource_key(WORKLOAD.kind, Some(namespace), name)
    };
    for (namespace, name) in [
        (PAYROLL, "payroll-secret-1"),
        (NEIGHBOUR, "neighbour-secret-1"),
        (TEAM, "app-1"),
        (TEAM, "app-2"),
        (TEAM, "app-3"),
        (LATER, "zeta-secret-1"),
    ] {
        store
            .put(
                &key(namespace, name)?,
                name.as_bytes().to_vec(),
                CompareAndSwap::MustNotExist,
            )
            .await?;
    }
    let first = key(TEAM, "app-1")?.as_str().to_owned();
    let prefix = first
        .strip_suffix("app-1")
        .ok_or("unexpected key layout")?
        .to_owned();
    let options = |limit: usize, after: Option<String>| ListOptions {
        limit,
        revision: None,
        continue_after_key: after,
    };

    // Keys inside the prefix page normally, including one that does not exist.
    let mut seen = Vec::new();
    let mut after = None;
    for expected_more in [true, true, false] {
        let page = store.list_page(&prefix, options(1, after.clone())).await?;
        assert_eq!(page.objects.len(), 1);
        assert_eq!(page.more, expected_more);
        after = page.objects.last().map(|object| object.key.clone());
        seen.extend(page.objects.into_iter().map(|object| object.key));
    }
    assert_eq!(
        seen,
        ["app-1", "app-2", "app-3"].map(|name| format!("{prefix}{name}"))
    );
    let gap = store
        .list_page(&prefix, options(0, Some(format!("{prefix}app-1-gone"))))
        .await?;
    assert_eq!(gap.objects.len(), 2);

    let outside = [
        ("empty", String::new()),
        ("single slash", "/".to_owned()),
        (
            "earlier namespace",
            key(PAYROLL, "payroll-secret-1")?.as_str().to_owned(),
        ),
        (
            "namespace sharing a string prefix",
            key(NEIGHBOUR, "a")?.as_str().to_owned(),
        ),
        ("later namespace", key(LATER, "a")?.as_str().to_owned()),
        ("kind prefix", keyspace.catalog_kind_prefix(WORKLOAD.kind)?),
        (
            "prefix without trailing slash",
            prefix.trim_end_matches('/').to_owned(),
        ),
        (
            "earlier kind",
            keyspace
                .catalog_resource_key(DAEMONSET.kind, Some(TEAM), "a")?
                .as_str()
                .to_owned(),
        ),
    ];
    let mut accepted = Vec::new();
    for (label, token) in outside {
        match store.list_page(&prefix, options(0, Some(token))).await {
            Err(err) if err.code() == ErrorCode::InvalidArgument => {}
            Err(err) => accepted.push(format!("{label}: wrong error {:?}", err.code())),
            Ok(page) => {
                let foreign: Vec<_> = page
                    .objects
                    .iter()
                    .filter(|object| !object.key.starts_with(&prefix))
                    .map(|object| object.key.as_str())
                    .collect();
                accepted.push(format!(
                    "{label}: accepted, {} objects outside the prefix, first: {:?}",
                    foreign.len(),
                    foreign.iter().take(5).collect::<Vec<_>>()
                ));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "list_page must reject keys outside '{prefix}'\n  {}",
        accepted.join("\n  ")
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cluster_scoped_node_list_is_unaffected() -> TestResult {
    let h = Harness::start("xns-nodes").await?;
    let resources = NodeResources {
        cpu_millicores: 2000,
        memory_bytes: 4 * 1024 * 1024 * 1024,
        ephemeral_storage_bytes: 20 * 1024 * 1024 * 1024,
        max_pods: 50,
    };
    let expected = ["node-a", "node-b", "node-c"];
    for name in expected {
        let uid = Uuid::new_v4();
        let input = NodeRegistrationInput {
            node_uid: uid,
            labels: std::collections::BTreeMap::new(),
            annotations: std::collections::BTreeMap::new(),
            system_info: NodeSystemInfo {
                os: "linux".to_owned(),
                architecture: "x86_64".to_owned(),
                kernel_version: "6.8.0".to_owned(),
                cgroup_version: "v2".to_owned(),
                runtime_name: "containerd".to_owned(),
                runtime_version: "1.7.20".to_owned(),
                agent_version: "0.1.0".to_owned(),
            },
            capacity: resources,
            allocatable: resources,
            conditions: Vec::new(),
        };
        let node = create_registered_node(name, uid, None, &input, Timestamp::now())?;
        let key = h
            .keyspace
            .catalog_resource_key(NODE_OBJECT_KIND, None, name)?;
        h.store
            .put(
                &key,
                serde_json::to_vec(&node)?,
                CompareAndSwap::MustNotExist,
            )
            .await?;
    }
    // Shares the API group with Node and sorts next to it.
    h.seed_all(NODE_WORKLOAD, PAYROLL, &PAYROLL_NAMES).await?;

    let mut seen = Vec::new();
    let mut uri = "/api/v1alpha1/nodes?limit=1".to_owned();
    for page_number in 1..=expected.len() {
        let page = h.get(Some(&h.admin), &uri).await?;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        seen.extend(page.names().into_iter().map(str::to_owned));
        assert_eq!(page.token().is_some(), page_number < expected.len());
        if let Some(token) = page.token() {
            uri = format!(
                "/api/v1alpha1/nodes?limit=1&continueToken={}",
                percent_encode(token.as_bytes())
            );
        }
    }
    assert_eq!(seen, expected);

    let foreign = format!(
        "/api/v1alpha1/nodes?limit=1&continueToken={}",
        percent_encode(h.key(DAEMONSET, PAYROLL, "a")?.as_bytes())
    );
    let rejected = h.get(Some(&h.admin), &foreign).await?;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    let denied = h.get(Some(&h.alice), "/api/v1alpha1/nodes").await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn pinned_resource_version_pages_through_the_snapshot() -> TestResult {
    let h = Harness::start("xns-pinned").await?;
    for case in KINDS.iter().copied() {
        h.seed_all(case, TEAM, &["app-1", "app-3"]).await?;
        let page1 = h.list(&h.alice, case, TEAM, 1, None).await?;
        assert_eq!(page1.names(), ["app-1"], "{}: {}", case.kind, page1.text);
        let token = page1.required_token()?;
        let revision = page1.json["resourceVersion"]
            .as_u64()
            .ok_or("list has no resourceVersion")?;

        h.seed(case, TEAM, "app-2").await?;

        let page2 = case.list_uri(TEAM, LARGE_LIMIT, Some(token.as_bytes()));
        let pinned = h
            .get(
                Some(&h.alice),
                &format!("{page2}&resourceVersion={revision}"),
            )
            .await?;
        assert_eq!(pinned.status, StatusCode::OK, "{}", pinned.text);
        assert_eq!(pinned.names(), ["app-3"], "{}", case.kind);
        assert_eq!(pinned.token(), None, "{}", case.kind);

        // Without the pin the new object is visible, so the snapshot check is meaningful.
        let current = h.get(Some(&h.alice), &page2).await?;
        assert_eq!(current.names(), ["app-2", "app-3"], "{}", case.kind);
    }
    Ok(())
}
