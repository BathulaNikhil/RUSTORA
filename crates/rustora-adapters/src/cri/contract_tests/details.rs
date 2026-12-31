//! Combined inspection and filtered lists, through the client.

use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::{
    Fault, Fixture, RuntimeError, RuntimeOperation, TestResult, category, offline, online,
};
use crate::cri::ownership::{labels_for_container, labels_for_sandbox, workload_of};
use crate::cri::proto;
use crate::cri::testing::MOCK_EPOCH;
use crate::inspection::{ContainerFilter, ReportedNetwork, SandboxFilter};
use crate::runtime::{ContainerState, ContainerSummary, SandboxState, SandboxStatus};
use crate::spec::{ContainerId, ImageId, PodSandboxSpec, SandboxId, SandboxIdentity};

const NODE: &str = "worker-01";
const MARK: &str = "hunter2XYZ";

fn hex(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn sandbox_id(digit: char) -> Result<SandboxId, RuntimeError> {
    SandboxId::new(hex(digit))
}

fn container_id(digit: char) -> Result<ContainerId, RuntimeError> {
    ContainerId::new(hex(digit))
}

fn image() -> String {
    format!("sha256:{}", hex('e'))
}

fn spec(namespace: &str, name: &str, uid_digit: char) -> PodSandboxSpec {
    let identity = SandboxIdentity {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        uid: format!("0f8fad5b-d9cb-469f-a165-70867728950{uid_digit}"),
        attempt: 1,
    };
    PodSandboxSpec::new(identity, 7, "web-0")
}

fn web() -> PodSandboxSpec {
    spec("default", "web", 'a')
}

fn sandbox(digit: char, spec: &PodSandboxSpec) -> proto::PodSandbox {
    proto::PodSandbox {
        id: hex(digit),
        metadata: Some(proto::PodSandboxMetadata {
            name: spec.identity.name.clone(),
            uid: spec.identity.uid.clone(),
            namespace: spec.identity.namespace.clone(),
            attempt: spec.identity.attempt,
        }),
        created_at: MOCK_EPOCH,
        labels: labels_for_sandbox(NODE, spec),
        ..proto::PodSandbox::default()
    }
}

fn container(digit: char, inside: char, spec: &PodSandboxSpec, name: &str) -> proto::Container {
    proto::Container {
        id: hex(digit),
        pod_sandbox_id: hex(inside),
        metadata: Some(proto::ContainerMetadata {
            name: name.to_owned(),
            attempt: 2,
        }),
        created_at: MOCK_EPOCH,
        image_ref: image(),
        labels: labels_for_container(NODE, spec, name),
        ..proto::Container::default()
    }
}

fn status_of(entry: &proto::Container) -> proto::ContainerStatus {
    proto::ContainerStatus {
        id: entry.id.clone(),
        metadata: entry.metadata.clone(),
        state: entry.state,
        created_at: entry.created_at,
        image_ref: entry.image_ref.clone(),
        labels: entry.labels.clone(),
        ..proto::ContainerStatus::default()
    }
}

fn put_sandbox(fixture: &Fixture, entry: proto::PodSandbox) {
    fixture.mock.add_sandbox(&entry.id.clone(), entry);
}

fn put_container(fixture: &Fixture, entry: proto::Container) {
    fixture.mock.add_container(&entry.id.clone(), entry);
}

/// Sandbox `a` with the container `c`.
fn populated() -> Result<Fixture, RuntimeError> {
    let fixture = online(|_| {})?;
    put_sandbox(&fixture, sandbox('a', &web()));
    put_container(&fixture, container('c', 'a', &web(), "proxy"));
    Ok(fixture)
}

#[tokio::test(start_paused = true)]
async fn sandbox_details_report_handler_and_network() -> TestResult {
    let fixture = populated()?;
    let id = sandbox_id('a')?;
    let details = fixture.client.sandbox_details(&id).await?;
    assert_eq!(
        details.status,
        fixture.client.pod_sandbox_status(&id).await?
    );
    assert_eq!(details.runtime_handler, None);
    assert_eq!(details.network, Some(ReportedNetwork::Pod));
    assert_eq!(details.addresses, Vec::<IpAddr>::new());

    fixture.mock.set_sandbox_handler(id.as_str(), "runc");
    fixture.mock.set_sandbox_network(id.as_str(), 2);
    fixture
        .mock
        .set_sandbox_ips(id.as_str(), &["10.0.0.2", "fd00::2", "10.0.0.2"]);
    let details = fixture.client.sandbox_details(&id).await?;
    assert_eq!(details.runtime_handler.as_deref(), Some("runc"));
    assert_eq!(details.network, Some(ReportedNetwork::Host));
    let expected: [IpAddr; 2] = ["10.0.0.2".parse()?, "fd00::2".parse()?];
    assert_eq!(details.addresses, expected);

    // A mode that RUSTORA never uses is not guessed.
    fixture.mock.set_sandbox_network(id.as_str(), 99);
    assert_eq!(fixture.client.sandbox_details(&id).await?.network, None);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn container_details_in_every_state() -> TestResult {
    let fixture = populated()?;
    let id = container_id('c')?;
    fixture.mock.set_sandbox_handler(&hex('a'), "runc");
    for (number, state) in [
        (0, ContainerState::Created),
        (1, ContainerState::Running),
        (2, ContainerState::Exited),
        (3, ContainerState::Unknown),
        (42, ContainerState::Unknown),
    ] {
        fixture
            .mock
            .change_container(id.as_str(), |entry| entry.state = number);
        let mut entry = container('c', 'a', &web(), "proxy");
        entry.state = number;
        fixture
            .mock
            .script_container_status(Some(proto::ContainerStatus {
                started_at: MOCK_EPOCH + 10,
                finished_at: MOCK_EPOCH + 20,
                exit_code: 9,
                reason: "Error".to_owned(),
                message: format!("password={MARK}"),
                log_path: format!("/var/log/{MARK}"),
                annotations: [(MARK.to_owned(), MARK.to_owned())].into(),
                ..status_of(&entry)
            }));
        let details = fixture.client.container_details(&id).await?;
        assert_eq!(details.status.state, state);
        assert_eq!(details.sandbox.id, sandbox_id('a')?);
        assert_eq!(details.runtime_handler.as_deref(), Some("runc"));
        assert_eq!(details.image_id, Some(ImageId::new(image())?));
        assert!(details.status.created_at.is_some() && details.status.started_at.is_some());
        let exit = (state == ContainerState::Exited).then_some(9);
        assert_eq!(details.status.exit_code, exit);
        assert_eq!(details.status.finished_at.is_some(), exit.is_some());
        assert_eq!(details.status.reason, "Error");
        assert!(!format!("{details:?}").contains(MARK), "{details:?}");
        let filters = fixture.mock.take_container_filters();
        assert_eq!(
            filters.first().map(|filter| filter.id.clone()),
            Some(hex('c'))
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn container_details_take_the_image_id_from_real_fields() -> TestResult {
    let fixture = populated()?;
    let id = container_id('c')?;
    let digest = format!("docker.io/library/busybox@sha256:{}", hex('d'));
    let entry = container('c', 'a', &web(), "proxy");

    // containerd 1.7 and 2.0 report a digest in the status and the ID in the list.
    fixture
        .mock
        .script_container_status(Some(proto::ContainerStatus {
            image_ref: digest.clone(),
            ..status_of(&entry)
        }));
    let details = fixture.client.container_details(&id).await?;
    assert_eq!(details.status.image_id, None);
    assert_eq!(details.status.image_ref, digest);
    assert_eq!(details.image_id, Some(ImageId::new(image())?));

    fixture
        .mock
        .script_container_status(Some(proto::ContainerStatus {
            image_id: format!("sha256:{}", hex('f')),
            ..status_of(&entry)
        }));
    let result = fixture.client.container_details(&id).await.map(drop);
    assert_eq!(category(&result), "internal");

    fixture
        .mock
        .change_container(id.as_str(), |entry| entry.image_ref = digest.clone());
    assert_eq!(fixture.client.container_details(&id).await?.image_id, None);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn details_refuse_missing_and_foreign_objects() -> TestResult {
    let fixture = populated()?;
    let mut foreign_sandbox = sandbox('f', &web());
    foreign_sandbox.labels = labels_for_sandbox(MARK, &web());
    put_sandbox(&fixture, foreign_sandbox);
    let mut foreign_container = container('d', 'f', &web(), "proxy");
    foreign_container.labels = labels_for_container(MARK, &web(), "proxy");
    put_container(&fixture, foreign_container);
    fixture.mock.ignore_filters();
    let client = &fixture.client;

    let checks = [
        (
            client.sandbox_details(&sandbox_id('0')?).await.map(drop),
            "not_found",
        ),
        (
            client
                .container_details(&container_id('0')?)
                .await
                .map(drop),
            "not_found",
        ),
        (
            client.sandbox_details(&sandbox_id('f')?).await.map(drop),
            "not_managed",
        ),
        (
            client
                .container_details(&container_id('d')?)
                .await
                .map(drop),
            "not_managed",
        ),
        // An ID of the other kind of object.
        (
            client.sandbox_details(&sandbox_id('c')?).await.map(drop),
            "not_found",
        ),
        (
            client
                .container_details(&container_id('a')?)
                .await
                .map(drop),
            "not_found",
        ),
    ];
    for (result, expected) in checks {
        assert_eq!(category(&result), expected, "{result:?}");
        assert!(!format!("{result:?}").contains(MARK), "{result:?}");
    }
    for malformed in ["", "abc", &hex('A'), "../a"] {
        assert!(SandboxId::new(malformed).is_err());
        assert!(ContainerId::new(malformed).is_err());
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cross_sandbox_references_are_refused() -> TestResult {
    let fixture = populated()?;
    let other = spec("default", "db", 'b');
    put_sandbox(&fixture, sandbox('b', &other));
    put_container(&fixture, container('1', 'b', &web(), "stray"));
    let mut newer = web();
    newer.generation = 8;
    put_sandbox(&fixture, sandbox('2', &newer));
    put_container(&fixture, container('3', '2', &web(), "stale"));
    let mut foreign = sandbox('f', &web());
    foreign.labels = labels_for_sandbox("worker-02", &web());
    put_sandbox(&fixture, foreign);
    put_container(&fixture, container('4', 'f', &web(), "guest"));
    let client = &fixture.client;

    for (digit, expected) in [
        ('1', "failed_precondition"),
        ('3', "failed_precondition"),
        ('4', "not_managed"),
    ] {
        let result = client
            .container_details(&container_id(digit)?)
            .await
            .map(drop);
        assert_eq!(category(&result), expected, "{digit}: {result:?}");
    }
    for (digit, expected) in [
        ('b', "failed_precondition"),
        ('f', "not_managed"),
        ('0', "not_found"),
    ] {
        let filter = ContainerFilter {
            sandbox: Some(sandbox_id(digit)?),
            ..ContainerFilter::default()
        };
        let result = client.list_containers_where(&filter).await.map(drop);
        assert_eq!(category(&result), expected, "{digit}: {result:?}");
    }
    Ok(())
}

fn sandbox_digits(list: &[SandboxStatus]) -> String {
    list.iter()
        .filter_map(|entry| entry.id.as_str().chars().next())
        .collect()
}

fn container_digits(list: &[ContainerSummary]) -> String {
    list.iter()
        .filter_map(|entry| entry.id.as_str().chars().next())
        .collect()
}

fn sandbox_case(change: impl FnOnce(&mut SandboxFilter)) -> SandboxFilter {
    let mut filter = SandboxFilter::default();
    change(&mut filter);
    filter
}

fn container_case(change: impl FnOnce(&mut ContainerFilter)) -> ContainerFilter {
    let mut filter = ContainerFilter::default();
    change(&mut filter);
    filter
}

fn with_filters(ignore: bool) -> Result<Fixture, RuntimeError> {
    let fixture = online(|_| {})?;
    if ignore {
        fixture.mock.ignore_filters();
    }
    Ok(fixture)
}

#[tokio::test(start_paused = true)]
async fn sandbox_filters_combine_and_keep_a_stable_order() -> TestResult {
    let db = spec("shop", "db", 'b');
    let only = |digit| sandbox_id(digit).map(|id| sandbox_case(|f| f.id = Some(id)));
    let ready = |state| sandbox_case(|f| f.state = Some(state));
    let cases = [
        (SandboxFilter::default(), "231"),
        (only('2')?, "2"),
        (only('9')?, ""),
        (only('0')?, ""),
        (ready(SandboxState::Ready), "31"),
        (ready(SandboxState::NotReady), "2"),
        (
            sandbox_case(|f| f.namespace = Some("default".to_owned())),
            "31",
        ),
        (
            sandbox_case(|f| f.workload = Some(workload_of(&web().identity))),
            "1",
        ),
        (
            SandboxFilter {
                id: Some(sandbox_id('2')?),
                state: Some(SandboxState::NotReady),
                namespace: Some("shop".to_owned()),
                workload: Some(workload_of(&db.identity)),
            },
            "2",
        ),
        (
            sandbox_case(|f| {
                f.state = Some(SandboxState::Ready);
                f.namespace = Some("shop".to_owned());
            }),
            "",
        ),
    ];
    for ignore in [false, true] {
        let fixture = with_filters(ignore)?;
        let client = &fixture.client;
        assert_eq!(
            client
                .list_sandboxes_where(&SandboxFilter::default())
                .await?,
            []
        );
        let mut late = sandbox('1', &web());
        late.created_at += 2;
        let mut stopped = sandbox('2', &db);
        stopped.state = 1;
        let mut foreign = sandbox('9', &web());
        foreign.labels = labels_for_sandbox("worker-02", &web());
        for entry in [
            late,
            stopped,
            foreign,
            sandbox('3', &spec("default", "api", 'c')),
        ] {
            put_sandbox(&fixture, entry);
        }
        for (filter, expected) in &cases {
            let listed = client.list_sandboxes_where(filter).await?;
            assert_eq!(sandbox_digits(&listed), *expected, "{filter:?}");
        }
        for sent in fixture.mock.take_sandbox_filters() {
            let label = |key: &str| sent.label_selector.get(key).map(String::as_str);
            assert_eq!(label("io.rustora.managed"), Some("true"));
            assert_eq!(label("io.rustora.node"), Some(NODE));
        }
    }
    Ok(())
}

fn container_cases() -> Result<Vec<(ContainerFilter, &'static str)>, RuntimeError> {
    let db = spec("shop", "db", 'b');
    let only = |digit| container_id(digit).map(|id| container_case(|f| f.id = Some(id)));
    let state = |state| container_case(|f| f.state = Some(state));
    Ok(vec![
        (ContainerFilter::default(), "23451"),
        (only('3')?, "3"),
        (only('9')?, ""),
        (
            ContainerFilter {
                sandbox: Some(sandbox_id('a')?),
                ..ContainerFilter::default()
            },
            "21",
        ),
        (state(ContainerState::Created), "5"),
        (state(ContainerState::Running), "31"),
        (state(ContainerState::Exited), "2"),
        (state(ContainerState::Unknown), "4"),
        (
            container_case(|f| f.namespace = Some("shop".to_owned())),
            "345",
        ),
        (container_case(|f| f.name = Some("app".to_owned())), "31"),
        (
            container_case(|f| f.workload = Some(workload_of(&db.identity))),
            "345",
        ),
        (
            ContainerFilter {
                id: Some(container_id('1')?),
                sandbox: Some(sandbox_id('a')?),
                state: Some(ContainerState::Running),
                namespace: Some("default".to_owned()),
                workload: Some(workload_of(&web().identity)),
                name: Some("app".to_owned()),
            },
            "1",
        ),
        (
            ContainerFilter {
                id: Some(container_id('1')?),
                sandbox: Some(sandbox_id('b')?),
                ..ContainerFilter::default()
            },
            "",
        ),
    ])
}

#[tokio::test(start_paused = true)]
async fn unscoped_container_list_keeps_only_this_node() -> TestResult {
    for ignore in [false, true] {
        let fixture = with_filters(ignore)?;
        put_sandbox(&fixture, sandbox('a', &web()));
        put_container(&fixture, container('1', 'a', &web(), "app"));
        let mut foreign = container('9', 'a', &web(), "app");
        foreign.labels = labels_for_container("worker-02", &web(), "app");
        put_container(&fixture, foreign);
        let mut unlabeled = container('8', 'a', &web(), "bare");
        unlabeled.labels.clear();
        put_container(&fixture, unlabeled);
        let mut guest = sandbox('f', &web());
        guest.labels = labels_for_sandbox("worker-02", &web());
        put_sandbox(&fixture, guest);
        put_container(&fixture, container('4', 'f', &web(), "guest"));
        let listed = fixture
            .client
            .list_containers_where(&ContainerFilter::default())
            .await?;
        assert_eq!(container_digits(&listed), "1");
        let owned = sandbox_id('a')?;
        assert!(listed.iter().all(|entry| entry.sandbox_id == owned));
        let by_name = ContainerFilter {
            name: Some("app".to_owned()),
            ..ContainerFilter::default()
        };
        assert_eq!(
            container_digits(&fixture.client.list_containers_where(&by_name).await?),
            "1"
        );
        assert_eq!(
            category(
                &fixture
                    .client
                    .container_details(&container_id('4')?)
                    .await
                    .map(drop)
            ),
            "not_managed"
        );
        assert_eq!(
            category(
                &fixture
                    .client
                    .container_details(&container_id('9')?)
                    .await
                    .map(drop)
            ),
            "not_managed"
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn container_filters_combine_and_keep_a_stable_order() -> TestResult {
    let db = spec("shop", "db", 'b');
    let cases = container_cases()?;
    for ignore in [false, true] {
        let fixture = with_filters(ignore)?;
        let client = &fixture.client;
        assert_eq!(
            client
                .list_containers_where(&ContainerFilter::default())
                .await?,
            []
        );
        fixture.mock.take_container_filters();
        put_sandbox(&fixture, sandbox('a', &web()));
        put_sandbox(&fixture, sandbox('b', &db));
        for (digit, inside, owner, name, state) in [
            ('1', 'a', web(), "app", 1),
            ('2', 'a', web(), "side", 2),
            ('3', 'b', db.clone(), "app", 1),
            ('4', 'b', db.clone(), "odd", 77),
            ('5', 'b', db.clone(), "new", 0),
        ] {
            let mut entry = container(digit, inside, &owner, name);
            entry.state = state;
            if digit == '1' {
                entry.created_at += 5;
            }
            put_container(&fixture, entry);
        }
        let mut foreign = container('9', 'a', &web(), "app");
        foreign.labels = labels_for_container("worker-02", &web(), "app");
        put_container(&fixture, foreign);
        for (filter, expected) in &cases {
            let listed = client.list_containers_where(filter).await?;
            assert_eq!(container_digits(&listed), *expected, "{filter:?}");
            let sent = fixture.mock.take_container_filters();
            let [sent] = sent.as_slice() else {
                return Err(format!("{sent:?}").into());
            };
            let node = sent.label_selector.get("io.rustora.node");
            assert_eq!(node.map(String::as_str), Some(NODE));
            let undefined = matches!(filter.state, None | Some(ContainerState::Unknown));
            assert_eq!(sent.state.is_none(), undefined);
        }
    }
    Ok(())
}
#[tokio::test(start_paused = true)]
async fn malformed_filters_send_nothing() -> TestResult {
    let fixture = populated()?;
    let workload = workload_of(&web().identity);
    let mut bad_uid = workload.clone();
    bad_uid.uid = MARK.to_owned();
    let sandboxes = [
        SandboxFilter {
            namespace: Some(MARK.to_owned()),
            ..SandboxFilter::default()
        },
        SandboxFilter {
            namespace: Some(String::new()),
            ..SandboxFilter::default()
        },
        SandboxFilter {
            workload: Some(bad_uid.clone()),
            ..SandboxFilter::default()
        },
        SandboxFilter {
            namespace: Some("shop".to_owned()),
            workload: Some(workload.clone()),
            ..SandboxFilter::default()
        },
    ];
    for filter in sandboxes {
        let result = fixture.client.list_sandboxes_where(&filter).await.map(drop);
        assert_eq!(category(&result), "invalid_spec", "{result:?}");
        assert!(!format!("{result:?}").contains(MARK));
    }
    let containers = [
        ContainerFilter {
            name: Some(format!("../{MARK}")),
            ..ContainerFilter::default()
        },
        ContainerFilter {
            namespace: Some("a/b".to_owned()),
            ..ContainerFilter::default()
        },
        ContainerFilter {
            sandbox: Some(sandbox_id('a')?),
            workload: Some(bad_uid),
            ..ContainerFilter::default()
        },
    ];
    for filter in containers {
        let result = fixture
            .client
            .list_containers_where(&filter)
            .await
            .map(drop);
        assert_eq!(category(&result), "invalid_spec", "{result:?}");
        assert!(!format!("{result:?}").contains(MARK));
    }
    assert_eq!(fixture.network.opened(), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn details_of_an_unavailable_runtime_are_errors() -> TestResult {
    let fixture = offline(|_| {})?;
    let client = &fixture.client;
    let results = [
        client.sandbox_details(&sandbox_id('a')?).await.map(drop),
        client
            .container_details(&container_id('c')?)
            .await
            .map(drop),
        client
            .list_sandboxes_where(&SandboxFilter::default())
            .await
            .map(drop),
        client
            .list_containers_where(&ContainerFilter::default())
            .await
            .map(drop),
    ];
    for result in results {
        assert!(result.is_err(), "{result:?}");
    }

    // One deadline covers all three reads.
    let fixture = populated()?;
    fixture
        .mock
        .script(RuntimeOperation::ContainerStatus, [Fault::HANG]);
    let started = Instant::now();
    let result = fixture
        .client
        .container_details(&container_id('c')?)
        .await
        .map(drop);
    assert_eq!(result, Err(RuntimeError::DeadlineExceeded));
    assert!(started.elapsed() <= Duration::from_secs(31));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn malformed_details_are_refused() -> TestResult {
    let fixture = populated()?;
    let client = &fixture.client;
    let (sandbox_ref, container_ref) = (sandbox_id('a')?, container_id('c')?);

    fixture.mock.script_sandbox_status(None);
    let result = client.sandbox_details(&sandbox_ref).await.map(drop);
    assert_eq!(category(&result), "internal");

    for ips in [
        &[MARK][..],
        &["10.0.0.1/24"][..],
        &["10.0.0.1"; 9][..],
        &["256.0.0.1"][..],
        &["gg::1"][..],
    ] {
        fixture.mock.set_sandbox_ips(sandbox_ref.as_str(), ips);
        let result = client.sandbox_details(&sandbox_ref).await.map(drop);
        assert_eq!(category(&result), "internal", "{ips:?}");
        assert!(!format!("{result:?}").contains(MARK));
    }
    fixture.mock.set_sandbox_ips(sandbox_ref.as_str(), &[]);
    fixture
        .mock
        .set_sandbox_handler(sandbox_ref.as_str(), &format!("/{MARK}"));
    let result = client.sandbox_details(&sandbox_ref).await.map(drop);
    assert_eq!(category(&result), "internal");
    assert!(!format!("{result:?}").contains(MARK));
    fixture.mock.set_sandbox_handler(sandbox_ref.as_str(), "");

    fixture.mock.script_container_status(None);
    let result = client.container_details(&container_ref).await.map(drop);
    assert_eq!(category(&result), "internal");

    let other = container('c', 'a', &web(), "renamed");
    fixture
        .mock
        .script_container_status(Some(status_of(&other)));
    let result = client.container_details(&container_ref).await.map(drop);
    assert_eq!(category(&result), "internal");

    let ours = container('c', 'a', &web(), "proxy");
    fixture
        .mock
        .script_container_status(Some(proto::ContainerStatus {
            metadata: None,
            ..status_of(&ours)
        }));
    let result = client.container_details(&container_ref).await.map(drop);
    assert_eq!(category(&result), "not_managed");

    fixture
        .mock
        .change_container(container_ref.as_str(), |entry| {
            entry.pod_sandbox_id = MARK.to_owned();
        });
    let result = client.container_details(&container_ref).await.map(drop);
    assert_eq!(category(&result), "internal");
    assert!(!format!("{result:?}").contains(MARK));
    Ok(())
}
