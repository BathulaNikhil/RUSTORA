//! Deadlines, cancellation, retries, limits and reconnects.

use std::time::Duration;

use tokio::time::Instant;
use tonic::{Request, Status};

use super::{
    Fault, Fixture, IMAGE, OFFERED, RuntimeError, RuntimeOperation, TestResult, category, online,
    unknown_removal,
};
use crate::cri::error_map::connect_failure;
use crate::cri::proto::VersionRequest;

const SECOND: Duration = Duration::from_secs(1);
/// Timers have a resolution of one millisecond.
const TIMER_SLACK: Duration = Duration::from_millis(10);

fn assert_elapsed(started: Instant, expected: Duration) {
    let elapsed = started.elapsed();
    assert!(
        elapsed >= expected && elapsed <= expected + TIMER_SLACK,
        "took {elapsed:?} instead of {expected:?}"
    );
}

fn untrusted() -> RuntimeError {
    RuntimeError::UntrustedSocket {
        path: "/run/test.sock".to_owned(),
        reason: "test".to_owned(),
    }
}

fn missing() -> RuntimeError {
    RuntimeError::SocketMissing {
        path: "/run/test.sock".to_owned(),
    }
}

#[tokio::test(start_paused = true)]
async fn deadline_covers_queue_connect_retry_and_rpc() -> TestResult {
    let fixture = online(|config| {
        config.max_concurrent_operations = 1;
        config.operation_timeout = 10 * SECOND;
    })?;
    fixture.network.set_open_delay(SECOND);
    fixture.mock.script(
        RuntimeOperation::ListImages,
        [Fault::Delay(3 * SECOND), Fault::unavailable(), Fault::HANG],
    );
    let first = fixture.spawn(RuntimeOperation::ListImages);
    fixture.received(RuntimeOperation::ListImages, 1).await?;

    // Queues for 3 s, fails, waits, connects for 1 s and then hangs.
    let started = Instant::now();
    let result = fixture.call(RuntimeOperation::ListImages).await;
    assert_eq!(result, Err(RuntimeError::DeadlineExceeded));
    assert_elapsed(started, 10 * SECOND);
    assert_eq!(first.await?, Ok(()));
    assert_eq!(fixture.mock.calls(RuntimeOperation::ListImages), 3);
    assert_eq!(fixture.network.opened(), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn deadline_is_never_reported_as_cancelled() -> TestResult {
    let fixture = online(|config| {
        config.operation_timeout = 10 * SECOND;
        config.pull_timeout = 20 * SECOND;
    })?;
    for operation in OFFERED {
        fixture.mock.script(operation, [Fault::HANG]);
        // A removal first reads the image and the containers, which are calls of their own.
        let before = fixture.mock.calls(operation);
        let started = Instant::now();
        let result = fixture.call(operation).await;
        let (expected, limit) = match operation {
            // The request was sent, so the image may be gone.
            RuntimeOperation::RemoveImage => (unknown_removal(), 10 * SECOND),
            RuntimeOperation::PullImage => (RuntimeError::DeadlineExceeded, 20 * SECOND),
            _ => (RuntimeError::DeadlineExceeded, 10 * SECOND),
        };
        assert_eq!(result, Err(expected), "{operation}");
        assert_elapsed(started, limit);
        assert_eq!(fixture.mock.calls(operation) - before, 1, "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn probe_has_its_own_deadline() -> TestResult {
    let fixture = online(|config| config.probe_timeout = 2 * SECOND)?;
    fixture
        .mock
        .script(RuntimeOperation::Version, [Fault::HANG]);
    let started = Instant::now();
    let ready = fixture.client.readiness().await?;
    assert_elapsed(started, 2 * SECOND);
    assert!(!ready.connected);
    assert_eq!(ready.detail, "deadline_exceeded");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn change_that_waits_for_a_reconnect_was_not_made() -> TestResult {
    let fixture = online(|config| {
        config.max_concurrent_operations = 1;
        config.connect_timeout = 5 * SECOND;
        config.operation_timeout = 5 * SECOND;
        config.queue_timeout = 5 * SECOND;
    })?;
    // Holds the only permit for 1 s on a connection of its own. So the removal starts late,
    // and its deadline comes before the connect timeout.
    fixture
        .mock
        .script(RuntimeOperation::ListImages, [Fault::Delay(SECOND)]);
    let first = fixture.spawn(RuntimeOperation::ListImages);
    fixture.received(RuntimeOperation::ListImages, 1).await?;
    let connections = fixture.client.executor().connections();
    connections.invalidate(connections.get().await?.generation);
    let current = connections.get().await?.generation;

    // The current connection dies unnoticed. `tonic` reopens it when it is needed.
    fixture.network.set_open_delay(60 * SECOND);
    fixture.network.drop_newest_connection();
    let started = Instant::now();
    let result = fixture.call(RuntimeOperation::RemoveImage).await;
    assert_eq!(result, Err(RuntimeError::DeadlineExceeded));
    assert_elapsed(started, 5 * SECOND);
    assert_eq!(first.await?, Ok(()));
    assert_eq!(fixture.network.opened(), current + 1);
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancel_while_queued() -> TestResult {
    let fixture = online(|config| config.max_concurrent_operations = 1)?;
    fixture
        .mock
        .script(RuntimeOperation::ListImages, [Fault::HANG]);
    let running = fixture.spawn(RuntimeOperation::ListImages);
    fixture.received(RuntimeOperation::ListImages, 1).await?;
    let queued = fixture.spawn(RuntimeOperation::RemoveImage);
    tokio::time::sleep(SECOND).await;
    assert!(!queued.is_finished());

    let started = Instant::now();
    fixture.client.shutdown();
    assert_eq!(queued.await?, Err(RuntimeError::Cancelled));
    assert_eq!(running.await?, Err(RuntimeError::Cancelled));
    assert_elapsed(started, Duration::ZERO);
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancel_in_backoff() -> TestResult {
    let fixture = online(|config| {
        config.retry_policy.initial_backoff_ms = 10_000;
        config.retry_policy.max_backoff_ms = 10_000;
    })?;
    fixture
        .mock
        .script(RuntimeOperation::ListImages, [Fault::unavailable()]);
    let call = fixture.spawn(RuntimeOperation::ListImages);
    fixture.received(RuntimeOperation::ListImages, 1).await?;
    tokio::time::sleep(SECOND).await;
    assert!(!call.is_finished());

    let started = Instant::now();
    fixture.client.shutdown();
    assert_eq!(call.await?, Err(RuntimeError::Cancelled));
    assert_elapsed(started, Duration::ZERO);
    assert_eq!(fixture.mock.calls(RuntimeOperation::ListImages), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancel_in_flight() -> TestResult {
    for operation in OFFERED {
        let fixture = online(|_| {})?;
        fixture.mock.script(operation, [Fault::HANG]);
        let call = fixture.spawn(operation);
        fixture.received(operation, 1).await?;

        let started = Instant::now();
        fixture.client.shutdown();
        let expected = if operation == RuntimeOperation::RemoveImage {
            unknown_removal()
        } else {
            RuntimeError::Cancelled
        };
        assert_eq!(call.await?, Err(expected), "{operation}");
        assert_elapsed(started, Duration::ZERO);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancel_while_connecting() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.network.set_open_delay(3 * SECOND);
    let call = fixture.spawn(RuntimeOperation::RemoveImage);
    tokio::time::sleep(SECOND).await;
    assert_eq!(fixture.network.opened(), 1);

    let started = Instant::now();
    fixture.client.shutdown();
    assert_eq!(call.await?, Err(RuntimeError::Cancelled));
    assert_elapsed(started, Duration::ZERO);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn shutdown_rejects_new_calls() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.client.shutdown();
    for operation in OFFERED {
        assert_eq!(
            fixture.call(operation).await,
            Err(RuntimeError::Cancelled),
            "{operation}"
        );
    }
    assert_eq!(
        fixture.client.readiness().await,
        Err(RuntimeError::Cancelled)
    );
    assert_eq!(fixture.network.opened(), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn many_first_callers_open_one_connection() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.network.set_open_delay(SECOND);
    let calls: Vec<_> = (0..20)
        .map(|_| fixture.spawn(RuntimeOperation::ListImages))
        .collect();
    for call in calls {
        assert_eq!(call.await?, Ok(()));
    }
    assert_eq!(fixture.network.opened(), 1);
    assert_eq!(fixture.client.executor().connections().established(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn abandoned_first_caller_does_not_block_others() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.network.set_open_delay(SECOND);
    let first = fixture.spawn(RuntimeOperation::ListImages);
    tokio::time::sleep(SECOND / 2).await;
    first.abort();
    assert!(first.await.is_err_and(|err| err.is_cancelled()));

    let started = Instant::now();
    assert_eq!(fixture.call(RuntimeOperation::ListImages).await, Ok(()));
    assert_elapsed(started, SECOND / 2);
    assert_eq!(fixture.network.opened(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn one_failed_attempt_reaches_every_waiter() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.network.set_open_delay(SECOND);
    fixture.network.fail_open([untrusted()]);
    let connections = fixture.client.executor().connections();
    let (first, second, third) =
        tokio::join!(connections.get(), connections.get(), connections.get());
    for result in [first, second, third] {
        assert_eq!(
            result.map(|connection| connection.generation),
            Err(untrusted())
        );
    }
    assert_eq!(fixture.network.opened(), 1);
    assert_eq!(connections.established(), 0);
    assert!(connections.get().await.is_ok());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn late_failure_keeps_newer_connection() -> TestResult {
    let fixture = online(|_| {})?;
    let connections = fixture.client.executor().connections();
    let old = connections.get().await?.generation;
    connections.invalidate(old);
    let new = connections.get().await?.generation;
    assert_ne!(old, new);
    connections.invalidate(old);
    assert_eq!(connections.get().await?.generation, new);
    assert_eq!(fixture.network.opened(), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn client_reconnects_after_server_restart() -> TestResult {
    let fixture = online(|_| {})?;
    assert_eq!(fixture.call(RuntimeOperation::ListImages).await, Ok(()));
    fixture.network.stop_server();
    let result = fixture.call(RuntimeOperation::ListImages).await;
    assert_eq!(category(&result), "runtime_unavailable");
    assert_eq!(fixture.mock.calls(RuntimeOperation::ListImages), 1);

    fixture.network.serve(&fixture.mock, true, true);
    assert_eq!(fixture.call(RuntimeOperation::ListImages).await, Ok(()));
    assert_eq!(fixture.client.executor().connections().established(), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn read_only_retry_is_bounded() -> TestResult {
    let fixture = online(|_| {})?;
    let unavailable = || vec![Fault::unavailable(); 10];

    fixture
        .mock
        .script(RuntimeOperation::ListImages, unavailable());
    let result = fixture.call(RuntimeOperation::ListImages).await;
    assert_eq!(category(&result), "runtime_unavailable");
    assert_eq!(fixture.mock.calls(RuntimeOperation::ListImages), 4);

    let registry = Fault::Fail(Status::unknown("dial tcp: connection refused"));
    fixture
        .mock
        .script(RuntimeOperation::PullImage, vec![registry; 10]);
    let result = fixture.call(RuntimeOperation::PullImage).await;
    assert_eq!(category(&result), "registry_unavailable");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 4);

    // `Unavailable` does not prove that nothing was removed.
    fixture
        .mock
        .script(RuntimeOperation::RemoveImage, unavailable());
    assert_eq!(
        fixture.call(RuntimeOperation::RemoveImage).await,
        Err(unknown_removal())
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn change_is_retried_only_while_it_was_never_sent() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.network.fail_open([missing(), missing()]);
    assert_eq!(fixture.call(RuntimeOperation::RemoveImage).await, Ok(()));
    assert_eq!(fixture.network.opened(), 3);
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 1);

    fixture
        .mock
        .script(RuntimeOperation::RemoveImage, [Fault::CommitThenDrop]);
    assert_eq!(
        fixture.call(RuntimeOperation::RemoveImage).await,
        Err(unknown_removal())
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 2);
    assert!(!fixture.mock.has_image(IMAGE));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn connector_error_survives_tonic() -> TestResult {
    // The first connection.
    let fixture = online(|_| {})?;
    fixture.network.fail_open([untrusted()]);
    assert_eq!(
        fixture.call(RuntimeOperation::RemoveImage).await,
        Err(untrusted())
    );
    assert_eq!(fixture.network.opened(), 1);

    // A connection that `tonic` opens by itself, using the same generated client.
    let mut client = fixture
        .client
        .executor()
        .connections()
        .get()
        .await?
        .clients
        .runtime;
    let request = || Request::new(VersionRequest::default());
    client.version(request()).await?;
    fixture.network.drop_connections();
    fixture.network.fail_open([untrusted()]);
    tokio::time::sleep(SECOND).await;
    let status = client
        .version(request())
        .await
        .err()
        .ok_or("the call succeeded without a connection")?;
    assert_eq!(connect_failure(&status), Some(&untrusted()));
    client.version(request()).await?;
    assert_eq!(fixture.client.executor().connections().established(), 2);
    Ok(())
}

/// Fills the limits for pulls and for general calls.
async fn saturate(fixture: &Fixture) -> TestResult {
    for operation in [RuntimeOperation::PullImage, RuntimeOperation::ListImages] {
        fixture.mock.script(operation, [Fault::HANG]);
        fixture.spawn(operation);
        fixture.received(operation, 1).await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn saturated_pulls_and_calls_do_not_block_probe() -> TestResult {
    let fixture = online(|config| {
        config.max_concurrent_operations = 1;
        config.max_concurrent_pulls = 1;
    })?;
    saturate(&fixture).await?;
    let started = Instant::now();
    assert!(fixture.client.readiness().await?.runtime_ready);
    assert_elapsed(started, Duration::ZERO);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn queue_timeout_is_resource_exhausted() -> TestResult {
    let fixture = online(|config| {
        config.max_concurrent_operations = 1;
        config.max_concurrent_pulls = 1;
        config.queue_timeout = 3 * SECOND;
    })?;
    saturate(&fixture).await?;
    for operation in [RuntimeOperation::PullImage, RuntimeOperation::ImageStatus] {
        let started = Instant::now();
        let result = fixture.call(operation).await;
        assert_eq!(category(&result), "resource_exhausted", "{operation}");
        assert_elapsed(started, 3 * SECOND);
    }
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 1);
    assert_eq!(fixture.mock.calls(RuntimeOperation::ImageStatus), 0);
    Ok(())
}

/// `tonic` reconnects by itself. The socket must be checked then too.
#[cfg(unix)]
#[tokio::test]
async fn trust_is_checked_when_tonic_reconnects() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    use crate::cri::connection::ConnectionManager;
    use crate::cri::transport::CriTransport;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cri.sock");
    let set_mode = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
    let listener = tokio::net::UnixListener::bind(&path)?;
    set_mode(0o600)?;
    let server = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            open.push(stream);
        }
    });

    let connections = ConnectionManager::new(CriTransport::for_socket(&path), 5 * SECOND);
    let mut client = connections.get().await?.clients.runtime;
    set_mode(0o666)?;
    // Closes the connection. The socket file stays.
    server.abort();
    let _ = server.await;

    for _ in 0..50 {
        let status = client
            .version(Request::new(VersionRequest::default()))
            .await
            .err()
            .ok_or("the call succeeded without a server")?;
        if let Some(error) = connect_failure(&status) {
            assert_eq!(error.category(), "untrusted_socket");
            assert_eq!(connections.established(), 1);
            return Ok(());
        }
        // The client had not noticed the closed connection yet.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err("tonic did not reconnect".into())
}
