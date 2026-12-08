use nelomai_client_api::{is_transient_http_io_failure, ClientApiError};
use nelomai_client_container::NativeAuthFailure;
use std::{error::Error, future::Future, io, time::Duration};
use tokio::time::{sleep_until, timeout_at, Instant};

pub(crate) fn classify_owner_bootstrap_error(error: ClientApiError) -> NativeAuthFailure {
    match error {
        ClientApiError::Transport(error)
            if error.is_connect()
                || error.is_timeout()
                || is_transient_http_io_failure(&error)
                || is_network_down(&error) =>
        {
            NativeAuthFailure::TemporarilyUnavailable
        }
        ClientApiError::Api { status, .. }
        | ClientApiError::InvalidErrorResponse { status, .. }
            if status.is_server_error() || status.as_u16() == 408 =>
        {
            NativeAuthFailure::TemporarilyUnavailable
        }
        _ => NativeAuthFailure::NotIssued,
    }
}

fn is_network_down(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        let io_error = error.downcast_ref::<io::Error>();
        if io_error.is_some_and(|error| error.kind() == io::ErrorKind::NetworkDown) {
            return true;
        }
        cause = io_error
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &(dyn Error + 'static))
            .or_else(|| error.source());
    }
    false
}

pub(crate) async fn owner_bootstrap_until<T, F>(
    deadline: Instant,
    hedge_delay: Duration,
    fetch: impl Fn() -> F,
) -> Result<T, NativeAuthFailure>
where
    F: Future<Output = Result<T, NativeAuthFailure>>,
{
    let started = Instant::now();
    if started >= deadline {
        return Err(NativeAuthFailure::TemporarilyUnavailable);
    }
    let result = timeout_at(deadline, async {
        let fetch = &fetch;
        let retry = |delay| async move {
            sleep_until(started + delay).await;
            if Instant::now() >= deadline {
                return Err(NativeAuthFailure::TemporarilyUnavailable);
            }
            fetch().await
        };
        // Two spaced attempts let the route come up even if the primary and
        // the first retry are stuck. Any earlier valid response can still win.
        let first = fetch();
        let second = retry(hedge_delay);
        let third = retry(hedge_delay * 2);
        tokio::pin!(first, second, third);
        let mut pending = [true; 3];
        for _ in 0..pending.len() {
            let (attempt, result) = tokio::select! {
                biased;
                result = &mut first, if pending[0] => (0, result),
                result = &mut second, if pending[1] => (1, result),
                result = &mut third, if pending[2] => (2, result),
            };
            if !matches!(result, Err(NativeAuthFailure::TemporarilyUnavailable)) {
                return result;
            }
            pending[attempt] = false;
        }
        Err(NativeAuthFailure::TemporarilyUnavailable)
    })
    .await
    .map_err(|_| NativeAuthFailure::TemporarilyUnavailable)?;
    if Instant::now() >= deadline {
        return Err(NativeAuthFailure::TemporarilyUnavailable);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use nelomai_client_api::ClientApi;
    use std::{cell::Cell, future::pending};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        time::sleep,
    };

    const HEDGE: Duration = Duration::from_millis(60);

    #[test]
    fn wrapped_network_down_is_a_temporary_failure() {
        let error = io::Error::other(io::Error::from(io::ErrorKind::NetworkDown));
        assert!(is_network_down(&error));
        assert!(!is_network_down(&io::Error::from(
            io::ErrorKind::InvalidData
        )));
    }

    async fn read_bootstrap_request(socket: &mut TcpStream) {
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "GET /api/client/v1/bootstrap HTTP/1.1");
        let mut authenticated = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            authenticated |= line
                .trim()
                .eq_ignore_ascii_case("authorization: Bearer synthetic");
        }
        assert!(authenticated);
    }

    fn bootstrap_body(request_id: &str) -> String {
        serde_json::json!({
            "api_version": "1", "request_id": request_id, "binding": null,
            "access": {"state": "active", "can_login": true, "can_connect": true, "expires_at": null},
            "device": {"id": "fixture", "name": "fixture", "platform": "android"},
            "connection": null, "pinned_stray": null,
            "defaults": {"layer": "tic", "tic_connection_mode": "personal", "route_mode": "standalone"},
            "update": {"update_available": false, "required": false},
        })
        .to_string()
    }

    async fn reply(socket: &mut TcpStream, status: &str, body: &str) {
        socket
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    }

    async fn assert_stalled_bootstrap_recovers(stalled_connections: usize) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut stalled = Vec::new();
            for _ in 0..stalled_connections {
                let (mut socket, peer) = listener.accept().await.unwrap();
                read_bootstrap_request(&mut socket).await;
                // Keep the old connections open without sending any response.
                stalled.push((socket, peer));
            }
            let (mut replacement, peer) = listener.accept().await.unwrap();
            assert!(stalled.iter().all(|(_, old_peer)| *old_peer != peer));
            read_bootstrap_request(&mut replacement).await;
            reply(&mut replacement, "200 OK", &bootstrap_body("replacement")).await;
        });
        let result =
            owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, || async {
                ClientApi::new(&url)
                    .unwrap()
                    .bootstrap("synthetic")
                    .await
                    .map_err(classify_owner_bootstrap_error)
            })
            .await;
        if result.is_err() {
            server.abort();
        }
        assert_eq!(result.unwrap().request_id, "replacement");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_owner_bootstrap_uses_a_fresh_authenticated_connection() {
        assert_stalled_bootstrap_recovers(1).await;
    }

    #[tokio::test]
    async fn two_stalled_owner_bootstraps_leave_room_for_the_new_route() {
        assert_stalled_bootstrap_recovers(2).await;
    }

    #[tokio::test]
    async fn a_retryable_server_failure_does_not_discard_a_valid_first_bootstrap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            read_bootstrap_request(&mut first).await;
            let (mut second, _) = listener.accept().await.unwrap();
            read_bootstrap_request(&mut second).await;
            reply(&mut second, "503 Service Unavailable", "{}").await;
            sleep(Duration::from_millis(40)).await;
            reply(&mut first, "200 OK", &bootstrap_body("first")).await;
        });
        let result =
            owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, || async {
                ClientApi::new(&url)
                    .unwrap()
                    .bootstrap("synthetic")
                    .await
                    .map_err(classify_owner_bootstrap_error)
            })
            .await;
        if result.is_err() {
            server.abort();
        }
        assert_eq!(result.unwrap().request_id, "first");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_slow_first_response_can_win_after_the_second_transport_fails() {
        let calls = Cell::new(0);
        let result = owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, || {
            let attempt = calls.replace(calls.get() + 1);
            async move {
                if attempt == 0 {
                    sleep(HEDGE + HEDGE / 2).await;
                    Ok("first")
                } else {
                    Err(NativeAuthFailure::TemporarilyUnavailable)
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), "first");
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn a_definitive_refusal_does_not_open_another_connection() {
        let calls = Cell::new(0);
        let result = owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, || {
            calls.set(calls.get() + 1);
            async { Err::<(), _>(NativeAuthFailure::NotIssued) }
        })
        .await;
        assert!(matches!(result, Err(NativeAuthFailure::NotIssued)));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn a_fast_transport_failure_leaves_time_for_the_new_route() {
        let started = Instant::now();
        let calls = Cell::new(0);
        let result = owner_bootstrap_until(started + Duration::from_secs(1), HEDGE, || {
            let attempt = calls.replace(calls.get() + 1);
            async move {
                if attempt == 0 {
                    Err(NativeAuthFailure::TemporarilyUnavailable)
                } else {
                    Ok("new route")
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), "new route");
        assert_eq!(calls.get(), 2);
        assert!(started.elapsed() >= HEDGE);
    }

    #[tokio::test]
    async fn a_route_that_recovers_after_the_first_retry_can_still_provision() {
        let started = Instant::now();
        let calls = Cell::new(0);
        let result = owner_bootstrap_until(started + HEDGE * 4, HEDGE, || {
            let attempt = calls.replace(calls.get() + 1);
            async move {
                if attempt == 0 {
                    pending().await
                } else if attempt == 1 {
                    Err(NativeAuthFailure::TemporarilyUnavailable)
                } else {
                    Ok("recovered")
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), "recovered");
        assert_eq!(calls.get(), 3);
        assert!(started.elapsed() >= HEDGE * 2);
    }

    #[tokio::test]
    async fn a_completed_reply_cannot_use_time_reserved_for_native_dispatch() {
        let started = Instant::now();
        let result = owner_bootstrap_until(started + HEDGE, HEDGE, || async {
            std::thread::sleep(HEDGE * 2);
            Ok(())
        })
        .await;
        assert!(matches!(
            result,
            Err(NativeAuthFailure::TemporarilyUnavailable)
        ));
    }

    #[tokio::test]
    async fn all_pending_connections_end_under_the_same_deadline() {
        let calls = Cell::new(0);
        let result = owner_bootstrap_until(Instant::now() + HEDGE * 4, HEDGE, || {
            calls.set(calls.get() + 1);
            pending::<Result<(), NativeAuthFailure>>()
        })
        .await;
        assert!(matches!(
            result,
            Err(NativeAuthFailure::TemporarilyUnavailable)
        ));
        assert_eq!(calls.get(), 3);
    }
}
