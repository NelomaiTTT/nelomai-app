use nelomai_client_api::{is_transient_http_io_failure, AccessSnapshot, ClientApi, ClientApiError};
use nelomai_client_container::NativeAuthFailure;
use nelomai_contracts::Bootstrap;
use std::{error::Error, future::Future, io, num::NonZeroU64, sync::Mutex, time::Duration};
use tokio::time::{sleep_until, timeout_at, Instant};

pub(crate) struct OwnerBootstrap {
    panel: String,
    // Only the unscoped HTTP pool survives a request. Never retain a bootstrap,
    // access snapshot, native owner ticket or capability here.
    idle: Mutex<Option<(NonZeroU64, ClientApi)>>,
}

impl OwnerBootstrap {
    pub(crate) fn new(panel: String) -> Self {
        Self {
            panel,
            idle: Mutex::default(),
        }
    }

    pub(crate) async fn fetch<F: Future<Output = Option<NonZeroU64>>>(
        &self,
        access: &AccessSnapshot,
        deadline: Instant,
        hedge_delay: impl Into<Option<Duration>>,
        route: impl Fn() -> F,
    ) -> Result<Bootstrap, NativeAuthFailure> {
        let hedge_delay = hedge_delay.into();
        // A slow or unavailable Android service must only disable reuse.
        // Skip the optional observation when the reply budget is nearly spent.
        let sample = || async {
            let until = Instant::now() + Duration::from_millis(50);
            // Preserve a full first-attempt window for the fresh connection.
            if deadline.saturating_duration_since(until) <= hedge_delay.unwrap_or_default() {
                return None;
            }
            timeout_at(until, route()).await.ok().flatten()
        };
        let current = sample().await;
        // Check out the pool until completion. Losing the request, its deadline,
        // or the validated default must also retire that transport.
        let idle = self
            .idle
            .try_lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .filter(|(id, _)| Some(*id) == current);
        let fetch = |primary| {
            let idle = idle.as_ref().filter(|_| primary);
            async move {
                let api = match idle {
                    Some((_, api)) => api.clone(),
                    None => {
                        ClientApi::new(&self.panel).map_err(|_| NativeAuthFailure::NotIssued)?
                    }
                };
                let scoped = api
                    .clone()
                    .with_access_snapshot(access)
                    .map_err(|_| NativeAuthFailure::NotIssued)?;
                let response = scoped
                    .bootstrap(access.access_token())
                    .await
                    .map_err(classify_owner_bootstrap_error)?;
                Ok((response, api))
            }
        };
        // A Start read has a separate, cancellable runtime fallback. Do not
        // hedge it or wait for another attempt after an explicit HTTP error.
        let (response, api) = match hedge_delay {
            Some(delay) => owner_bootstrap_until(deadline, delay, fetch).await?,
            None => timeout_at(deadline, fetch(true))
                .await
                .map_err(|_| NativeAuthFailure::TemporarilyUnavailable)??,
        };
        let confirmed = current.is_some() && current == sample().await;
        if Instant::now() >= deadline {
            return Err(NativeAuthFailure::TemporarilyUnavailable);
        }
        if confirmed {
            if let Ok(mut slot) = self.idle.try_lock() {
                *slot = current.map(|id| (id, api));
            }
        }
        Ok(response)
    }
}

fn classify_owner_bootstrap_error(error: ClientApiError) -> NativeAuthFailure {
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

async fn owner_bootstrap_until<T, F>(
    deadline: Instant,
    hedge_delay: Duration,
    fetch: impl Fn(bool) -> F,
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
            fetch(false).await
        };
        // Two spaced attempts let the route come up even if the primary and
        // the first retry are stuck. Any earlier valid response can still win.
        let first = fetch(true);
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
    use nelomai_contracts::{RuntimeIdentity, RuntimeSlot};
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
        read_authenticated_request(socket, "synthetic", None).await;
    }

    async fn read_authenticated_request(
        socket: &mut TcpStream,
        token: &str,
        generation: Option<u64>,
    ) {
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "GET /api/client/v1/bootstrap HTTP/1.1");
        let mut authenticated = false;
        let mut generation_seen = generation.is_none();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            authenticated |= line
                .trim()
                .eq_ignore_ascii_case(&format!("authorization: Bearer {token}"));
            if let Some(generation) = generation {
                generation_seen |= line
                    .trim()
                    .eq_ignore_ascii_case(&format!("x-nelomai-session-generation: {generation}"));
            }
        }
        assert!(authenticated);
        assert!(generation_seen);
    }

    fn snapshot(token: &str, generation: u64) -> AccessSnapshot {
        AccessSnapshot::new(
            token.into(),
            RuntimeIdentity {
                slot: RuntimeSlot::Latest,
                container_version: "0.5.3".into(),
                runtime_version: "0.5.3".into(),
                runtime_contract_version: 1,
                session_generation: Some(generation),
            },
            generation,
            "fixture".into(),
        )
        .unwrap()
    }

    async fn keep_alive(socket: &mut TcpStream, id: &str) {
        let body = bootstrap_body(id);
        socket.write_all(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
    }

    async fn second_request_reused_socket(startup: [u64; 2], start: u64) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let owner = OwnerBootstrap::new(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_authenticated_request(&mut socket, "first", Some(2)).await;
            keep_alive(&mut socket, "startup").await;
            let mut byte = [0];
            let reused = tokio::select! {
                peeked = socket.peek(&mut byte) => {
                    if peeked.unwrap() > 0 { true } else {
                        socket = listener.accept().await.unwrap().0;
                        false
                    }
                },
                accepted = listener.accept() => {
                    socket = accepted.unwrap().0;
                    false
                },
            };
            read_authenticated_request(&mut socket, "current", Some(3)).await;
            reply(&mut socket, "200 OK", &bootstrap_body("start")).await;
            reused
        });
        for (token, generation, id) in [("first", 2, "startup"), ("current", 3, "start")] {
            let at_start = if id == "startup" { startup } else { [start; 2] };
            let next_route = Cell::new(at_start[0]);
            let result = owner
                .fetch(
                    &snapshot(token, generation),
                    Instant::now() + Duration::from_secs(2),
                    (id == "startup").then_some(HEDGE),
                    || std::future::ready(NonZeroU64::new(next_route.replace(at_start[1]))),
                )
                .await
                .unwrap();
            assert_eq!(result.request_id, id);
        }
        server.await.unwrap()
    }

    #[tokio::test]
    async fn start_reuses_the_startup_connection_but_reads_a_fresh_scoped_bootstrap() {
        assert!(
            second_request_reused_socket([1, 1], 1).await,
            "Start opened a second connection on the same route"
        );
    }

    #[tokio::test]
    async fn changed_or_unknown_route_never_reuses_the_startup_connection() {
        assert!(!second_request_reused_socket([1, 1], 2).await);
        assert!(!second_request_reused_socket([1, 2], 2).await);
        assert!(!second_request_reused_socket([1, 2], 1).await);
        assert!(!second_request_reused_socket([0, 0], 0).await);
        assert!(!second_request_reused_socket([1, 1], 0).await);
    }

    #[tokio::test]
    async fn a_short_provision_budget_is_reserved_for_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let owner = OwnerBootstrap::new(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_bootstrap_request(&mut socket).await;
            keep_alive(&mut socket, "short-budget").await;
        });
        let response = owner
            .fetch(
                &snapshot("synthetic", 4),
                Instant::now() + Duration::from_secs(1),
                Duration::from_millis(2500),
                || async { panic!("optional route sample before the last viable attempt") },
            )
            .await
            .unwrap();
        assert_eq!(response.request_id, "short-budget");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn expired_provision_does_not_dispatch_a_native_route_read() {
        let owner = OwnerBootstrap::new("http://127.0.0.1".into());
        let result = owner
            .fetch(&snapshot("synthetic", 4), Instant::now(), HEDGE, || async {
                panic!("route read dispatched after the owner deadline")
            })
            .await;
        assert!(matches!(
            result,
            Err(NativeAuthFailure::TemporarilyUnavailable)
        ));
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
            let (mut original, peer) = listener.accept().await.unwrap();
            read_bootstrap_request(&mut original).await;
            keep_alive(&mut original, "startup").await;
            read_bootstrap_request(&mut original).await;
            stalled.push((original, peer));
            for _ in 1..stalled_connections {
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
        let owner = OwnerBootstrap::new(url);
        let access = snapshot("synthetic", 4);
        let attempt = || {
            owner.fetch(
                &access,
                Instant::now() + Duration::from_secs(1),
                HEDGE,
                || std::future::ready(NonZeroU64::new(1)),
            )
        };
        assert_eq!(attempt().await.unwrap().request_id, "startup");
        let result = attempt().await;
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
            owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, |_| async {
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
        let result = owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, |_| {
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
        let result = owner_bootstrap_until(Instant::now() + Duration::from_secs(1), HEDGE, |_| {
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
        let result = owner_bootstrap_until(started + Duration::from_secs(1), HEDGE, |_| {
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
        let result = owner_bootstrap_until(started + HEDGE * 4, HEDGE, |_| {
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
        let result = owner_bootstrap_until(started + HEDGE, HEDGE, |_| async {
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
        let result = owner_bootstrap_until(Instant::now() + HEDGE * 4, HEDGE, |_| {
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
