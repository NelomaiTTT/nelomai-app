mod support;
use async_trait::async_trait;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    routing::{delete, get, post, put},
    Json, Router,
};
use nelomai_client_api::ClientApi;
use nelomai_client_application::{ApplicationError, LoginParameters};
use nelomai_client_core::{ConnectOptions, CoreError, NoopLogger, Phase};
use nelomai_client_storage::{SecretStore, StorageError, StoredAuth};
use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStartRequest, TunnelStatus};
use nelomai_contracts::{
    BindPeerRequest, EgressMode, Layer, OperationKind, OperationReconcileRequest, OperationState,
    RouteMode, SplitTunnelAddressRuleScope, SplitTunnelAddressRuleUpdate, SplitTunnelApplyResult,
    SplitTunnelApplyStatus, SplitTunnelMode, SplitTunnelSelectedPackage, SplitTunnelSettingsUpdate,
    TicConnectionMode,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

const NOW: i64 = 1_800_000_000;
const LEASE_ID: &str = "11111111-1111-4111-8111-111111111111";
const CONFIGURATION: &str = "[Interface]\nPrivateKey = native-only-e2e-secret\n";

#[derive(Default)]
struct MockPanelState {
    base_url: Mutex<String>,
    bound: AtomicBool,
    binding_preference_revision: AtomicU64,
    candidate_requests: AtomicUsize,
    probe_requests: AtomicUsize,
    start_operations: Mutex<Vec<String>>,
    reconcile_requests: Mutex<Vec<Value>>,
    pinned: AtomicBool,
    hold_pin_change: AtomicBool,
    pin_change_seen: tokio::sync::Notify,
    release_pin_change: tokio::sync::Notify,
    split_settings_requests: AtomicUsize,
    split_apply_requests: AtomicUsize,
    split_address_add_requests: AtomicUsize,
    split_address_remove_requests: AtomicUsize,
}

#[derive(Default)]
struct MemoryStore(Mutex<Option<StoredAuth>>);

impl SecretStore for MemoryStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(auth.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

#[derive(Default)]
struct RecordingTunnel {
    configurations: Mutex<Vec<String>>,
    status: Mutex<TunnelStatus>,
}

#[async_trait]
impl TunnelController for RecordingTunnel {
    fn probe_network_reader(&self) -> Option<nelomai_client_tunnel::ProbeNetworkReader> {
        // The panel and probe listener stay on loopback across all reconnects.
        Some(Box::new(|| Some("loopback".to_owned())))
    }

    async fn start(&self, request: TunnelStartRequest) -> Result<(), TunnelError> {
        self.configurations
            .lock()
            .unwrap()
            .push(request.configuration.expose().to_string());
        *self.status.lock().unwrap() = TunnelStatus::Running;
        Ok(())
    }

    async fn stop(&self) -> Result<(), TunnelError> {
        *self.status.lock().unwrap() = TunnelStatus::Stopped;
        Ok(())
    }

    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(*self.status.lock().unwrap())
    }
}

enum BootstrapSocketReply {
    Stall,
    Disconnect(Duration),
    Delayed {
        status: StatusCode,
        headers: Duration,
        body: Duration,
    },
}

struct BootstrapSocketFixture {
    application: nelomai_client_application::ClientApplication<
        ClientApi,
        support::LegacyRuntime<MemoryStore>,
        RecordingTunnel,
        NoopLogger,
    >,
    replies: Arc<Mutex<std::collections::VecDeque<BootstrapSocketReply>>>,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    dispatched: Arc<tokio::sync::Notify>,
    disconnected: Arc<tokio::sync::Notify>,
    handoff: tokio::sync::watch::Sender<()>,
    _availability: tokio::sync::watch::Sender<()>,
    route: Arc<AtomicU64>,
    server: tokio::task::JoinHandle<()>,
}

async fn bootstrap_socket_fixture() -> BootstrapSocketFixture {
    use axum::{
        body::{Body, Bytes},
        response::IntoResponse,
    };
    use futures_util::{stream, StreamExt};
    use std::{collections::VecDeque, io, num::NonZeroU64};

    let replies = Arc::new(Mutex::new(VecDeque::new()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let dispatched = Arc::new(tokio::sync::Notify::new());
    let disconnected = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route(
            "/api/client/v1/bootstrap",
            get({
                let replies = replies.clone();
                let peers = peers.clone();
                let dispatched = dispatched.clone();
                let disconnected = disconnected.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                      state: State<Arc<MockPanelState>>,
                      headers: HeaderMap| {
                    let reply = replies.lock().unwrap().pop_front();
                    peers.lock().unwrap().push(peer);
                    let dispatched = dispatched.clone();
                    let disconnected = disconnected.clone();
                    async move {
                        assert_authenticated(&headers);
                        match reply {
                            Some(BootstrapSocketReply::Stall) => {
                                dispatched.notify_one();
                                std::future::pending().await
                            }
                            Some(BootstrapSocketReply::Disconnect(delay)) => {
                                let body = Body::from_stream(
                                    stream::once(async { Ok(Bytes::from_static(b"{")) }).chain(
                                        stream::once(async move {
                                            tokio::time::sleep(delay).await;
                                            disconnected.notify_one();
                                            Err(io::Error::from(io::ErrorKind::ConnectionReset))
                                        }),
                                    ),
                                );
                                (StatusCode::OK, body).into_response()
                            }
                            Some(BootstrapSocketReply::Delayed {
                                status,
                                headers: header_delay,
                                body: body_delay,
                            }) => {
                                let mut payload = if status.is_success() {
                                    bootstrap(state, headers).await.0
                                } else {
                                    json!({
                                        "code": "panel_unavailable",
                                        "message": "Panel unavailable",
                                    })
                                };
                                payload["request_id"] = json!("delayed-bootstrap");
                                let payload = serde_json::to_string(&payload).unwrap();
                                let tail = Bytes::copy_from_slice(&payload.as_bytes()[1..]);
                                tokio::time::sleep(header_delay).await;
                                let body = Body::from_stream(
                                    stream::once(async { Ok(Bytes::from_static(b"{")) }).chain(
                                        stream::once(async move {
                                            dispatched.notify_one();
                                            tokio::time::sleep(body_delay).await;
                                            Ok::<_, io::Error>(tail)
                                        }),
                                    ),
                                );
                                (status, body).into_response()
                            }
                            None => bootstrap(state, headers).await.into_response(),
                        }
                    }
                }
            }),
        )
        .with_state(Arc::new(MockPanelState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let (handoff, changes) = tokio::sync::watch::channel(());
    let (availability, available) = tokio::sync::watch::channel(());
    let route = Arc::new(AtomicU64::new(1));
    let application = support::application(
        Arc::new(ClientApi::new(&base_url).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(changes)
    .with_android_start_route(available, {
        let route = route.clone();
        move || NonZeroU64::new(route.load(Ordering::SeqCst))
    });
    application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap();

    BootstrapSocketFixture {
        application,
        replies,
        peers,
        dispatched,
        disconnected,
        handoff,
        _availability: availability,
        route,
        server,
    }
}

#[tokio::test]
async fn twenty_candidates_start_together_and_keep_the_only_reachable_server() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let candidates: Vec<_> = (1..=20)
        .map(|id| {
            json!({
                "candidate_id": format!("candidate-{id}"), "layer": "tic",
                "region_label": "Test", "probe_url": format!("{base}/probe/{id}"),
                "expires_at": "2030-01-01T00:00:00Z"
            })
        })
        .collect();
    let entered = Arc::new(tokio::sync::Barrier::new(21));
    let handlers = entered.clone();
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route(
            "/api/client/v1/server-candidates",
            get(move |headers: HeaderMap| async move {
                assert_authenticated(&headers);
                Json(json!({"api_version":"1", "request_id":"batch", "candidates": candidates}))
            }),
        )
        .route(
            "/probe/{id}",
            get(move |Path(id): Path<u8>, headers: HeaderMap| async move {
                assert!(headers.get(AUTHORIZATION).is_none());
                // The last endpoint can reply only if no earlier timeout is needed
                // to give it a slot. The others never send response headers.
                handlers.wait().await;
                if id != 20 {
                    std::future::pending::<()>().await;
                }
                StatusCode::NO_CONTENT
            }),
        )
        .with_state(Arc::new(MockPanelState::default()));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let app = support::application(
        Arc::new(ClientApi::new(&base).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    );
    app.login(
        LoginParameters {
            login: "test".into(),
            password: "password".into(),
            device_name: "Test Mac".into(),
        },
        NOW,
    )
    .await
    .unwrap();
    let started = tokio::time::Instant::now();
    let (batch, ready) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(5),
            app.refresh_probes(Layer::Tic, EgressMode::Ipv4, NOW),
        ),
        tokio::time::timeout(Duration::from_secs(2), entered.wait()),
    );
    server.abort();
    ready.expect("all 20 endpoints must be reached before any timeout frees a slot");
    let batch = batch
        .expect("probes must not wait for a second wave")
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert_eq!(batch.probes.len(), 20);
    assert_eq!(
        batch
            .probes
            .iter()
            .filter(|probe| probe.latency_ms.is_some())
            .count(),
        1
    );
    for result in batch.probes {
        if result.candidate_id == "candidate-20" {
            assert!(result.latency_ms.is_some());
        } else {
            assert_eq!(
                result.failure_code,
                Some(nelomai_contracts::ProbeFailureCode::Timeout)
            );
        }
    }
}

#[tokio::test]
async fn android_start_bootstrap_revalidates_the_same_default_after_loss() {
    let f = bootstrap_socket_fixture().await;
    f.replies
        .lock()
        .unwrap()
        .push_back(BootstrapSocketReply::Disconnect(Duration::from_millis(10)));
    let epoch = f.application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            f.application.bootstrap_for_android_start(NOW, epoch),
            async {
                f.disconnected.notified().await;
                f.route.store(0, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(3_100)).await;
                assert_eq!(f.peers.lock().unwrap().len(), 2);
                f.route.store(2, Ordering::SeqCst);
                f._availability.send_replace(());
            }
        )
    })
    .await
    .expect("same-network validation did not wake the interrupted read");
    result.unwrap();
    assert_eq!(f.peers.lock().unwrap().len(), 3);
    f.application.finish_start_attempt();
    f.server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_ignores_a_stale_usable_event_after_a_second_loss() {
    let f = bootstrap_socket_fixture().await;
    f.replies
        .lock()
        .unwrap()
        .push_back(BootstrapSocketReply::Disconnect(Duration::from_millis(100)));
    let epoch = f.application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            f.application.bootstrap_for_android_start(NOW, epoch),
            async {
                while f.peers.lock().unwrap().len() < 2 {
                    tokio::task::yield_now().await;
                }
                f.route.store(2, Ordering::SeqCst);
                f._availability.send_replace(());
                f.route.store(0, Ordering::SeqCst);
                f.disconnected.notified().await;
                tokio::time::sleep(Duration::from_millis(180)).await;
                assert_eq!(
                    f.peers.lock().unwrap().len(),
                    2,
                    "replayed on a retired route"
                );
                f.route.store(3, Ordering::SeqCst);
                f._availability.send_replace(());
            }
        )
    })
    .await
    .expect("lost the second validation");
    result.unwrap();
    assert_eq!(f.peers.lock().unwrap().len(), 3);
    f.application.finish_start_attempt();
    f.server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_validation_wait_has_a_single_deadline() {
    let f = bootstrap_socket_fixture().await;
    f.route.store(0, Ordering::SeqCst);
    f.replies
        .lock()
        .unwrap()
        .push_back(BootstrapSocketReply::Disconnect(Duration::from_millis(10)));
    let epoch = f.application.begin_start_attempt();
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        f.application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    assert!(started.elapsed() >= Duration::from_millis(8500));
    assert_eq!(f.peers.lock().unwrap().len(), 2);
    f.application.finish_start_attempt();
    f.server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_survives_a_late_validated_route_but_remains_cancellable() {
    for cancel in [false, true] {
        let f = bootstrap_socket_fixture().await;
        // The mobile network disappeared during the owner read, before
        // the first fallback GET. There is no validated default yet.
        f.route.store(0, Ordering::SeqCst);
        f.replies
            .lock()
            .unwrap()
            .push_back(BootstrapSocketReply::Disconnect(Duration::from_millis(10)));
        let epoch = f.application.begin_start_attempt();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                f.application.bootstrap_for_android_start(NOW, epoch),
                async {
                    f.disconnected.notified().await;
                    tokio::time::sleep(Duration::from_millis(3_100)).await;
                    assert_eq!(f.peers.lock().unwrap().len(), 2);
                    if cancel {
                        f.application.signal_start_cancellation();
                    } else {
                        f.route.store(2, Ordering::SeqCst);
                        f._availability.send_replace(());
                    }
                }
            )
        })
        .await
        .expect("late validation or Stop must wake the pending GET");
        if cancel {
            assert!(matches!(
                result,
                Err(ApplicationError::Core(CoreError::StartCancelled))
            ));
            assert_eq!(f.peers.lock().unwrap().len(), 2);
        } else {
            result.unwrap();
            assert_eq!(f.peers.lock().unwrap().len(), 3);
        }
        f.application.finish_start_attempt();
        f.server.abort();
    }
}

#[tokio::test]
async fn android_start_bootstrap_waits_briefly_for_a_handoff_after_transport_failure() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        disconnected,
        handoff,
        route,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    use BootstrapSocketReply::{Delayed, Disconnect};

    replies
        .lock()
        .unwrap()
        .push_back(Disconnect(Duration::from_millis(10)));
    let epoch = application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            disconnected.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            route.store(2, Ordering::SeqCst);
            handoff.send_replace(());
        })
    })
    .await
    .unwrap();
    result.expect("validated handoff arrived after the old connection had already failed");
    application.finish_start_attempt();
    {
        let peers = peers.lock().unwrap();
        assert_eq!(peers.len(), 3);
        assert_eq!(
            peers[0], peers[1],
            "the interrupted request reused the warmed socket"
        );
        assert_ne!(peers[1], peers[2], "the replay must open a new socket");
    }

    let epoch = application.begin_start_attempt();
    replies.lock().unwrap().push_back(Delayed {
        status: StatusCode::SERVICE_UNAVAILABLE,
        headers: Duration::ZERO,
        body: Duration::ZERO,
    });
    let refused = tokio::time::timeout(
        Duration::from_secs(1),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("a definite HTTP refusal waited for a handoff");
    assert!(matches!(
        refused,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    application.finish_start_attempt();
    assert_eq!(peers.lock().unwrap().len(), 4);

    let epoch = application.begin_start_attempt();
    replies
        .lock()
        .unwrap()
        .push_back(Disconnect(Duration::from_millis(10)));
    let (stopped, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            disconnected.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            application.signal_start_cancellation();
        })
    })
    .await
    .expect("Stop waited for the handoff grace period");
    assert!(matches!(
        stopped,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    application.finish_start_attempt();
    assert_eq!(peers.lock().unwrap().len(), 5);

    let epoch = application.begin_start_attempt();
    // A changed route forces a fresh pool even before the callback arrives.
    route.store(3, Ordering::SeqCst);
    replies
        .lock()
        .unwrap()
        .push_back(Disconnect(Duration::from_millis(1_100)));
    let failed = tokio::time::timeout(
        Duration::from_secs(3),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("bootstrap did not end after the handoff grace period");
    assert!(matches!(
        failed,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    application.finish_start_attempt();
    assert_eq!(
        peers.lock().unwrap().len(),
        6,
        "no route event authorised a replay"
    );
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_replaces_a_blackholed_warm_socket_without_a_route_change() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        dispatched,
        handoff,
        route,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    use BootstrapSocketReply::{Disconnect, Stall};

    replies.lock().unwrap().push_back(Stall);
    let epoch = application.begin_start_attempt();
    tokio::time::timeout(
        Duration::from_secs(4),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("an unchanged route kept the request on its blackholed warm socket")
    .unwrap();
    application.finish_start_attempt();
    dispatched.notified().await;
    {
        let peers = peers.lock().unwrap();
        assert_eq!(peers.len(), 3);
        assert_eq!(
            peers[0], peers[1],
            "the blackholed socket must be the warm socket"
        );
        assert_ne!(
            peers[1], peers[2],
            "the retry must open a new TCP connection"
        );
    }

    replies.lock().unwrap().extend([Stall, Stall]);
    let epoch = application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            dispatched.notified().await;
            dispatched.notified().await;
            route.store(2, Ordering::SeqCst);
            handoff.send_replace(());
        })
    })
    .await
    .expect("the clean retry did not retain the confirmed handoff budget");
    result.unwrap();
    application.finish_start_attempt();
    {
        let peers = peers.lock().unwrap();
        assert_eq!(peers.len(), 6);
        assert_eq!(peers[2], peers[3]);
        assert_ne!(peers[3], peers[4]);
        assert_ne!(peers[4], peers[5]);
    }

    let epoch = application.begin_start_attempt();
    replies.lock().unwrap().push_back(Stall);
    let (stopped, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            dispatched.notified().await;
            application.signal_start_cancellation();
        })
    })
    .await
    .expect("Stop waited for the warm GET deadline");
    assert!(matches!(
        stopped,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    application.finish_start_attempt();
    assert_eq!(peers.lock().unwrap().len(), 7);

    // Warm a socket again, then keep failing before any HTTP response completes.
    application.bootstrap(NOW).await.unwrap();
    replies.lock().unwrap().extend([
        Disconnect(Duration::from_millis(10)),
        Disconnect(Duration::from_millis(10)),
    ]);
    let epoch = application.begin_start_attempt();
    let failed = tokio::time::timeout(
        Duration::from_secs(4),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("the clean retry did not retain the bounded deadline");
    assert!(matches!(
        failed,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    application.finish_start_attempt();
    {
        let peers = peers.lock().unwrap();
        assert_eq!(
            peers.len(),
            10,
            "the transient failure permits one clean retry"
        );
        assert_eq!(peers[7], peers[8]);
        assert_ne!(peers[8], peers[9]);
    }
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_honors_refusal_headers_before_the_warm_deadline() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        dispatched,
        handoff,
        route,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    replies
        .lock()
        .unwrap()
        .push_back(BootstrapSocketReply::Delayed {
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: Duration::ZERO,
            body: Duration::from_millis(2_750),
        });
    let epoch = application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            dispatched.notified().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            route.store(2, Ordering::SeqCst);
            handoff.send_replace(());
        })
    })
    .await
    .expect("bootstrap did not complete its HTTP error response");
    assert!(matches!(
        result,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    let peers = peers.lock().unwrap();
    assert_eq!(
        peers.len(),
        2,
        "an observed HTTP refusal must not be replayed"
    );
    assert_eq!(peers[0], peers[1]);
    application.finish_start_attempt();
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_keeps_a_slow_body_on_the_original_connection() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        handoff: _handoff,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    replies
        .lock()
        .unwrap()
        .push_back(BootstrapSocketReply::Delayed {
            status: StatusCode::OK,
            headers: Duration::ZERO,
            body: Duration::from_millis(2_750),
        });
    let epoch = application.begin_start_attempt();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("bootstrap abandoned a healthy slow body")
    .unwrap();
    assert_eq!(result.request_id, "delayed-bootstrap");
    let peers = peers.lock().unwrap();
    assert_eq!(
        peers.len(),
        2,
        "received headers must suppress the warm hedge"
    );
    assert_eq!(peers[0], peers[1]);
    application.finish_start_attempt();
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_keeps_a_slow_original_when_the_clean_get_fails() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        handoff: _handoff,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    replies.lock().unwrap().extend([
        BootstrapSocketReply::Delayed {
            status: StatusCode::OK,
            headers: Duration::from_millis(2_850),
            body: Duration::ZERO,
        },
        BootstrapSocketReply::Delayed {
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: Duration::ZERO,
            body: Duration::ZERO,
        },
    ]);
    let epoch = application.begin_start_attempt();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("the clean attempt delayed the original response")
    .expect("a transient clean response supplanted the original");
    assert_eq!(result.request_id, "delayed-bootstrap");
    let peers = peers.lock().unwrap();
    assert_eq!(peers.len(), 3);
    assert_eq!(peers[0], peers[1]);
    assert_ne!(peers[1], peers[2], "the hedge must use a clean socket");
    application.finish_start_attempt();
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_preserves_the_original_refusal_during_a_hedge() {
    let BootstrapSocketFixture {
        application,
        replies,
        peers,
        handoff: _handoff,
        server,
        _availability,
        ..
    } = bootstrap_socket_fixture().await;
    replies.lock().unwrap().extend([
        BootstrapSocketReply::Delayed {
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: Duration::from_millis(2_800),
            body: Duration::from_millis(600),
        },
        BootstrapSocketReply::Delayed {
            status: StatusCode::OK,
            headers: Duration::from_millis(600),
            body: Duration::ZERO,
        },
    ]);
    let epoch = application.begin_start_attempt();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        application.bootstrap_for_android_start(NOW, epoch),
    )
    .await
    .expect("original bootstrap refusal did not complete");
    assert!(matches!(
        result,
        Err(ApplicationError::Core(CoreError::Api(_)))
    ));
    assert_eq!(peers.lock().unwrap().len(), 3);
    application.finish_start_attempt();
    server.abort();
}

#[tokio::test]
async fn android_start_bootstrap_reuses_a_stable_ipv4_pool_and_replays_on_handoff() {
    assert_android_start_bootstrap_pool("127.0.0.1:0").await;
}

#[tokio::test]
async fn android_start_bootstrap_reuses_a_stable_ipv6_pool_and_replays_on_handoff() {
    assert_android_start_bootstrap_pool("[::1]:0").await;
}

async fn assert_android_start_bootstrap_pool(bind_address: &str) {
    use axum::response::IntoResponse;
    use std::num::NonZeroU64;

    let panel_state = Arc::new(MockPanelState::default());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let hold_next = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(tokio::sync::Notify::new());
    let expire_next = Arc::new(AtomicBool::new(false));
    let refresh_count = Arc::new(AtomicUsize::new(0));
    let refresh_entered = Arc::new(tokio::sync::Notify::new());
    let refresh_finished = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route(
            "/api/client/v1/auth/refresh",
            post({
                let refresh_count = refresh_count.clone();
                let refresh_entered = refresh_entered.clone();
                let refresh_finished = refresh_finished.clone();
                move |Json(request): Json<Value>| {
                    let refresh_count = refresh_count.clone();
                    let refresh_entered = refresh_entered.clone();
                    let refresh_finished = refresh_finished.clone();
                    async move {
                        assert_eq!(request["refresh_token"], "refresh-token");
                        refresh_count.fetch_add(1, Ordering::SeqCst);
                        refresh_entered.notify_one();
                        refresh_finished.notified().await;
                        Json(issued_tokens("access-token"))
                    }
                }
            }),
        )
        .route(
            "/api/client/v1/bootstrap",
            get({
                let requests = requests.clone();
                let hold_next = hold_next.clone();
                let entered = entered.clone();
                let expire_next = expire_next.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                      state: State<Arc<MockPanelState>>,
                      headers: HeaderMap| {
                    let requests = requests.clone();
                    let hold_next = hold_next.clone();
                    let entered = entered.clone();
                    let expire_next = expire_next.clone();
                    async move {
                        requests.lock().unwrap().push(peer);
                        if hold_next.swap(false, Ordering::SeqCst) {
                            entered.notify_one();
                            std::future::pending::<()>().await;
                        }
                        if expire_next.swap(false, Ordering::SeqCst) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "request_id": "expired",
                                    "code": "unauthorized",
                                    "message": "Access token expired",
                                })),
                            )
                                .into_response();
                        }
                        bootstrap(state, headers).await.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/client/v1/device/bind-peer",
            post({
                let requests = requests.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>, state, headers, body| {
                    requests.lock().unwrap().push(peer);
                    bind_peer(state, headers, body)
                }
            }),
        )
        .with_state(panel_state);
    let listener = tokio::net::TcpListener::bind(bind_address).await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let (bootstrap_change, bootstrap_changes) = tokio::sync::watch::channel(());
    let route = Arc::new(AtomicU64::new(1));
    let change_during_snapshot = Arc::new(AtomicBool::new(false));
    let application = support::application(
        Arc::new(ClientApi::new(&base_url).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(network_changes)
    .with_android_start_route(bootstrap_changes, {
        let route = route.clone();
        let network_change = network_change.clone();
        let change_during_snapshot = change_during_snapshot.clone();
        move || {
            let snapshot = NonZeroU64::new(route.load(Ordering::SeqCst));
            if change_during_snapshot.swap(false, Ordering::SeqCst) {
                network_change.send_replace(());
            }
            snapshot
        }
    });
    application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap();
    let epoch = application.begin_start_attempt();
    application
        .bootstrap_for_android_start(NOW, epoch)
        .await
        .unwrap();
    application
        .prepare_android_start_transport(Duration::from_millis(1_999))
        .unwrap();
    application.bootstrap(NOW).await.unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0], requests[1],
            "the first Start boundary discarded a warm socket"
        );
        assert_eq!(
            requests[1], requests[2],
            "the later Start boundary discarded a warm socket"
        );
    }

    // The active default changes while idle, before the queued callback arrives.
    route.store(2, Ordering::SeqCst);
    application
        .bootstrap_for_android_start(NOW, epoch)
        .await
        .unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_ne!(
            requests[2], requests[3],
            "idle handoff reused the retired socket"
        );
    }

    hold_next.store(true, Ordering::SeqCst);
    let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            entered.notified().await;
            bootstrap_change.send_replace(());
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(
                requests.lock().unwrap().len(),
                5,
                "quiet availability replayed a GET already on a known route"
            );
            route.store(3, Ordering::SeqCst);
            network_change.send_replace(());
        })
    })
    .await
    .expect("preflight bootstrap remained on the retired socket");
    response.unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 6);
        assert_eq!(requests[3], requests[4]);
        assert_ne!(requests[4], requests[5], "the replay needs a fresh socket");
    }

    change_during_snapshot.store(true, Ordering::SeqCst);
    application
        .prepare_android_start_transport(Duration::ZERO)
        .unwrap();
    application.bootstrap(NOW).await.unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_ne!(
            requests[5], requests[6],
            "the snapshot raced a validated handoff"
        );
    }

    // No validated default means a socket cannot be attributed to this route.
    route.store(0, Ordering::SeqCst);
    application
        .prepare_android_start_transport(Duration::ZERO)
        .unwrap();
    application.bootstrap(NOW).await.unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_ne!(requests[6], requests[7]);
    }

    hold_next.store(true, Ordering::SeqCst);
    let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            entered.notified().await;
            hold_next.store(true, Ordering::SeqCst);
            route.store(4, Ordering::SeqCst);
            bootstrap_change.send_replace(());
            entered.notified().await;
            route.store(5, Ordering::SeqCst);
            network_change.send_replace(());
        })
    })
    .await
    .expect("first validated route did not wake the preflight");
    response.unwrap();
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 11);
        assert_ne!(requests[8], requests[9]);
        assert_ne!(
            requests[9], requests[10],
            "quiet availability spent the real handoff replay"
        );
    }

    expire_next.store(true, Ordering::SeqCst);
    let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            refresh_entered.notified().await;
            route.store(6, Ordering::SeqCst);
            refresh_finished.notify_one();
        })
    })
    .await
    .expect("the owner refresh did not complete");
    response.unwrap();
    assert_eq!(refresh_count.load(Ordering::SeqCst), 1);
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 13);
        assert_eq!(requests[10], requests[11]);
        assert_ne!(
            requests[11], requests[12],
            "GET after refresh used the retired socket"
        );
    }

    hold_next.store(true, Ordering::SeqCst);
    let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(application.bootstrap_for_android_start(NOW, epoch), async {
            entered.notified().await;
            application.signal_start_cancellation();
            route.store(7, Ordering::SeqCst);
            network_change.send_replace(());
        })
    })
    .await
    .expect("Stop did not cancel the stalled bootstrap");
    assert!(matches!(
        response,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert_eq!(requests.lock().unwrap().len(), 14);
    application.finish_start_attempt();

    let epoch = application.begin_start_attempt();
    let bootstrap = application
        .bootstrap_for_android_start(NOW, epoch)
        .await
        .unwrap();
    application
        .prepare_android_start_transport(Duration::from_secs(2))
        .unwrap();
    application
        .bind_peer_for_start(
            BindPeerRequest {
                peer_id: "3".into(),
                expected_binding_id: None,
                expected_preference_revision: None,
                preferred_layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
            },
            bootstrap.binding.as_ref(),
            epoch,
        )
        .await
        .unwrap();
    application.finish_start_attempt();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 16, "the binding is sent exactly once");
    assert_ne!(
        requests[14], requests[15],
        "long provision needs a fresh socket before binding"
    );
    server.abort();
}

#[tokio::test]
async fn android_legacy_start_bind_refreshes_before_each_send_without_handoff_replay() {
    use axum::response::IntoResponse;
    use std::num::NonZeroU64;

    let bootstrap_peer = Arc::new(Mutex::new(None));
    let posts = Arc::new(Mutex::new(Vec::new()));
    let refresh_entered = Arc::new(tokio::sync::Notify::new());
    let finish_refresh = Arc::new(tokio::sync::Notify::new());
    let bind_held = Arc::new(tokio::sync::Notify::new());
    let finish_bind = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route(
            "/api/client/v1/bootstrap",
            get({
                let bootstrap_peer = bootstrap_peer.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>, state, headers| {
                    *bootstrap_peer.lock().unwrap() = Some(peer);
                    bootstrap(state, headers)
                }
            }),
        )
        .route(
            "/api/client/v1/auth/refresh",
            post({
                let refresh_entered = refresh_entered.clone();
                let finish_refresh = finish_refresh.clone();
                move |Json(request): Json<Value>| async move {
                    assert_eq!(request["refresh_token"], "refresh-token");
                    refresh_entered.notify_one();
                    finish_refresh.notified().await;
                    Json(issued_tokens("refreshed-access-token"))
                }
            }),
        )
        .route(
            "/api/client/v1/device/bind-peer",
            post({
                let posts = posts.clone();
                let bind_held = bind_held.clone();
                let finish_bind = finish_bind.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                      headers: HeaderMap,
                      Json(request): Json<Value>| {
                    let number = {
                        let mut posts = posts.lock().unwrap();
                        let token = headers.get(AUTHORIZATION).unwrap().to_str().unwrap();
                        posts.push((peer, token.to_owned(), request));
                        posts.len()
                    };
                    let bind_held = bind_held.clone();
                    let finish_bind = finish_bind.clone();
                    async move {
                        if number == 1 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "request_id": "expired",
                                    "code": "unauthorized",
                                    "message": "Access token expired",
                                })),
                            )
                                .into_response();
                        }
                        if number == 3 {
                            bind_held.notify_one();
                            finish_bind.notified().await;
                        }
                        Json(json!({
                            "api_version": "1",
                            "request_id": "legacy-bound",
                            "binding": binding(),
                            "configuration": null,
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .with_state(Arc::new(MockPanelState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let (handoff, changes) = tokio::sync::watch::channel(());
    let (_availability, available) = tokio::sync::watch::channel(());
    let route = Arc::new(AtomicU64::new(1));
    let application = support::application(
        Arc::new(ClientApi::new(&base_url).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(changes)
    .with_android_start_route(available, {
        let route = route.clone();
        move || NonZeroU64::new(route.load(Ordering::SeqCst))
    });
    application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap();
    application
        .prepare_android_start_transport(Duration::ZERO)
        .unwrap();
    route.store(2, Ordering::SeqCst);
    let request = BindPeerRequest {
        peer_id: "3".into(),
        expected_binding_id: Some("binding-1".into()),
        expected_preference_revision: NonZeroU64::new(7),
        preferred_layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
    };
    let (bound, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            application.bind_peer_for_android_legacy_start(request.clone()),
            async {
                refresh_entered.notified().await;
                route.store(3, Ordering::SeqCst);
                finish_refresh.notify_one();
            }
        )
    })
    .await
    .expect("legacy bind waited on the retired socket after owner refresh");
    assert_eq!(bound.unwrap().request_id, "legacy-bound");
    {
        let posts = posts.lock().unwrap();
        assert_eq!(posts.len(), 2);
        assert_ne!(
            posts[0].0,
            bootstrap_peer.lock().unwrap().unwrap(),
            "legacy Bind reused the preflight socket after a route change"
        );
        assert_ne!(
            posts[0].0, posts[1].0,
            "legacy Bind reused the retired socket after 401 refresh"
        );
        assert_eq!(posts[0].1, "Bearer access-token");
        assert_eq!(posts[1].1, "Bearer refreshed-access-token");
    }

    application.begin_start_attempt();
    let (bound, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            application.bind_peer_for_android_legacy_start(request.clone()),
            async {
                bind_held.notified().await;
                route.store(4, Ordering::SeqCst);
                handoff.send_replace(());
                assert!(application.signal_start_cancellation());
                tokio::time::sleep(Duration::from_millis(40)).await;
                finish_bind.notify_one();
            }
        )
    })
    .await
    .expect("legacy Bind did not complete its existing request");
    assert_eq!(bound.unwrap().request_id, "legacy-bound");
    application.finish_start_attempt();
    let posts = posts.lock().unwrap();
    assert_eq!(posts.len(), 3, "handoff must not replay legacy Bind");
    let expected_request = serde_json::to_value(request).unwrap();
    assert!(posts.iter().all(|(_, _, body)| body == &expected_request));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_start_binding_replays_only_the_exact_fresh_preference_revision() {
    use axum::response::IntoResponse;
    use nelomai_contracts::PeerBinding;
    use std::num::NonZeroU64;

    let panel_state = Arc::new(MockPanelState::default());
    panel_state.bound.store(true, Ordering::SeqCst);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let first_post = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route(
            "/api/client/v1/auth/refresh",
            post(|Json(request): Json<Value>| async move {
                assert_eq!(request["refresh_token"], "refresh-token");
                Json(issued_tokens("refreshed-access-token"))
            }),
        )
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route(
            "/api/client/v1/device/bind-peer",
            post({
                let requests = requests.clone();
                let first_post = first_post.clone();
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                      headers: HeaderMap,
                      Json(request): Json<Value>| {
                    let requests = requests.clone();
                    let first_post = first_post.clone();
                    async move {
                        let post_number = {
                            let mut requests = requests.lock().unwrap();
                            requests.push((peer, request));
                            requests.len()
                        };
                        let expected_token = if post_number <= 2 {
                            "Bearer access-token"
                        } else {
                            "Bearer refreshed-access-token"
                        };
                        assert_eq!(
                            headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
                            expected_token,
                        );
                        if matches!(post_number, 1 | 4..=8) {
                            first_post.notify_one();
                            std::future::pending::<()>().await;
                        }
                        if post_number == 2 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "request_id": "expired",
                                    "code": "unauthorized",
                                    "message": "Access token expired",
                                })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "api_version": "1",
                            "request_id": "bind-handoff",
                            "binding": binding(),
                            "configuration": null
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .with_state(panel_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let (bootstrap_change, bootstrap_changes) = tokio::sync::watch::channel(());
    let application = support::application(
        Arc::new(ClientApi::new(&base_url).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(network_changes)
    .with_android_start_route(bootstrap_changes, || Some(NonZeroU64::MIN));
    let legacy = application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap()
        .binding
        .unwrap();
    assert_eq!(legacy.preference_revision, None);
    panel_state
        .binding_preference_revision
        .store(7, Ordering::SeqCst);
    let fresh = application.bootstrap(NOW).await.unwrap().binding.unwrap();

    let request = BindPeerRequest {
        peer_id: "3".into(),
        expected_binding_id: Some("binding-1".into()),
        // A revision supplied by the UI cannot authorize the retry.
        expected_preference_revision: Some(NonZeroU64::MIN),
        preferred_layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
    };
    let expected_request = serde_json::to_value(BindPeerRequest {
        expected_preference_revision: NonZeroU64::new(7),
        ..request.clone()
    })
    .unwrap();
    let epoch = application.begin_start_attempt();
    let response = tokio::time::timeout(Duration::from_secs(2), async {
        let (response, ()) = tokio::join!(
            application.bind_peer_for_start(request.clone(), Some(&fresh), epoch),
            async {
                first_post.notified().await;
                bootstrap_change.send_replace(());
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert_eq!(
                    requests.lock().unwrap().len(),
                    1,
                    "first usable or same-route revalidation replayed a binding mutation"
                );
                network_change.send_replace(());
            },
        );
        response
    })
    .await
    .expect("binding waited for the response on the retired network")
    .unwrap();
    assert_eq!(response.request_id, "bind-handoff");
    application.finish_start_attempt();
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|(_, body)| *body == expected_request));
        assert_ne!(requests[0].0, requests[1].0);
    }

    let epoch = application.begin_start_attempt();
    let stopped = tokio::time::timeout(Duration::from_secs(2), async {
        let (stopped, ()) = tokio::join!(
            application.bind_peer_for_start(request.clone(), Some(&fresh), epoch),
            async {
                first_post.notified().await;
                application.signal_start_cancellation();
            },
        );
        stopped
    })
    .await
    .expect("Stop waited for the binding HTTP timeout");
    assert!(matches!(
        stopped,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    application.finish_start_attempt();
    assert_eq!(requests.lock().unwrap().len(), 4);

    let different_binding = PeerBinding {
        id: "binding-2".into(),
        ..fresh.clone()
    };
    let different_peer = PeerBinding {
        peer_id: "4".into(),
        ..fresh.clone()
    };
    let unguarded = BindPeerRequest {
        expected_binding_id: None,
        ..request.clone()
    };
    for (request, binding) in [
        (request.clone(), &legacy),
        (request.clone(), &different_binding),
        (request.clone(), &different_peer),
        (unguarded, &fresh),
    ] {
        let count_before = requests.lock().unwrap().len();
        let epoch = application.begin_start_attempt();
        let stopped = tokio::time::timeout(Duration::from_secs(2), async {
            let (stopped, ()) = tokio::join!(
                application.bind_peer_for_start(request, Some(binding), epoch),
                async {
                    first_post.notified().await;
                    network_change.send_replace(());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    application.signal_start_cancellation();
                },
            );
            stopped
        })
        .await
        .unwrap();
        assert!(matches!(
            stopped,
            Err(ApplicationError::Core(CoreError::StartCancelled))
        ));
        application.finish_start_attempt();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), count_before + 1);
        assert!(requests
            .last()
            .unwrap()
            .1
            .get("expected_preference_revision")
            .is_none());
    }

    let epoch = application.begin_start_attempt();
    application
        .bind_peer_for_start(request, Some(&legacy), epoch)
        .await
        .unwrap();
    application.finish_start_attempt();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 9);
    assert_eq!(requests[8].1["expected_binding_id"], "binding-1");
    assert!(requests[8].1.get("expected_preference_revision").is_none());
    server.abort();
}

#[tokio::test]
async fn foreground_start_binding_handoff_respects_retry_after_from_service_unavailable() {
    assert_foreground_start_binding_handoff_respects_retry_after(StatusCode::SERVICE_UNAVAILABLE)
        .await;
}

#[tokio::test]
async fn foreground_start_binding_handoff_respects_retry_after_from_conflict() {
    assert_foreground_start_binding_handoff_respects_retry_after(StatusCode::CONFLICT).await;
}

async fn assert_foreground_start_binding_handoff_respects_retry_after(status: StatusCode) {
    use axum::{body::Body, response::IntoResponse};
    use futures_util::{stream, StreamExt};
    use std::{convert::Infallible, num::NonZeroU64, time::Instant};

    let panel_state = Arc::new(MockPanelState::default());
    panel_state.bound.store(true, Ordering::SeqCst);
    panel_state
        .binding_preference_revision
        .store(7, Ordering::SeqCst);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let first_body = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route(
            "/api/client/v1/device/bind-peer",
            post({
                let requests = requests.clone();
                let first_body = first_body.clone();
                move |headers: HeaderMap, Json(request): Json<Value>| {
                    let requests = requests.clone();
                    let first_body = first_body.clone();
                    async move {
                        assert_authenticated(&headers);
                        assert_eq!(request["expected_preference_revision"], 7);
                        let request_number = {
                            let mut requests = requests.lock().unwrap();
                            requests.push((Instant::now(), request));
                            requests.len()
                        };
                        if request_number == 1 {
                            let body = Body::from_stream(
                                stream::once(async move {
                                    first_body.notify_one();
                                    Ok::<_, Infallible>("{")
                                })
                                .chain(stream::pending()),
                            );
                            return (status, [("Retry-After", "1")], body).into_response();
                        }
                        if request_number == 3 {
                            let code = if status == StatusCode::CONFLICT {
                                "runtime_switch_pending"
                            } else {
                                "binding_busy"
                            };
                            return (
                                status,
                                [("Retry-After", "1")],
                                Json(json!({
                                    "request_id": "binding-rejected",
                                    "code": code,
                                    "message": "Binding temporarily blocked"
                                })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "api_version": "1",
                            "request_id": "binding-replayed",
                            "binding": binding(),
                            "configuration": null
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .with_state(panel_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api =
        Arc::new(ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let application = support::application(
        api,
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(network_changes);
    let fresh = application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap()
        .binding
        .unwrap();
    assert_eq!(fresh.preference_revision, NonZeroU64::new(7));
    let request = BindPeerRequest {
        peer_id: "3".into(),
        expected_binding_id: Some("binding-1".into()),
        expected_preference_revision: None,
        preferred_layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
    };
    let epoch = application.begin_start_attempt();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            application.bind_peer_for_start(request.clone(), Some(&fresh), epoch),
            async {
                first_body.notified().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                network_change.send_replace(());
            },
        )
    })
    .await
    .unwrap();
    application.finish_start_attempt();
    assert_eq!(result.unwrap().request_id, "binding-replayed");
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].1, requests[1].1);
        assert!(
            requests[1].0.duration_since(requests[0].0) >= Duration::from_secs(1),
            "Binding replayed before the HTTP Retry-After elapsed"
        );
    }

    let epoch = application.begin_start_attempt();
    let rejected = application
        .bind_peer_for_start(request, Some(&fresh), epoch)
        .await;
    application.finish_start_attempt();
    server.abort();
    let code = if status == StatusCode::CONFLICT {
        "runtime_switch_pending"
    } else {
        "binding_busy"
    };
    assert!(matches!(
        rejected,
        Err(ApplicationError::Api(nelomai_client_core::CoreApiError::Rejected {
            code: actual_code,
            message,
            retry_after_seconds: Some(1),
        })) if actual_code == code && message == "Binding temporarily blocked"
    ));
    assert_eq!(requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn foreground_v2_start_handoff_respects_retry_after_while_body_is_pending() {
    assert_foreground_v2_start_respects_retry_after(true).await;
}

#[tokio::test]
async fn foreground_v2_start_respects_retry_after_when_error_body_is_invalid() {
    assert_foreground_v2_start_respects_retry_after(false).await;
}

async fn assert_foreground_v2_start_respects_retry_after(handoff: bool) {
    use axum::{body::Body, response::IntoResponse};
    use futures_util::stream;
    use std::{convert::Infallible, time::Instant};

    let panel_state = Arc::new(MockPanelState::default());
    panel_state.bound.store(true, Ordering::SeqCst);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let first_body = Arc::new(tokio::sync::Notify::new());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route(
            "/api/client/v1/connections/start",
            post({
                let requests = requests.clone();
                let first_body = first_body.clone();
                move |headers: HeaderMap, Json(request): Json<Value>| {
                    let requests = requests.clone();
                    let first_body = first_body.clone();
                    async move {
                        use futures_util::StreamExt;
                        assert_authenticated(&headers);
                        assert_eq!(request["recovery_contract_version"], 2);
                        let first = {
                            let mut requests = requests.lock().unwrap();
                            requests.push((Instant::now(), request));
                            requests.len() == 1
                        };
                        if !first {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "request_id": "next-start",
                                    "code": "connection_access_expired",
                                    "message": "test response"
                                })),
                            )
                                .into_response();
                        }
                        let body = if handoff {
                            Body::from_stream(
                                stream::once(async move {
                                    first_body.notify_one();
                                    Ok::<_, Infallible>("{")
                                })
                                .chain(stream::pending()),
                            )
                        } else {
                            Body::from("invalid JSON")
                        };
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [("Retry-After", "1")],
                            body,
                        )
                            .into_response()
                    }
                }
            }),
        )
        .with_state(panel_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api =
        Arc::new(ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let application = support::application(
        api,
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(network_changes);
    application
        .login(
            LoginParameters {
                login: "test".into(),
                password: "password".into(),
                device_name: "Test Mac".into(),
            },
            NOW,
        )
        .await
        .unwrap();
    let options = ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(application.start_recovery_v2(options, NOW, true), async {
            if handoff {
                first_body.notified().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                network_change.send_replace(());
            }
        })
    })
    .await
    .unwrap();
    server.abort();
    assert!(matches!(
        result,
        Err(ApplicationError::Core(CoreError::Api(nelomai_client_core::CoreApiError::Rejected { code, .. })))
            if code == "connection_access_expired"
    ));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].1, requests[1].1);
    assert!(
        requests[1].0.duration_since(requests[0].0) >= Duration::from_secs(1),
        "Start replayed before the HTTP Retry-After elapsed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_http_client_completes_dynamic_stray_warm_reconnect_flow() {
    Box::pin(exercise_dynamic_stray(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_stop_precedes_delayed_stray_pin_and_unpin_replies() {
    Box::pin(exercise_dynamic_stray(true)).await;
}

async fn exercise_dynamic_stray(overlap: bool) {
    let panel_state = Arc::new(MockPanelState::default());
    let router = Router::new()
        .route("/api/client/v1/auth/login", post(login))
        .route("/api/client/v1/auth/logout", post(logout))
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route("/api/client/v1/peer-options", get(peer_options))
        .route("/api/client/v1/device/bind-peer", post(bind_peer))
        .route("/api/client/v1/device/unbind-peer", post(unbind_peer))
        .route("/api/client/v1/server-candidates", get(server_candidates))
        .route("/api/client/v1/connections/start", post(start_connection))
        .route("/api/client/v1/connections/stop", post(stop_connection))
        .route("/api/client/v1/connections/pin-stray", post(pin_stray))
        .route("/api/client/v1/connections/unpin-stray", post(unpin_stray))
        .route("/probe/stray", get(probe))
        .with_state(panel_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    *panel_state.base_url.lock().unwrap() = base_url.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let api = Arc::new(ClientApi::new(&base_url).unwrap());
    let store = Arc::new(MemoryStore::default());
    let tunnel = Arc::new(RecordingTunnel::default());
    let application =
        support::application(api, store.clone(), tunnel.clone(), Arc::new(NoopLogger));
    assert!(application.stop_for_shutdown().await.unwrap().is_none());

    let initial = application
        .login(
            LoginParameters {
                login: "test".to_string(),
                password: "password".to_string(),
                device_name: "Test Mac".to_string(),
            },
            NOW,
        )
        .await
        .unwrap();
    assert!(initial.binding.is_none());
    assert_eq!(application.state().await.phase, Phase::NeedsPeerBinding);

    let peers = application.peer_options().await.unwrap();
    assert_eq!(peers.peers[0].id, "3");
    assert_eq!(peers.peers[0].comment.as_deref(), Some("Ноутбук"));

    application
        .bind_peer(BindPeerRequest {
            peer_id: "3".to_string(),
            expected_binding_id: None,
            expected_preference_revision: None,
            preferred_layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
        })
        .await
        .unwrap();
    let ready = application.bootstrap(NOW).await.unwrap();
    assert!(ready.binding.is_some());
    assert_eq!(application.state().await.phase, Phase::Ready);

    let options = ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    };
    let first = Box::pin(application.start(options.clone(), NOW))
        .await
        .unwrap();
    assert_eq!(first.lease_id, LEASE_ID);
    assert_eq!(application.state().await.phase, Phase::Connected);
    // Desktop still cleans up an unexpected native stop without a prior journal.
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopping;
    let observation = application.begin_foreground_observation().await;
    assert_eq!(
        application
            .foreground_state_guarded(observation, None, || true)
            .await
            .phase,
        Phase::Stopping
    );
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    assert!(!application.has_pending_stop_cleanup().unwrap());
    assert!(application.retry_pending_stop().await.unwrap().is_some());
    assert!(!application.has_pending_stop_cleanup().unwrap());
    assert_eq!(application.state().await.phase, Phase::Ready);
    Box::pin(application.start(options.clone(), NOW))
        .await
        .unwrap();

    if overlap {
        panel_state.hold_pin_change.store(true, Ordering::SeqCst);
        for pin in [true, false] {
            let change = async {
                if pin {
                    application.pin_stray().await
                } else {
                    application.unpin_stray(LEASE_ID, NOW + 30).await
                }
            };
            let (changed, journal) = tokio::join!(Box::pin(change), async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    panel_state.pin_change_seen.notified(),
                )
                .await
                .unwrap();
                tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    Box::pin(application.stop()),
                )
                .await
                .expect("Stop waited on the panel")
                .unwrap();
                assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
                let journal = store
                    .load()
                    .unwrap()
                    .unwrap()
                    .pending_compensation_stop
                    .unwrap();
                panel_state.release_pin_change.notify_one();
                journal
            });
            assert_eq!(changed.unwrap().pinned, pin);
            assert_eq!(application.state().await.phase, Phase::Stopping);
            let saved = store.load().unwrap().unwrap();
            assert_eq!(saved.pending_compensation_stop, Some(journal));
            assert_eq!(saved.pinned_connection.is_some(), pin);
            application.retry_pending_stop().await.unwrap().unwrap();
            assert_eq!(application.state().await.phase, Phase::Ready);
            if pin {
                assert!(
                    Box::pin(application.start(options.clone(), NOW + 30))
                        .await
                        .unwrap()
                        .pinned
                );
            }
        }
        server.abort();
        return;
    }

    let pinned = application.pin_stray().await.unwrap();
    assert!(pinned.pinned);
    assert!(store.load().unwrap().unwrap().pinned_connection.is_some());

    let stopped = application.stop_for_shutdown().await.unwrap().unwrap();
    assert_eq!(stopped.lease_id, LEASE_ID);
    assert_eq!(application.state().await.phase, Phase::Ready);
    assert!(application.stop_for_shutdown().await.unwrap().is_none());

    Box::pin(application.start(options.clone(), NOW + 1))
        .await
        .unwrap();
    application.stop().await.unwrap();
    assert!(application.local_stop_pending_cleanup().await);
    assert_eq!(application.state().await.phase, Phase::Stopping);
    // A local stop must wake cleanup even before the scheduler starts waiting.
    tokio::time::timeout(
        std::time::Duration::from_millis(100),
        application.wait_for_pending_stop(),
    )
    .await
    .expect("local stop did not wake background cleanup");
    // Bootstrap may reset the phase to Ready while the durable cleanup remains.
    application.bootstrap(NOW + 2).await.unwrap();
    assert!(application.retry_pending_stop().await.unwrap().is_some());
    assert!(!application.local_stop_pending_cleanup().await);

    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            application.wait_for_pending_stop(),
        )
        .await
        .is_err(),
        "cleanup must not wake itself in a busy retry loop"
    );

    let second = Box::pin(application.start(options, NOW + 30))
        .await
        .unwrap();
    assert_eq!(second.lease_id, LEASE_ID);
    assert!(second.pinned);
    let unpinned = application.unpin_stray(LEASE_ID, NOW + 30).await.unwrap();
    assert!(!unpinned.pinned);
    assert_eq!(
        tunnel.configurations.lock().unwrap().as_slice(),
        [CONFIGURATION, CONFIGURATION, CONFIGURATION, CONFIGURATION]
    );
    assert_eq!(panel_state.candidate_requests.load(Ordering::SeqCst), 1);
    assert_eq!(panel_state.probe_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        panel_state.start_operations.lock().unwrap()[2],
        LEASE_ID,
        "warm reconnect must reuse the panel lease id"
    );

    let unbound = application.unbind_peer().await.unwrap();
    assert!(unbound.binding.is_none());
    assert_eq!(application.state().await.phase, Phase::NeedsPeerBinding);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.saved_connection.is_none());
    assert!(stored.pinned_connection.is_none());

    application.logout().await.unwrap();
    let stored = store.load().unwrap().unwrap();
    assert!(stored.access_token.is_none());
    assert!(stored.refresh_token.is_none());
    assert!(!stored.install_secret.is_empty());
    assert_eq!(application.state().await.phase, Phase::SignedOut);

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_tunnel_api_uses_authenticated_versioned_routes() {
    let panel_state = Arc::new(MockPanelState::default());
    let router = Router::new()
        .route(
            "/api/client/v1/split-tunnel/revision",
            get(split_tunnel_revision),
        )
        .route(
            "/api/client/v1/split-tunnel/policy",
            get(split_tunnel_policy),
        )
        .route(
            "/api/client/v1/split-tunnel/settings",
            put(split_tunnel_settings),
        )
        .route(
            "/api/client/v1/split-tunnel/apply-result",
            post(split_tunnel_apply_result),
        )
        .route(
            "/api/client/v1/split-tunnel/address-rules",
            post(split_tunnel_add_address_rule),
        )
        .route(
            "/api/client/v1/split-tunnel/address-rules/{rule_id}",
            delete(split_tunnel_remove_address_rule),
        )
        .with_state(panel_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let api = ClientApi::new(&base_url).unwrap();

    let revision = api.split_tunnel_revision("access-token").await.unwrap();
    assert!(revision.enabled);
    assert_eq!(revision.revision, 7);
    let policy = api.split_tunnel_policy("access-token").await.unwrap();
    assert_eq!(policy.policy_hash, split_policy_hash());

    let settings = SplitTunnelSettingsUpdate {
        mode: SplitTunnelMode::ExcludeSelected,
        exclude_local_networks: true,
        selected_packages: vec![SplitTunnelSelectedPackage {
            package_id: "com.example.app".to_string(),
            display_name: "Example".to_string(),
        }],
    };
    let updated = api
        .update_split_tunnel_settings("access-token", &settings)
        .await
        .unwrap();
    assert_eq!(updated.selected_packages, ["com.example.app"]);

    let with_address = api
        .add_split_tunnel_address_rule(
            "access-token",
            &SplitTunnelAddressRuleUpdate {
                value: "example.com".to_string(),
                scope: SplitTunnelAddressRuleScope::AllDevices,
            },
        )
        .await
        .unwrap();
    assert_eq!(with_address.format_version, 2);
    assert_eq!(with_address.address_rules[0].value, "example.com");
    let without_address = api
        .remove_split_tunnel_address_rule(
            "access-token",
            42,
            SplitTunnelAddressRuleScope::AllDevices,
        )
        .await
        .unwrap();
    assert!(without_address.address_rules.is_empty());

    let result = SplitTunnelApplyResult {
        format_version: 1,
        revision: 7,
        force_revision: 2,
        address_revision: 0,
        policy_hash: split_policy_hash(),
        status: SplitTunnelApplyStatus::Applied,
        error_code: None,
        applied_at: "2026-07-30T12:01:00Z".to_string(),
    };
    let accepted = api
        .report_split_tunnel_apply_result("access-token", &result)
        .await
        .unwrap();
    assert_eq!(accepted.request_id, "req-split-apply");
    assert_eq!(
        panel_state.split_settings_requests.load(Ordering::SeqCst),
        1
    );
    assert_eq!(panel_state.split_apply_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        panel_state
            .split_address_add_requests
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        panel_state
            .split_address_remove_requests
            .load(Ordering::SeqCst),
        1
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_tunnel_policy_rejects_body_above_one_megabyte_before_json() {
    let router = Router::new().route(
        "/api/client/v1/split-tunnel/policy",
        get(oversized_split_tunnel_policy),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let api = ClientApi::new(&base_url).unwrap();

    let error = api.split_tunnel_policy("access-token").await.unwrap_err();
    assert_eq!(error.stable_code(), Some("split_tunnel_policy_too_large"));
    assert!(!format!("{error}").contains("com.secret"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_tunnel_settings_limits_are_enforced_before_transmission() {
    let panel_state = Arc::new(MockPanelState::default());
    let router = Router::new()
        .route(
            "/api/client/v1/split-tunnel/settings",
            put(split_tunnel_settings),
        )
        .with_state(panel_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let api = ClientApi::new(&base_url).unwrap();
    let package = SplitTunnelSelectedPackage {
        package_id: "com.example.app".to_string(),
        display_name: "Example".to_string(),
    };
    let too_many = SplitTunnelSettingsUpdate {
        mode: SplitTunnelMode::ExcludeSelected,
        exclude_local_networks: true,
        selected_packages: vec![package; 513],
    };
    let error = api
        .update_split_tunnel_settings("access-token", &too_many)
        .await
        .unwrap_err();
    assert_eq!(
        error.stable_code(),
        Some("split_tunnel_selected_packages_limit")
    );

    let too_large = SplitTunnelSettingsUpdate {
        mode: SplitTunnelMode::ExcludeSelected,
        exclude_local_networks: true,
        selected_packages: vec![SplitTunnelSelectedPackage {
            package_id: "com.example.large".to_string(),
            display_name: "x".repeat(300_000),
        }],
    };
    let error = api
        .update_split_tunnel_settings("access-token", &too_large)
        .await
        .unwrap_err();
    assert_eq!(error.stable_code(), Some("split_tunnel_settings_too_large"));
    assert_eq!(
        panel_state.split_settings_requests.load(Ordering::SeqCst),
        0
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_intent_background_routes_use_device_auth_but_probes_do_not() {
    let panel_state = Arc::new(MockPanelState::default());
    let router = Router::new()
        .route(
            "/api/client/v1/background/capabilities",
            get(background_capabilities),
        )
        .route(
            "/api/client/v1/background/server-candidates",
            get(background_server_candidates),
        )
        .route(
            "/api/client/v1/background/operations/reconcile",
            post(background_operation_reconcile),
        )
        .route("/probe/background", get(background_probe))
        .with_state(panel_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    *panel_state.base_url.lock().unwrap() = base_url.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let api = ClientApi::new(&base_url).unwrap();

    let capability = api
        .background_capabilities("background-token")
        .await
        .unwrap();
    assert!(capability.capability.connection_intent_recovery_v1);

    let candidates = api
        .background_candidates("background-token", Layer::Stray, EgressMode::Ipv4)
        .await
        .unwrap();
    assert_eq!(candidates.candidates.len(), 1);
    api.probe_candidate_latency_ms(&candidates.candidates[0].probe_url)
        .await
        .unwrap();

    let reconciled = api
        .reconcile_background_operation(
            "background-token",
            &OperationReconcileRequest {
                operation_id: "11111111-1111-4111-8111-111111111111".to_string(),
                kind: OperationKind::Start,
                contract_version: 1,
                request_fingerprint: "a".repeat(64),
                cancel_if_absent: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(reconciled.state, OperationState::Compensating);
    assert!(reconciled.cancel_requested);

    let stalled = api
        .reconcile_background_operation(
            "background-token",
            &OperationReconcileRequest {
                operation_id: "22222222-2222-4222-8222-222222222222".to_string(),
                kind: OperationKind::StalledStop,
                contract_version: 1,
                request_fingerprint:
                    "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f".to_string(),
                cancel_if_absent: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(stalled.state, OperationState::Terminal);
    assert_eq!(
        stalled.lease_status,
        Some(nelomai_contracts::LeaseStatus::Failed)
    );
    let reconcile_requests = panel_state.reconcile_requests.lock().unwrap();
    assert_eq!(reconcile_requests.len(), 2);
    assert_eq!(reconcile_requests[0]["kind"], "start");
    assert_eq!(reconcile_requests[0]["cancel_if_absent"], true);
    assert_eq!(reconcile_requests[1]["kind"], "stalled_stop");
    assert_eq!(reconcile_requests[1]["contract_version"], 1);
    assert_eq!(
        reconcile_requests[1]["request_fingerprint"],
        "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f"
    );
    assert_eq!(reconcile_requests[1]["cancel_if_absent"], false);

    server.abort();
}

async fn login(State(_state): State<Arc<MockPanelState>>, Json(body): Json<Value>) -> Json<Value> {
    assert_eq!(body["login"], "test");
    assert_eq!(body["password"], "password");
    assert_eq!(body["device_name"], "Test Mac");
    assert_eq!(body["platform"], "macos");
    assert!(body["install_secret"].as_str().unwrap().len() >= 43);
    Json(issued_tokens("access-token"))
}

fn issued_tokens(access_token: &str) -> Value {
    json!({
        "api_version": "1",
        "request_id": "login-request",
        "token_type": "Bearer",
        "access_token": access_token,
        "access_expires_in": 900,
        "refresh_token": "refresh-token",
        "refresh_expires_in": 7_776_000,
        "access": active_access(),
        "device": {
            "id": "device-1",
            "name": "Test Mac",
            "platform": "macos"
        }
    })
}

async fn logout(headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    Json(json!({
        "api_version": "1",
        "request_id": "logout-request",
        "ok": true
    }))
}

async fn split_tunnel_revision(headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    Json(json!({
        "api_version": "1",
        "request_id": "req-split-revision",
        "enabled": true,
        "revision": 7,
        "force_revision": 2
    }))
}

async fn split_tunnel_policy(headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    Json(split_tunnel_policy_json())
}

async fn split_tunnel_settings(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["mode"], "exclude_selected");
    assert_eq!(
        body["selected_packages"][0]["package_id"],
        "com.example.app"
    );
    state.split_settings_requests.fetch_add(1, Ordering::SeqCst);
    Json(split_tunnel_policy_json())
}

async fn split_tunnel_apply_result(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["status"], "applied");
    assert_eq!(body["policy_hash"], split_policy_hash());
    state.split_apply_requests.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "api_version": "1",
        "request_id": "req-split-apply",
        "ok": true
    }))
}

async fn split_tunnel_add_address_rule(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["value"], "example.com");
    assert_eq!(body["scope"], "all_devices");
    state
        .split_address_add_requests
        .fetch_add(1, Ordering::SeqCst);
    let mut policy = split_tunnel_policy_json();
    policy["format_version"] = json!(2);
    policy["address_revision"] = json!(1);
    policy["address_rules"] = json!([{
        "id": 42,
        "scope": "all_devices",
        "kind": "domain",
        "value": "example.com"
    }]);
    Json(policy)
}

async fn split_tunnel_remove_address_rule(
    State(state): State<Arc<MockPanelState>>,
    Path(rule_id): Path<i64>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(rule_id, 42);
    assert_eq!(query.get("scope").map(String::as_str), Some("all_devices"));
    state
        .split_address_remove_requests
        .fetch_add(1, Ordering::SeqCst);
    Json(split_tunnel_policy_json())
}

async fn oversized_split_tunnel_policy(headers: HeaderMap) -> String {
    assert_authenticated(&headers);
    format!("{{\"com.secret\":\"{}\"}}", "x".repeat(1024 * 1024))
}

async fn background_capabilities(headers: HeaderMap) -> Json<Value> {
    assert_device_authenticated(&headers);
    Json(json!({
        "api_version": "1",
        "request_id": "req-background-capability",
        "revision": 1,
        "expires_at": "2030-01-01T00:00:00Z",
        "connection_intent_recovery_v1": true
    }))
}

async fn background_server_candidates(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Json<Value> {
    assert_device_authenticated(&headers);
    assert_eq!(query.get("layer").map(String::as_str), Some("stray"));
    assert_eq!(query.get("egress_mode").map(String::as_str), Some("ipv4"));
    Json(json!({
        "api_version": "1",
        "request_id": "req-background-candidates",
        "candidates": [{
            "candidate_id": "opaque-background-candidate",
            "layer": "stray",
            "region_label": "Тест",
            "probe_url": format!("{}/probe/background", state.base_url.lock().unwrap()),
            "expires_at": "2030-01-01T00:00:00Z"
        }]
    }))
}

async fn background_operation_reconcile(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_device_authenticated(&headers);
    let stalled_stop = body["kind"] == "stalled_stop";
    state.reconcile_requests.lock().unwrap().push(body);
    Json(json!({
        "api_version": "1",
        "request_id": "req-background-reconcile",
        "state": if stalled_stop { "terminal" } else { "compensating" },
        "cancel_requested": !stalled_stop,
        "lease_id": LEASE_ID,
        "lease_status": if stalled_stop { "failed" } else { "issued" },
        "retry_count": 2,
        "next_attempt_at": "2030-01-01T00:00:30Z"
    }))
}

async fn background_probe(headers: HeaderMap) -> StatusCode {
    assert!(
        headers.get(AUTHORIZATION).is_none(),
        "probe endpoint must not receive a background token"
    );
    StatusCode::NO_CONTENT
}

fn assert_device_authenticated(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        Some("Device background-token")
    );
}

fn split_tunnel_policy_json() -> Value {
    json!({
        "api_version": "1",
        "request_id": "req-split-policy",
        "format_version": 1,
        "enabled": true,
        "revision": 7,
        "force_revision": 2,
        "policy_hash": split_policy_hash(),
        "mode": "exclude_selected",
        "exclude_local_networks": true,
        "mandatory_excluded_packages": ["com.mandatory.app"],
        "suggested_name_fragments": ["Яндекс"],
        "selected_packages": ["com.example.app"],
        "excluded_ipv4_cidrs": ["203.0.113.0/24"],
        "generated_at": "2026-07-30T12:00:00Z"
    })
}

fn split_policy_hash() -> String {
    format!("sha256:{}", "a".repeat(64))
}

async fn bootstrap(State(state): State<Arc<MockPanelState>>, headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    let binding = state.bound.load(Ordering::SeqCst).then(|| {
        let mut binding = binding();
        let revision = state.binding_preference_revision.load(Ordering::SeqCst);
        if revision != 0 {
            binding["preference_revision"] = json!(revision);
        }
        binding
    });
    Json(json!({
        "api_version": "1",
        "request_id": "bootstrap-request",
        "access": active_access(),
        "device": {
            "id": "device-1",
            "name": "Test Mac",
            "platform": "macos"
        },
        "binding": binding,
        "connection": null,
        "pinned_stray": null,
        "defaults": {
            "layer": "stray",
            "tic_connection_mode": "dynamic",
            "route_mode": "standalone"
        },
        "update": {
            "current_version": "0.1.0",
            "minimum_version": null,
            "update_available": false,
            "required": false,
            "release_notes": null
        }
    }))
}

async fn peer_options(headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    Json(json!({
        "api_version": "1",
        "request_id": "peer-options-request",
        "peers": [
            {
                "id": "4",
                "interface_id": "1",
                "interface_name": "Основной",
                "slot": 4,
                "name": "Основной · Пир 4",
                "comment": "Старое устройство",
                "last_handshake_at": "2026-07-25T12:00:00Z",
                "bound_to_app": false,
                "bound_to_this_device": false,
                "selectable": true
            },
            {
                "id": "3",
                "interface_id": "1",
                "interface_name": "Основной",
                "slot": 3,
                "name": "Основной · Пир 3",
                "comment": "Ноутбук",
                "last_handshake_at": null,
                "bound_to_app": false,
                "bound_to_this_device": false,
                "selectable": true
            }
        ]
    }))
}

async fn bind_peer(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["peer_id"], "3");
    assert_eq!(body["preferred_layer"], "stray");
    state.bound.store(true, Ordering::SeqCst);
    Json(json!({
        "api_version": "1",
        "request_id": "bind-request",
        "binding": binding(),
        "configuration": null
    }))
}

async fn unbind_peer(State(state): State<Arc<MockPanelState>>, headers: HeaderMap) -> Json<Value> {
    assert_authenticated(&headers);
    state.bound.store(false, Ordering::SeqCst);
    state.pinned.store(false, Ordering::SeqCst);
    Json(json!({
        "api_version": "1",
        "request_id": "unbind-request",
        "binding": null,
        "configuration": null
    }))
}

async fn server_candidates(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(query.get("layer").map(String::as_str), Some("stray"));
    state.candidate_requests.fetch_add(1, Ordering::SeqCst);
    let probe_url = format!("{}/probe/stray", state.base_url.lock().unwrap());
    Json(json!({
        "api_version": "1",
        "request_id": "candidate-request",
        "candidates": [{
            "candidate_id": "opaque-candidate-token-e2e",
            "layer": "stray",
            "region_label": "Тест",
            "probe_url": probe_url,
            "expires_at": "2030-01-01T00:00:00Z"
        }]
    }))
}

async fn probe(State(state): State<Arc<MockPanelState>>, headers: HeaderMap) -> StatusCode {
    assert!(
        headers.get(AUTHORIZATION).is_none(),
        "probe endpoint must not receive an access token"
    );
    state.probe_requests.fetch_add(1, Ordering::SeqCst);
    StatusCode::NO_CONTENT
}

async fn start_connection(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["layer"], "stray");
    assert_eq!(body["tic_connection_mode"], "dynamic");
    assert_eq!(body["route_mode"], "standalone");
    assert_eq!(
        body["probes"][0]["candidate_id"],
        "opaque-candidate-token-e2e"
    );
    let operation_id = body["operation_id"].as_str().unwrap().to_string();
    let mut operations = state.start_operations.lock().unwrap();
    let reused = !operations.is_empty();
    operations.push(operation_id);
    let pinned = state.pinned.load(Ordering::SeqCst);
    Json(json!({
        "api_version": "1",
        "request_id": "start-request",
        "connection": connection("issued", pinned),
        "configuration": CONFIGURATION,
        "reused": reused
    }))
}

async fn stop_connection(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["lease_id"], LEASE_ID);
    let pinned = state.pinned.load(Ordering::SeqCst);
    Json(json!({
        "api_version": "1",
        "request_id": "stop-request",
        "connection": connection("warm", pinned)
    }))
}

async fn pin_stray(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["lease_id"], LEASE_ID);
    state.pinned.store(true, Ordering::SeqCst);
    if state.hold_pin_change.load(Ordering::SeqCst) {
        state.pin_change_seen.notify_one();
        state.release_pin_change.notified().await;
    }
    Json(json!({
        "api_version": "1",
        "request_id": "pin-request",
        "connection": connection("connected", true)
    }))
}

async fn unpin_stray(
    State(state): State<Arc<MockPanelState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_authenticated(&headers);
    assert_eq!(body["lease_id"], LEASE_ID);
    state.pinned.store(false, Ordering::SeqCst);
    if state.hold_pin_change.load(Ordering::SeqCst) {
        state.pin_change_seen.notify_one();
        state.release_pin_change.notified().await;
    }
    Json(json!({
        "api_version": "1",
        "request_id": "unpin-request",
        "connection": connection("connected", false)
    }))
}

fn active_access() -> Value {
    json!({
        "state": "active",
        "can_login": true,
        "can_connect": true,
        "expires_at": "2030-01-01T00:00:00Z"
    })
}

fn binding() -> Value {
    json!({
        "id": "binding-1",
        "peer_id": "3",
        "interface_id": "1",
        "interface_name": "Основной",
        "slot": 3,
        "preferred_layer": "stray",
        "tic_connection_mode": "dynamic",
        "route_mode": "standalone"
    })
}

fn connection(status: &str, pinned: bool) -> Value {
    json!({
        "lease_id": LEASE_ID,
        "layer": "stray",
        "tic_connection_mode": "dynamic",
        "route_mode": "standalone",
        "status": status,
        "pinned": pinned,
        "stopped_at": (status == "warm").then_some("2027-01-15T08:00:30Z")
    })
}

fn assert_authenticated(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        Some("Bearer access-token")
    );
}
