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
    let application = support::application(
        Arc::new(ClientApi::new(&base_url).unwrap()),
        Arc::new(MemoryStore::default()),
        Arc::new(RecordingTunnel::default()),
        Arc::new(NoopLogger),
    )
    .with_start_network_changes(network_changes);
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
    let first = application.start(options.clone(), NOW).await.unwrap();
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
    application.start(options.clone(), NOW).await.unwrap();

    let pinned = application.pin_stray().await.unwrap();
    assert!(pinned.pinned);
    assert!(store.load().unwrap().unwrap().pinned_connection.is_some());

    let stopped = application.stop_for_shutdown().await.unwrap().unwrap();
    assert_eq!(stopped.lease_id, LEASE_ID);
    assert_eq!(application.state().await.phase, Phase::Ready);
    assert!(application.stop_for_shutdown().await.unwrap().is_none());

    application.start(options.clone(), NOW + 1).await.unwrap();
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

    let second = application.start(options, NOW + 30).await.unwrap();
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
