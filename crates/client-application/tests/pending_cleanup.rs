//! Exercise the scheduler entry point after reconstruction. Panel/native are
//! controlled ports; the application/core state and durable replay are real.
use async_trait::async_trait;
use nelomai_client_api::{AccessSnapshot, RuntimeAuthState, RuntimeLogin};
use nelomai_client_application::{ApplicationApi, ClientApplication};
use nelomai_client_core::{
    CoreApi, CoreApiError, CoreError, CoreLocalStop, NoopLogger, RuntimeAuthProvider,
};
use nelomai_client_storage::*;
use nelomai_client_tunnel::*;
use nelomai_contracts::*;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::Notify;

struct Store {
    paths: RuntimePaths,
    value: Mutex<RuntimeStateV1>,
    lose_stop_ack: AtomicBool,
    lose_stop_readback: AtomicBool,
}
impl RuntimeStateStore for Store {
    fn paths(&self) -> &RuntimePaths {
        &self.paths
    }
    fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
        if self.lose_stop_readback.swap(false, Ordering::SeqCst) {
            return Err(StorageError::RecoveryRequired("Stop readback unavailable"));
        }
        Ok(Some(self.value.lock().unwrap().clone()))
    }
    fn save(&self, state: &RuntimeStateV1) -> Result<(), StorageError> {
        *self.value.lock().unwrap() = state.clone();
        if state.pending_compensation_stop.is_none()
            && self.lose_stop_ack.swap(false, Ordering::SeqCst)
        {
            self.lose_stop_readback.store(true, Ordering::SeqCst);
            return Err(StorageError::RecoveryRequired("Stop write unconfirmed"));
        }
        Ok(())
    }
}
struct Auth(AccessSnapshot);
#[async_trait]
impl RuntimeAuthProvider for Auth {
    async fn state(&self) -> Result<RuntimeAuthState, CoreError> {
        Ok(RuntimeAuthState::Active)
    }
    async fn access(&self, _: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        Ok(self.0.clone())
    }
    async fn login(&self, _: RuntimeLogin) -> Result<AccessSnapshot, CoreError> {
        panic!("no Login")
    }
    async fn logout(&self) -> Result<(), CoreError> {
        panic!("no Logout")
    }
}
#[derive(Default)]
struct Tunnel {
    running: AtomicBool,
    failed: AtomicBool,
    unavailable: AtomicBool,
    commands: AtomicUsize,
    stops: AtomicUsize,
}
#[async_trait]
impl TunnelController for Tunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        panic!("no Start")
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        panic!("passive replay must not Stop")
    }
    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        assert!(!self.running.load(Ordering::SeqCst));
        assert!(self.failed.swap(false, Ordering::SeqCst));
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("service_unavailable".into()));
        }
        Ok(if self.running.load(Ordering::SeqCst) {
            TunnelStatus::Running
        } else if self.failed.load(Ordering::SeqCst) {
            TunnelStatus::Failed
        } else {
            TunnelStatus::Stopped
        })
    }
    // Deliberately retain desktop's default owns_redundant_session=false.
    async fn desktop_redundancy_command(
        &self,
        _: nelomai_client_tunnel::redundancy::protocol::Command,
    ) -> Result<nelomai_client_tunnel::redundancy::protocol::Snapshot, TunnelError> {
        self.commands.fetch_add(1, Ordering::SeqCst);
        Err(TunnelError::Backend("unexpected_pair_command".into()))
    }
}
#[derive(Default)]
struct Api {
    bootstrap_reply: Mutex<Option<Bootstrap>>,
    redundant_stop_reply: Mutex<Option<ConnectionOperationResponse>>,
    requests: Mutex<Vec<OperationReconcileRequest>>,
    reconcile_reply: Mutex<Option<OperationReconcileResponse>>,
    after_reconcile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    hold: AtomicBool,
    entered: Notify,
    release: Notify,
}
#[async_trait]
impl CoreApi for Api {
    async fn bootstrap(&self, _: &AccessSnapshot) -> Result<Bootstrap, CoreApiError> {
        Ok(self
            .bootstrap_reply
            .lock()
            .unwrap()
            .take()
            .expect("bootstrap reply"))
    }
    async fn start_connection(
        &self,
        _: &AccessSnapshot,
        _: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        panic!("no Start")
    }
    async fn stop_connection(
        &self,
        _: &AccessSnapshot,
        _: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        panic!("no Stop")
    }
    async fn stop_redundant_connection(
        &self,
        _: &AccessSnapshot,
        request: &RedundantStopRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.entered.notify_one();
        if self.hold.load(Ordering::SeqCst) {
            self.release.notified().await;
        }
        let response = self
            .redundant_stop_reply
            .lock()
            .unwrap()
            .take()
            .expect("old Stop reply");
        let receipt = response.stop_acceptance.as_ref().unwrap();
        assert_eq!(request.operation_id, receipt.operation_id);
        assert_eq!(request.lease_id, receipt.lease_id);
        assert_eq!(request.session_id, receipt.session_id);
        Ok(response)
    }
    async fn pin_stray(
        &self,
        _: &AccessSnapshot,
        _: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        panic!("no pin")
    }
    async fn unpin_stray(
        &self,
        _: &AccessSnapshot,
        _: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        panic!("no unpin")
    }
    async fn reconcile_operation(
        &self,
        _: &AccessSnapshot,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        self.requests.lock().unwrap().push(request.clone());
        if self.hold.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        if let Some(action) = self.after_reconcile.lock().unwrap().take() {
            action();
        }
        if let Some(reply) = self.reconcile_reply.lock().unwrap().take() {
            return Ok(reply);
        }
        Ok(OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "cancel-A".into(),
            state: OperationState::NotFound,
            cancel_requested: true,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: None,
            lease_status: None,
            retry_count: 0,
            next_attempt_at: None,
        })
    }
}
#[async_trait]
impl ApplicationApi for Api {
    async fn peer_options(&self, _: &AccessSnapshot) -> Result<PeerOptions, CoreApiError> {
        panic!("no peer options")
    }
    async fn bind_peer(
        &self,
        _: &AccessSnapshot,
        _: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        panic!("no bind")
    }
    async fn unbind_peer(&self, _: &AccessSnapshot) -> Result<PeerBindingResponse, CoreApiError> {
        panic!("no unbind")
    }
    async fn server_candidates(
        &self,
        _: &AccessSnapshot,
        _: Layer,
        _: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError> {
        panic!("no candidates")
    }
    async fn probe_latency_ms(&self, _: &str) -> Option<f64> {
        panic!("no probe")
    }
}
fn pair() -> StoredDesktopRedundancy {
    let response: ConnectionStartResponse = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
    ))
    .unwrap();
    StoredDesktopRedundancy {
        primary_reported: true,
        runtime_generation: 1,
        connection_generation: 2,
        start_operation_id: "30000000-0000-4000-8000-000000000001".into(),
        request_fingerprint: "ab".repeat(32),
        connection: response.connection,
        session: response.redundancy.unwrap(),
        pending_acquire: None,
        candidate: None,
        stop: None,
    }
}
fn cache() -> StoredConnection {
    StoredConnection {
        lease_id: pair().connection.lease_id,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        pool_id: None,
        probe_url: None,
        kind: StoredConnectionKind::Fixed,
        configuration: "synthetic-B".into(),
        valid_until_unix: None,
    }
}
type App = ClientApplication<Api, Store, Tunnel, NoopLogger>;
fn fixture() -> (Arc<App>, Arc<Store>, Arc<Api>, Arc<Tunnel>) {
    fixture_with_startup_fence(false)
}

fn fixture_with_startup_fence(cleanup_only: bool) -> (Arc<App>, Arc<Store>, Arc<Api>, Arc<Tunnel>) {
    let identity = RuntimeIdentity {
        container_version: "0.4.0".into(),
        runtime_version: "0.4.0".into(),
        slot: RuntimeSlot::Latest,
        runtime_contract_version: 2,
        session_generation: Some(7),
    };
    let access =
        AccessSnapshot::new("synthetic".into(), identity.clone(), 1, "family".into()).unwrap();
    let paths =
        RuntimePaths::new("/synthetic-no-filesystem", RuntimeSlot::Latest, "0.4.0").unwrap();
    let mut state = RuntimeStateV1::empty(&paths, false);
    state.auth_scope = Some(RuntimeAuthScope {
        auth_epoch: 1,
        family: "family".into(),
        identity,
    });
    state.pending_start = Some(StoredPendingStart {
        operation_id: "30000000-0000-4000-8000-000000000009".into(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: true,
        probes: vec![],
        recovery_contract_version: Some(2),
        redundancy_contract_version: Some(1),
        reserve_enabled: Some(true),
        request_fingerprint: Some("cd".repeat(32)),
        cancel_operation_id: Some("30000000-0000-4000-8000-000000000008".into()),
    });
    if cleanup_only {
        state = RuntimeStateV1::empty(&paths, true);
    }
    let store = Arc::new(Store {
        paths,
        value: Mutex::new(state),
        lose_stop_ack: AtomicBool::new(false),
        lose_stop_readback: AtomicBool::new(false),
    });
    let api = Arc::new(Api::default());
    let tunnel = Arc::new(Tunnel::default());
    let app = Arc::new(App::new(
        api.clone(),
        store.clone(),
        Arc::new(Auth(access)),
        CoreLocalStop::new(tunnel.clone()),
        Arc::new(NoopLogger),
    ));
    (app, store, api, tunnel)
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn shutdown_leaves_an_empty_startup_fence_for_common() {
    let (app, store, api, tunnel) = fixture_with_startup_fence(true);
    let before = store.value.lock().unwrap().clone();
    assert!(before.cleanup_only && before.auth_scope.is_none() && before.operationally_empty());
    assert_eq!(
        app.state().await.phase,
        nelomai_client_core::Phase::SignedOut
    );
    assert!(app.state().await.connection.is_none());
    assert!(!app.signal_start_cancellation());
    for _ in 0..2 {
        assert!(app.stop_for_shutdown().await.unwrap().is_none());
    }
    assert_eq!(*store.value.lock().unwrap(), before);
    assert!(api.requests.lock().unwrap().is_empty());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn shutdown_preserves_cleanup_only_records_with_pending_work() {
    let (app, store, api, tunnel) = fixture();
    let before = {
        let mut state = store.value.lock().unwrap();
        state.cleanup_only = true;
        state.auth_scope = None;
        state.clone()
    };
    assert!(matches!(
        app.stop_for_shutdown().await,
        Err(nelomai_client_application::ApplicationError::Core(
            CoreError::AuthRecoveryRequired
        ))
    ));
    assert_eq!(*store.value.lock().unwrap(), before);
    assert!(api.requests.lock().unwrap().is_empty());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn shutdown_does_not_stop_a_successor_after_the_previous_stop_commits() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;

    for queued in [false, true] {
        let (app, store, api, tunnel) = fixture();
        let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        let successor = bootstrap.connection.as_mut().unwrap();
        successor.status = LeaseStatus::Issued;
        successor.stopped_at = None;
        let successor = successor.clone();
        let pending = {
            let mut runtime = store.value.lock().unwrap();
            let start = runtime.pending_start.as_mut().unwrap();
            start.issued_lease_id = Some(successor.lease_id.clone());
            start.native_start_attempted = Some(true);
            let pending = StoredPendingCompensationStop {
                operation_id: "30000000-0000-4000-8000-000000000007".into(),
                lease_id: successor.lease_id.clone(),
                recovery_contract_version: Some(2),
                redundant_session_id: Some(pair().session.session_id),
                accept_warm: false,
                failure_code: None,
                background_cleanup: true,
                start_operation_id: Some(start.operation_id.clone()),
                inferred_release: false,
            };
            runtime.pending_compensation_stop = Some(pending.clone());
            pending
        };
        *api.bootstrap_reply.lock().unwrap() = Some(bootstrap);
        *api.redundant_stop_reply.lock().unwrap() = Some(ConnectionOperationResponse {
            api_version: ApiVersion::V1,
            request_id: "accepted-old-stop".into(),
            connection: successor.clone(),
            stop_acceptance: Some(StopAcceptance {
                operation_id: pending.operation_id,
                lease_id: pending.lease_id,
                session_id: pending.redundant_session_id.unwrap(),
                accepted: true,
                cleanup_pending: true,
            }),
        });
        app.bootstrap_without_refresh(1_700_000_000).await.unwrap();
        assert_eq!(app.state().await.connection, Some(successor.clone()));
        store.lose_stop_ack.store(true, Ordering::SeqCst);
        api.hold.store(queued, Ordering::SeqCst);
        let worker = {
            let app = app.clone();
            tokio::spawn(async move { app.retry_pending_stop().await })
        };
        let mut shutdown = Box::pin(app.stop_for_shutdown());
        if queued {
            api.entered.notified().await;
            assert!(shutdown.as_mut().now_or_never().is_none());
            api.release.notify_one();
        }
        assert!(matches!(
            worker.await.unwrap(),
            Err(nelomai_client_application::ApplicationError::Core(
                CoreError::Storage
            ))
        ));
        // Inspect the durable result without refreshing Core's advisory flag.
        {
            let runtime = store.value.lock().unwrap();
            assert!(runtime.pending_compensation_stop.is_none());
            assert!(runtime.pending_start.is_none());
        }
        let result = shutdown.await.unwrap();
        assert!(result.is_none(), "queued={queued}");
        assert_eq!(app.state().await.phase, Phase::Ready);
        assert_eq!(app.state().await.connection, Some(successor));
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn shutdown_reconciles_a_durable_start_in_ready_phase() {
    let (app, store, api, tunnel) = fixture();
    let mut pending = store.value.lock().unwrap().pending_start.take().unwrap();
    pending.native_start_attempted = Some(false);
    pending.cancel_operation_id = None;
    let original = pending.operation_id.clone();
    let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/valid/bootstrap.json"
    ))
    .unwrap();
    bootstrap.connection = None;
    *api.bootstrap_reply.lock().unwrap() = Some(bootstrap);
    app.bootstrap_without_refresh(1_700_000_000).await.unwrap();
    assert_eq!(app.state().await.phase, nelomai_client_core::Phase::Ready);
    // A Start can reach durable storage before its write and readback fail,
    // leaving Core's in-memory hint unset.
    store.value.lock().unwrap().pending_start = Some(pending);
    assert!(!app.signal_start_cancellation());
    assert!(app.stop_for_shutdown().await.unwrap().is_none());
    assert!(store.value.lock().unwrap().pending_start.is_none());
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, original);
    assert!(requests[0].cancel_if_absent);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn passive_cancel_replay_preserves_unrelated_retained_pair_native_and_cache() {
    for (retained, running) in [(true, true), (true, false), (false, true)] {
        let (app, store, api, tunnel) = fixture();
        {
            let mut state = store.value.lock().unwrap();
            state.saved_connection = Some(cache());
            state.pinned_connection = Some(cache());
            if retained {
                state.desktop_redundancy = Some(pair());
            }
        }
        tunnel.running.store(running, Ordering::SeqCst);
        let before = store.load().unwrap().unwrap();
        assert!(app.retry_pending_stop().await.is_err());
        assert_eq!(
            tunnel.commands.load(Ordering::SeqCst),
            0,
            "no commands for unrelated pair B"
        );
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert!(api.requests.lock().unwrap().is_empty());
        assert_eq!(
            store.load().unwrap().unwrap(),
            before,
            "no cache mutation before scope proof"
        );
    }
}
#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn scheduler_and_shutdown_complete_a_retired_stalled_lease_without_a_connection() {
    for shutdown in [false, true] {
        let (app, store, api, tunnel) = fixture();
        let lease = "11111111-1111-4111-8111-111111111111";
        {
            let mut state = store.value.lock().unwrap();
            state.pending_start = None;
            state.pending_stalled_stop = Some(StoredPendingStalledStop {
                operation_id: "original-stop".into(),
                lease_id: lease.into(),
                contract_version: 1,
                request_fingerprint:
                    "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f".into(),
            });
        }
        *api.reconcile_reply.lock().unwrap() = Some(OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "confirmed".into(),
            state: OperationState::Terminal,
            cancel_requested: false,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: Some(lease.into()),
            lease_status: Some(LeaseStatus::Released),
            retry_count: 0,
            next_attempt_at: None,
        });
        if shutdown {
            assert!(app.stop_for_shutdown().await.unwrap().is_none());
        } else {
            assert!(app.retry_pending_stop().await.unwrap().is_none());
        }
        assert!(store.value.lock().unwrap().pending_stalled_stop.is_none());
        assert_eq!(api.requests.lock().unwrap().len(), 1);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn passive_cancel_replay_without_native_owner_clears_only_original_marker() {
    let (app, store, api, tunnel) = fixture();
    let original = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(app.retry_pending_stop().await.unwrap().is_none());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert!(app.retry_pending_stop().await.unwrap().is_none());
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, original.operation_id);
    assert_eq!(requests[0].kind, OperationKind::RedundantStart);
    assert!(requests[0].cancel_if_absent);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_stop_wakes_cleanup_after_ipc_failure_without_desktop_intent() {
    let (app, store, api, tunnel) = fixture();
    {
        let mut state = store.value.lock().unwrap();
        let pending = state.pending_start.as_mut().unwrap();
        pending.native_start_attempted = Some(false);
        pending.cancel_operation_id = None;
    }
    tunnel.unavailable.store(true, Ordering::SeqCst);
    assert!(app.stop().await.is_err());
    let recorded = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(recorded.cancel_operation_id.is_some());
    assert!(
        futures_util::FutureExt::now_or_never(app.wait_for_pending_stop()).is_some(),
        "Stop must wake the worker even when IPC failed"
    );

    tunnel.failed.store(true, Ordering::SeqCst);
    tunnel.unavailable.store(false, Ordering::SeqCst);
    assert!(app
        .retry_pending_stop_observed_guarded(async { None::<()> }, None, || false)
        .await
        .unwrap()
        .is_none());
    assert_eq!(app.state().await.phase, nelomai_client_core::Phase::Ready);
    assert!(app.state().await.connection.is_none());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, recorded.operation_id);
    assert!(requests[0].cancel_if_absent);
}

#[tokio::test]
async fn passive_cancel_replay_rechecks_pair_and_native_ownership_after_reconciliation() {
    for retained in [false, true] {
        let (app, store, api, tunnel) = fixture();
        let activate_store = store.clone();
        let activate_tunnel = tunnel.clone();
        *api.after_reconcile.lock().unwrap() = Some(Box::new(move || {
            if retained {
                let mut state = activate_store.value.lock().unwrap();
                state.desktop_redundancy = Some(pair());
                state.saved_connection = Some(cache());
            } else {
                activate_tunnel.running.store(true, Ordering::SeqCst);
            }
        }));
        assert!(app.retry_pending_stop().await.is_err());
        let state = store.load().unwrap().unwrap();
        assert!(state.pending_start.is_some());
        assert_eq!(state.desktop_redundancy.is_some(), retained);
        assert_eq!(state.saved_connection.is_some(), retained);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.commands.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn interrupted_passive_cancel_replays_the_same_durable_operation() {
    let (app, store, api, _) = fixture();
    let original = store.load().unwrap().unwrap().pending_start.unwrap();
    api.hold.store(true, Ordering::SeqCst);
    let worker = {
        let app = app.clone();
        tokio::spawn(async move { app.retry_pending_stop().await })
    };
    api.entered.notified().await;
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(original));
    api.hold.store(false, Ordering::SeqCst);
    assert!(app.retry_pending_stop().await.unwrap().is_none());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
}
