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
struct Auth(AccessSnapshot, Arc<AtomicBool>);
#[async_trait]
impl RuntimeAuthProvider for Auth {
    fn logout_recovery_pending(&self) -> bool {
        self.1.load(Ordering::SeqCst)
    }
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
    hold_stop: AtomicBool,
    logout: AtomicBool,
    stall_status: AtomicBool,
    status_release: Notify,
    stop_entered: Notify,
    stop_release: Notify,
}
#[async_trait]
impl TunnelController for Tunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        panic!("no Start")
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.hold_stop.load(Ordering::SeqCst) {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
            self.running.store(false, Ordering::SeqCst);
            return Ok(());
        }
        if self.logout.load(Ordering::SeqCst) {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
            return Ok(());
        }
        panic!("passive replay must not Stop")
    }
    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        assert!(!self.running.load(Ordering::SeqCst));
        assert!(self.failed.swap(false, Ordering::SeqCst));
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        if self.stall_status.load(Ordering::SeqCst) {
            self.status_release.notified().await;
        }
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
    async fn owns_redundant_session(&self) -> Result<bool, TunnelError> {
        if self.logout.load(Ordering::SeqCst) {
            // A status request dispatched to a retiring Android VPN service
            // can lose its callback. The worker must not wait on it.
            return std::future::pending().await;
        }
        Ok(false)
    }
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
    logout_pending: Arc<AtomicBool>,
    bootstrap_reply: Mutex<Option<Bootstrap>>,
    reject_bootstrap_once: AtomicBool,
    reject_unbind: AtomicBool,
    stop_reply: Mutex<Option<(String, Connection)>>,
    reject_stop_once: AtomicBool,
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
        if self.reject_bootstrap_once.swap(false, Ordering::SeqCst) {
            return Err(CoreApiError::Unauthorized);
        }
        if self.hold.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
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
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        let mut reply = self.stop_reply.lock().unwrap();
        let (operation, connection) = reply.as_ref().expect("unexpected Stop");
        assert_eq!(&request.operation_id, operation);
        assert_eq!(request.lease_id, connection.lease_id);
        if self.reject_stop_once.swap(false, Ordering::SeqCst) {
            return Err(CoreApiError::Rejected {
                code: "stop_pending".into(),
                message: String::new(),
                retry_after_seconds: None,
            });
        }
        Ok(ConnectionOperationResponse {
            api_version: ApiVersion::V1,
            request_id: "stopped".into(),
            connection: reply.take().unwrap().1,
            stop_acceptance: None,
        })
    }
    async fn stop_redundant_connection(
        &self,
        _: &AccessSnapshot,
        request: &RedundantStopRequest,
        _: Option<nelomai_client_api::SessionStopHint>,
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
        self.entered.notify_one();
        self.release.notified().await;
        if self.reject_unbind.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        Ok(PeerBindingResponse {
            api_version: ApiVersion::V1,
            request_id: "unbound".into(),
            binding: None,
            configuration: None,
        })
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
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, api) = fixture_with_local(cleanup_only, local);
    (app, store, api, tunnel)
}

fn fixture_with_local(
    cleanup_only: bool,
    local: Arc<CoreLocalStop<Tunnel>>,
) -> (Arc<App>, Arc<Store>, Arc<Api>) {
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
    let app = Arc::new(App::new(
        api.clone(),
        store.clone(),
        Arc::new(Auth(access, api.logout_pending.clone())),
        local,
        Arc::new(NoopLogger),
    ));
    (app, store, api)
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_stop_during_unbind_preserves_ownership_and_replays_the_same_journal() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;
    #[derive(PartialEq)]
    enum Unbind {
        Rejected,
        Dropped,
        Accepted,
    }
    for outcome in [Unbind::Rejected, Unbind::Dropped, Unbind::Accepted] {
        let tunnel = Arc::new(Tunnel::default());
        let local = CoreLocalStop::new(tunnel.clone());
        let gates = local.runtime_writer_gates();
        let (app, store, api) = fixture_with_local(false, local);
        let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        let mut stopped = bootstrap.connection.clone().unwrap();
        stopped.status = LeaseStatus::Released;
        let active = bootstrap.connection.as_mut().unwrap();
        active.status = LeaseStatus::Connected;
        active.stopped_at = None;
        store.value.lock().unwrap().pending_start = None;
        *api.bootstrap_reply.lock().unwrap() = Some(bootstrap);
        app.bootstrap_without_refresh(1_700_000_000).await.unwrap();
        tunnel.running.store(true, Ordering::SeqCst);
        assert_eq!(
            app.reconcile_external_tunnel_state().await.phase,
            Phase::Connected
        );
        store.value.lock().unwrap().saved_connection = Some(cache());
        tunnel.hold_stop.store(true, Ordering::SeqCst);
        api.reject_unbind
            .store(outcome == Unbind::Rejected, Ordering::SeqCst);

        let queued = outcome != Unbind::Rejected;
        let prior = if queued {
            Some(gates.lifecycle().lock_owned().await)
        } else {
            None
        };
        let mut unbind = Box::pin(app.unbind_peer());
        assert!(unbind.as_mut().now_or_never().is_none());
        let mut stop = Box::pin(app.stop());
        if queued {
            assert!(stop.as_mut().now_or_never().is_none());
            assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
            drop(prior);
            assert!(unbind.as_mut().now_or_never().is_none());
        }
        assert!(api.entered.notified().now_or_never().is_some());
        assert!(stop.as_mut().now_or_never().is_none());
        assert!(
            tunnel.stop_entered.notified().now_or_never().is_some(),
            "Stop waited for Unbind"
        );
        let journal = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        assert_eq!(journal.lease_id, stopped.lease_id);
        if outcome == Unbind::Accepted {
            let before = app.start_cancellation_epoch();
            api.release.notify_one();
            assert!(unbind.as_mut().now_or_never().is_none());
            assert!(app.check_start_cancellation(before).is_err());
            assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        }
        let unbind = (outcome != Unbind::Dropped).then_some(unbind);
        assert!(gates.lifecycle().try_lock().is_err());
        tunnel.stop_release.notify_one();
        assert_eq!(
            stop.now_or_never().unwrap().unwrap().lease_id,
            journal.lease_id
        );
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert!(app.wait_for_pending_stop().now_or_never().is_some());
        if let Some(unbind) = unbind {
            assert!(gates.lifecycle().try_lock().is_err());
            api.release.notify_one();
            tunnel.stop_release.notify_one();
            assert_eq!(unbind.await.is_err(), outcome == Unbind::Rejected);
        }
        assert!(gates.lifecycle().try_lock().is_ok());
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.pending_compensation_stop.as_ref(), Some(&journal));
        assert_eq!(
            saved.saved_connection.is_some(),
            outcome != Unbind::Accepted
        );
        *api.stop_reply.lock().unwrap() = Some((journal.operation_id.clone(), stopped));
        if outcome == Unbind::Accepted {
            api.reject_stop_once.store(true, Ordering::SeqCst);
            assert!(app.retry_pending_stop().await.is_err());
            assert_eq!(
                store.load().unwrap().unwrap().pending_compensation_stop,
                Some(journal)
            );
            assert_eq!(app.state().await.phase, Phase::NeedsPeerBinding);
        }
        assert!(app.retry_pending_stop().await.unwrap().is_some());
        assert!(!app.has_pending_stop_cleanup().unwrap());
        if outcome == Unbind::Accepted {
            assert_eq!(app.state().await.phase, Phase::NeedsPeerBinding);
            assert!(app.state().await.connection.is_none());
        }
    }
}

#[tokio::test]
async fn passive_tick_during_logout_cannot_hold_admission_for_a_missing_service_reply() {
    verify_passive_tick_during_logout(false, false).await;
    verify_passive_tick_during_logout(true, false).await;
    verify_passive_tick_during_logout(true, true).await;
}

async fn verify_passive_tick_during_logout(journaled: bool, already_reading: bool) {
    use futures_util::FutureExt;
    use nelomai_client_application::ApplicationError;
    use nelomai_client_core::Phase;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, api) = fixture_with_local(false, local.clone());
    store.value.lock().unwrap().pending_start = None;
    tunnel.logout.store(true, Ordering::SeqCst);
    assert!(app.retry_pending_stop().await.unwrap().is_none());
    let pending = journaled.then(pending_stop);
    store.value.lock().unwrap().pending_compensation_stop = pending.clone();
    let mut tick = Box::pin(app.retry_pending_stop());
    if already_reading {
        assert!(tick.as_mut().now_or_never().is_none());
    }
    let stop = tokio::spawn({
        let local = local.clone();
        async move { local.stop_local().await }
    });
    tunnel.stop_entered.notified().await;
    let state = app.state().await;
    assert_eq!(state.phase, Phase::Stopping);
    assert!(state.connection.is_none());
    let result = tick.as_mut().now_or_never();
    api.logout_pending.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    stop.await.unwrap().unwrap();
    let gates = local.runtime_writer_gates();
    let admission = gates.quiesce().now_or_never();
    assert!(admission.is_some(), "passive tick blocked Logout Prepare");
    drop(admission);
    if already_reading {
        assert!(matches!(
            result,
            Some(Err(ApplicationError::Core(CoreError::StartCancelled)))
        ));
    } else {
        assert!(result.unwrap().unwrap().is_none());
    }
    assert_eq!(app.state().await.phase, Phase::SignedOut);
    assert_eq!(
        store.value.lock().unwrap().pending_compensation_stop,
        pending
    );
    let after_stop = app.retry_pending_stop().now_or_never();
    assert!(
        matches!(after_stop, Some(Ok(None))),
        "fresh tick queried retired VPN service"
    );
    assert!(gates.quiesce().now_or_never().is_some());
    assert_eq!(
        store.value.lock().unwrap().pending_compensation_stop,
        pending
    );
    api.logout_pending.store(false, Ordering::SeqCst);
    if journaled {
        // After the owner releases the intent the same job must run again.
        assert!(app.retry_pending_stop().now_or_never().is_none());
    }
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert!(api.requests.lock().unwrap().is_empty());
}

fn pending_stop() -> StoredPendingCompensationStop {
    StoredPendingCompensationStop {
        restore_killswitch_off: false,
        operation_id: "30000000-0000-4000-8000-000000000007".into(),
        lease_id: pair().connection.lease_id,
        recovery_contract_version: Some(2),
        redundant_session_id: Some(pair().session.session_id),
        accept_warm: false,
        failure_code: None,
        background_cleanup: true,
        start_operation_id: Some(pair().start_operation_id),
        inferred_release: false,
    }
}

fn accepted_stop(pending: StoredPendingCompensationStop) -> ConnectionOperationResponse {
    ConnectionOperationResponse {
        api_version: ApiVersion::V1,
        request_id: "accepted-stop".into(),
        connection: pair().connection,
        stop_acceptance: Some(StopAcceptance {
            operation_id: pending.operation_id,
            lease_id: pending.lease_id,
            session_id: pending.redundant_session_id.unwrap(),
            accepted: true,
            cleanup_pending: true,
        }),
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn base_stop_replay_after_restart_only_identifies_the_journaled_owner() {
    let (app, store, api, tunnel) = fixture();
    let pending = pending_stop();
    {
        let mut state = store.value.lock().unwrap();
        state.pending_start = None;
        state.pending_compensation_stop = Some(pending.clone());
    }
    let mut response = accepted_stop(pending.clone());
    response.connection.session_id = None;
    *api.redundant_stop_reply.lock().unwrap() = Some(response);
    let completion = app.retry_pending_stop().await.unwrap().unwrap();
    let base = completion.cleaned_base.unwrap();
    assert_eq!(base.session_id, pending.redundant_session_id.unwrap());
    assert_eq!(base.lease_id, pending.lease_id);
    assert!(!base.can_recover);
    assert!(!completion.cleaned_singleton && completion.cleaned_pair.is_none());
    assert_eq!(tunnel.commands.load(Ordering::SeqCst), 0);
    assert!(app.retry_pending_stop().await.unwrap().is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn restarted_unbound_cleanup_never_projects_a_recovering_tunnel() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;
    let (old, persisted, old_api, tunnel) = fixture();
    let pending = pending_stop();
    persisted.value.lock().unwrap().pending_start = None;
    persisted.value.lock().unwrap().pending_compensation_stop = Some(pending.clone());
    tunnel.hold_stop.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    old_api.release.notify_one();
    old.unbind_peer().await.unwrap();
    drop(old);

    let (app, store, api, _) = fixture();
    *store.value.lock().unwrap() = persisted.load().unwrap().unwrap();
    let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/valid/bootstrap.json"
    ))
    .unwrap();
    bootstrap.binding = None;
    bootstrap.connection = None;
    *api.bootstrap_reply.lock().unwrap() = Some(bootstrap);
    app.bootstrap_without_refresh(1_700_000_000).await.unwrap();
    assert_eq!(app.state().await.phase, Phase::NeedsPeerBinding);
    api.hold.store(true, Ordering::SeqCst);
    *api.redundant_stop_reply.lock().unwrap() = Some(accepted_stop(pending.clone()));
    let mut cleanup = Box::pin(app.retry_pending_stop());
    assert!(cleanup.as_mut().now_or_never().is_none());
    assert!(api.entered.notified().now_or_never().is_some());
    assert_eq!(app.state().await.phase, Phase::NeedsPeerBinding);
    drop(cleanup);
    assert_eq!(
        store.load().unwrap().unwrap().pending_compensation_stop,
        Some(pending)
    );
    api.hold.store(false, Ordering::SeqCst);
    let completion = app.retry_pending_stop().await.unwrap().unwrap();
    assert!(completion.cleaned_base.is_none() && !completion.cleaned_singleton);
    assert!(!app.has_pending_stop_cleanup().unwrap());
    let state = app.state().await;
    assert_eq!(state.phase, Phase::NeedsPeerBinding);
    assert!(state.connection.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_unbind_keeps_peer_selection_after_a_recovered_pair_stop_receipt() {
    let (app, store, api, tunnel) = fixture();
    let pending = pending_stop();
    store.value.lock().unwrap().pending_start = None;
    store.value.lock().unwrap().pending_compensation_stop = Some(pending.clone());
    tunnel.hold_stop.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    api.release.notify_one();
    app.unbind_peer().await.unwrap();
    *api.redundant_stop_reply.lock().unwrap() = Some(accepted_stop(pending));
    assert!(app.retry_pending_stop().await.unwrap().is_some());
    assert!(!app.has_pending_stop_cleanup().unwrap());
    assert!(app.retry_pending_stop().await.unwrap().is_none());
    let state = app.state().await;
    assert_eq!(state.phase, nelomai_client_core::Phase::NeedsPeerBinding);
    assert!(state.connection.is_none());
}

#[tokio::test]
async fn logout_interrupts_passive_status_and_panel_waits_after_ownership_checks() {
    use futures_util::FutureExt;
    for wait_on_panel in [false, true] {
        let tunnel = Arc::new(Tunnel::default());
        let local = CoreLocalStop::new(tunnel.clone());
        let (app, store, api) = fixture_with_local(false, local.clone());
        let pending = pending_stop();
        store.value.lock().unwrap().pending_start = None;
        store.value.lock().unwrap().pending_compensation_stop = Some(pending.clone());
        tunnel.stall_status.store(!wait_on_panel, Ordering::SeqCst);
        api.hold.store(true, Ordering::SeqCst);
        let mut tick = Box::pin(app.retry_pending_stop());
        assert!(tick.as_mut().now_or_never().is_none());
        assert_eq!(
            api.entered.notified().now_or_never().is_some(),
            wait_on_panel
        );
        tunnel.logout.store(true, Ordering::SeqCst);
        tunnel.stop_release.notify_one();
        local.stop_local().await.unwrap();
        assert!(tick.as_mut().now_or_never().is_some());
        let gates = local.runtime_writer_gates();
        assert!(gates.quiesce().now_or_never().is_some());
        assert_eq!(
            store.value.lock().unwrap().pending_compensation_stop,
            Some(pending.clone())
        );
        tunnel.logout.store(false, Ordering::SeqCst);
        tunnel.stall_status.store(false, Ordering::SeqCst);
        api.hold.store(false, Ordering::SeqCst);
        *api.redundant_stop_reply.lock().unwrap() = Some(accepted_stop(pending));
        assert!(app.retry_pending_stop().await.unwrap().is_some());
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn passive_tick_queued_for_lifecycle_does_not_cross_logout() {
    use futures_util::FutureExt;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, _) = fixture_with_local(false, local.clone());
    store.value.lock().unwrap().pending_start = None;
    store.value.lock().unwrap().pending_compensation_stop = Some(pending_stop());
    let guard = local.runtime_writer_gates().lifecycle().lock_owned().await;
    let mut tick = Box::pin(app.retry_pending_stop());
    assert!(tick.as_mut().now_or_never().is_none());
    tunnel.logout.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    local.stop_local().await.unwrap();
    drop(guard);
    assert!(matches!(tick.as_mut().now_or_never(), Some(Ok(None))));
    assert_eq!(
        store.value.lock().unwrap().pending_compensation_stop,
        Some(pending_stop())
    );
}

#[tokio::test]
async fn passive_replay_queued_before_logout_cannot_query_the_retired_service() {
    use futures_util::FutureExt;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (_, store, api) = fixture_with_local(false, local.clone());
    let identity = store.load().unwrap().unwrap().auth_scope.unwrap().identity;
    let access = AccessSnapshot::new("synthetic".into(), identity, 1, "family".into()).unwrap();
    let core = nelomai_client_core::ClientCore::new(
        api,
        store.clone(),
        Arc::new(Auth(access, Arc::default())),
        local.clone(),
        Arc::new(NoopLogger),
    );
    store.value.lock().unwrap().pending_start = None;
    store.value.lock().unwrap().pending_compensation_stop = Some(pending_stop());
    let guard = local.runtime_writer_gates().quiesce().await;
    let mut tick = Box::pin(core.retry_pending_stop_cleanup());
    assert!(tick.as_mut().now_or_never().is_none());
    tunnel.logout.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    local.stop_local().await.unwrap();
    drop(guard);
    assert!(matches!(
        tick.as_mut().now_or_never(),
        Some(Err(CoreError::StartCancelled))
    ));
    assert_eq!(
        store.value.lock().unwrap().pending_compensation_stop,
        Some(pending_stop())
    );
}

#[tokio::test]
async fn logout_releases_quick_tile_enrichment_during_get_refresh_and_status() {
    use futures_util::FutureExt;
    for (retry, status) in [(false, false), (true, false), (false, true)] {
        let tunnel = Arc::new(Tunnel::default());
        let local = CoreLocalStop::new(tunnel.clone());
        let (app, store, api) = fixture_with_local(false, local.clone());
        store.value.lock().unwrap().pending_start = None;
        *api.bootstrap_reply.lock().unwrap() = Some(
            serde_json::from_str(include_str!(
                "../../../contracts/fixtures/valid/bootstrap.json"
            ))
            .unwrap(),
        );
        api.hold.store(!status, Ordering::SeqCst);
        api.reject_bootstrap_once.store(retry, Ordering::SeqCst);
        tunnel.stall_status.store(status, Ordering::SeqCst);
        let mut read = Box::pin(app.bootstrap_for_foreground(1_700_000_000));
        assert!(read.as_mut().now_or_never().is_none());
        assert_eq!(api.entered.notified().now_or_never().is_some(), !status);
        let gates = local.runtime_writer_gates();
        assert!(gates.quiesce().now_or_never().is_none());
        let mut queued = Box::pin(app.bootstrap_for_foreground(1_700_000_001));
        assert!(queued.as_mut().now_or_never().is_none());
        tunnel.logout.store(true, Ordering::SeqCst);
        tunnel.stop_release.notify_one();
        local.stop_local().await.unwrap();
        for task in [read, queued] {
            assert!(
                matches!(
                    task.now_or_never(),
                    Some(Err(nelomai_client_application::ApplicationError::Core(
                        CoreError::StartCancelled
                    )))
                ),
                "held admission, retry={retry} status={status}"
            );
        }
        assert!(gates.quiesce().now_or_never().is_some());
        assert_eq!(
            app.state().await.phase,
            nelomai_client_core::Phase::SignedOut
        );
    }
}

#[tokio::test]
async fn foreground_cleanup_read_does_not_hold_logout_or_confirm_a_replaced_stop() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, api) = fixture_with_local(false, local.clone());
    let mut pending = pending_stop();
    store.value.lock().unwrap().pending_start = None;
    store.value.lock().unwrap().pending_compensation_stop = Some(pending.clone());
    tunnel.logout.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    local.stop_local_for_transition().await.unwrap();
    assert!(app.local_stop_pending_cleanup().await);
    tunnel.stall_status.store(true, Ordering::SeqCst);
    let mut read = Box::pin(app.local_stop_pending_cleanup());
    assert!(read.as_mut().now_or_never().is_none());
    tunnel.stop_release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(1), local.stop_local())
        .await
        .expect("foreground read held the state lock during Logout")
        .unwrap();
    assert_eq!(read.as_mut().now_or_never(), Some(false));
    assert_eq!(app.state().await.phase, Phase::SignedOut);
    assert_eq!(
        store.value.lock().unwrap().pending_compensation_stop,
        Some(pending.clone())
    );
    tunnel.stop_release.notify_one();
    local.stop_local_for_transition().await.unwrap();
    let mut next = Box::pin(app.local_stop_pending_cleanup());
    assert!(next.as_mut().now_or_never().is_none());
    pending.operation_id = "30000000-0000-4000-8000-000000000099".into();
    store.value.lock().unwrap().pending_compensation_stop = Some(pending);
    tunnel.status_release.notify_one();
    assert!(!next.await);
    tunnel.stall_status.store(false, Ordering::SeqCst);
    assert!(app.local_stop_pending_cleanup().await);
    assert!(api.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_releases_a_connected_poll_even_without_a_cleanup_record() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, api) = fixture_with_local(false, local.clone());
    store.value.lock().unwrap().pending_start = None;
    tunnel.logout.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    local.stop_local_for_transition().await.unwrap();
    tunnel.running.store(true, Ordering::SeqCst);
    assert_eq!(
        app.reconcile_external_tunnel_state().await.phase,
        Phase::Connected
    );
    tunnel.stall_status.store(true, Ordering::SeqCst);
    let mut tick = Box::pin(app.retry_pending_stop());
    assert!(tick.as_mut().now_or_never().is_none());
    tunnel.stop_release.notify_one();
    local.stop_local().await.unwrap();
    assert!(matches!(tick.as_mut().now_or_never(), Some(Ok(None))));
    assert!(local
        .runtime_writer_gates()
        .quiesce()
        .now_or_never()
        .is_some());
    assert_eq!(app.state().await.phase, Phase::SignedOut);
    assert!(api.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_interrupts_both_reads_of_a_cancelled_start_without_losing_its_identity() {
    use futures_util::FutureExt;
    use nelomai_client_application::ApplicationError;
    for stall_status in [false, true] {
        let tunnel = Arc::new(Tunnel::default());
        let local = CoreLocalStop::new(tunnel.clone());
        let (app, store, api) = fixture_with_local(false, local.clone());
        let pending = store.load().unwrap().unwrap().pending_start.unwrap();
        tunnel.logout.store(true, Ordering::SeqCst);
        tunnel.stall_status.store(stall_status, Ordering::SeqCst);
        let mut tick = Box::pin(app.retry_pending_stop());
        assert!(tick.as_mut().now_or_never().is_none());
        tunnel.stop_release.notify_one();
        local.stop_local().await.unwrap();
        assert!(matches!(
            tick.as_mut().now_or_never(),
            Some(Err(ApplicationError::Core(CoreError::StartCancelled)))
        ));
        assert!(local
            .runtime_writer_gates()
            .quiesce()
            .now_or_never()
            .is_some());
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
        assert!(api.requests.lock().unwrap().is_empty());
        tunnel.logout.store(false, Ordering::SeqCst);
        tunnel.stall_status.store(false, Ordering::SeqCst);
        assert!(app.retry_pending_stop().await.unwrap().is_none());
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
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
async fn project_successor_with_pending_receipt(app: &App, store: &Store, api: &Api) -> Connection {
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
            restore_killswitch_off: false,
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
    successor
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn base_stop_cannot_authorize_engine_recovery_over_a_reissued_lease() {
    let (app, store, api, tunnel) = fixture();
    let successor = project_successor_with_pending_receipt(&app, &store, &api).await;
    let completion = app.retry_pending_stop().await.unwrap().unwrap();
    let base = completion.cleaned_base.unwrap();
    assert_eq!(base.session_id, pair().session.session_id);
    assert_eq!(base.lease_id, successor.lease_id);
    assert!(!base.can_recover && !completion.cleaned_singleton);
    assert_eq!(app.state().await.connection, Some(successor));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn logout_fences_a_simultaneous_previous_session_receipt() {
    use futures_util::FutureExt;
    let tunnel = Arc::new(Tunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let (app, store, api) = fixture_with_local(false, local.clone());
    project_successor_with_pending_receipt(&app, &store, &api).await;
    let before = store.load().unwrap();
    api.hold.store(true, Ordering::SeqCst);
    let mut tick = Box::pin(app.retry_pending_stop());
    assert!(tick.as_mut().now_or_never().is_none());
    assert!(api.entered.notified().now_or_never().is_some());
    tunnel.logout.store(true, Ordering::SeqCst);
    tunnel.stop_release.notify_one();
    local.stop_local().await.unwrap();
    api.release.notify_one();
    assert!(matches!(
        tick.now_or_never(),
        Some(Err(nelomai_client_application::ApplicationError::Core(
            CoreError::StartCancelled
        )))
    ));
    assert_eq!(store.load().unwrap(), before);
    assert_eq!(
        app.state().await.phase,
        nelomai_client_core::Phase::SignedOut
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn shutdown_does_not_stop_a_successor_after_the_previous_stop_commits() {
    use futures_util::FutureExt;
    use nelomai_client_core::Phase;

    for queued in [false, true] {
        let (app, store, api, tunnel) = fixture();
        let successor = project_successor_with_pending_receipt(&app, &store, &api).await;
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
