mod support;
use async_trait::async_trait;
use nelomai_client_api::AccessSnapshot;
use nelomai_client_api::{LoginRequest, TokenResponse};
use nelomai_client_application::{ApplicationApi, ApplicationError, ClientApplication};
use nelomai_client_core::{
    ConnectOptions, CoreApi, CoreApiError, CoreError, CoreLocalStop, NoopLogger,
    RuntimeStartPreflight,
};
use nelomai_client_storage::{
    MemorySplitTunnelStore, SecretStore, StorageError, StoredAuth, StoredCompatibility,
};
use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStartRequest, TunnelStatus};
use nelomai_contracts::{
    ApiVersion, BindPeerRequest, Bootstrap, Connection, ConnectionOperationRequest,
    ConnectionOperationResponse, ConnectionStartRequest, ConnectionStartResponse, EgressMode,
    Layer, LeaseStatus, PeerBindingResponse, PeerOptions, ProbeResult, RouteMode, ServerCandidate,
    ServerCandidatesResponse, TicConnectionMode,
};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};

struct ProbeApi {
    owner_reads: Arc<AtomicUsize>,
    desktop_network: Arc<AtomicUsize>,
    change_on_service_check: Arc<AtomicBool>,
    altered_probe_source: AtomicBool,
    bind_requests: Mutex<Vec<BindPeerRequest>>,
    binding_revision: AtomicUsize,
    standby_batches: AtomicUsize,
    candidate_calls: AtomicUsize,
    transport_generation: AtomicUsize,
    measured_generations: Mutex<Vec<usize>>,
    probe_calls: AtomicUsize,
    all_probes_fail: AtomicBool,
    forced_failure: Mutex<Option<nelomai_contracts::ProbeFailureCode>>,
    down_recovered: AtomicBool,
    down_listed: AtomicBool,
    start_request: Mutex<Option<ConnectionStartRequest>>,
    start_requests: Mutex<Vec<ConnectionStartRequest>>,
    next_start_error: Mutex<Option<CoreApiError>>,
    retired_operation: Mutex<Option<String>>,
    reconciled: Mutex<Vec<String>>,
    candidate_modes: Mutex<Vec<EgressMode>>,
    candidate_failure: AtomicBool,
    fail_first_candidates: AtomicBool,
    reject_first_candidates: AtomicBool,
    acquire_requests: Mutex<Vec<nelomai_contracts::RedundantStandbyAcquireRequest>>,
    acquire_error: Mutex<CoreApiError>,
    pause_acquire: AtomicBool,
    acquire_entered: tokio::sync::Notify,
    acquire_release: tokio::sync::Notify,
    pause_candidates: AtomicBool,
    candidates_entered: tokio::sync::Notify,
    candidates_release: tokio::sync::Notify,
    pause_measurements: AtomicBool,
    measurement_entered: tokio::sync::Notify,
    measurement_release: tokio::sync::Notify,
}

#[async_trait]
impl CoreApi for ProbeApi {
    async fn reconcile_operation(
        &self,
        _: &AccessSnapshot,
        request: &nelomai_contracts::OperationReconcileRequest,
    ) -> Result<nelomai_contracts::OperationReconcileResponse, CoreApiError> {
        use nelomai_contracts::OperationState;
        self.reconciled
            .lock()
            .unwrap()
            .push(request.operation_id.clone());
        assert!(!request.cancel_if_absent);
        Ok(nelomai_contracts::OperationReconcileResponse {
            api_version: ApiVersion::V1,
            request_id: "reconcile".into(),
            state: if self.retired_operation.lock().unwrap().as_ref() == Some(&request.operation_id)
            {
                OperationState::Terminal
            } else {
                OperationState::Pending
            },
            cancel_requested: false,
            invalidated_lease_ids: Some(vec![]),
            previous_warm_releases_unknown: false,
            stop_acceptance: None,
            lease_id: None,
            lease_status: None,
            retry_count: 0,
            next_attempt_at: None,
        })
    }

    fn reset_transport(&self) -> Result<(), CoreApiError> {
        self.transport_generation.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn acquire_redundant_standby(
        &self,
        _access_token: &AccessSnapshot,
        request: &nelomai_contracts::RedundantStandbyAcquireRequest,
    ) -> Result<nelomai_contracts::RedundantStandbyAcquireResponse, CoreApiError> {
        self.acquire_requests.lock().unwrap().push(request.clone());
        if self.pause_acquire.load(Ordering::SeqCst) {
            self.acquire_entered.notify_one();
            self.acquire_release.notified().await;
        }
        Err(self.acquire_error.lock().unwrap().clone())
    }
    async fn bootstrap(&self, _access_token: &AccessSnapshot) -> Result<Bootstrap, CoreApiError> {
        let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        bootstrap.binding.as_mut().unwrap().preference_revision =
            std::num::NonZeroU64::new(self.binding_revision.load(Ordering::SeqCst) as u64);
        Ok(bootstrap)
    }

    async fn start_connection(
        &self,
        _access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        *self.start_request.lock().unwrap() = Some(request.clone());
        self.start_requests.lock().unwrap().push(request.clone());
        if let Some(error) = self.next_start_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(ConnectionStartResponse {
            api_version: ApiVersion::V1,
            request_id: "start-request".to_string(),
            connection: Connection {
                lease_id: "lease-1".to_string(),
                session_id: None,
                async_stop_v1: false,
                pool_id: None,
                layer: request.layer,
                transport_protocol: Default::default(),
                tic_connection_mode: request.tic_connection_mode,
                route_mode: request.route_mode,
                egress_mode: request.egress_mode,
                probe_url: Some("https://1a.example.test/probe".to_string()),
                status: LeaseStatus::Issued,
                pinned: false,
                stopped_at: None,
            },
            configuration: "PrivateKey = test".to_string(),
            health_probe: None,
            reused: false,
            redundancy: (request.reserve_enabled == Some(false)).then(|| {
                let sample: ConnectionStartResponse = serde_json::from_str(include_str!(
                    "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
                ))
                .unwrap();
                let mut session = sample.redundancy.unwrap();
                session.state = nelomai_contracts::RedundancyState::Disabled;
                session.standby = None;
                session.standby_desired = false;
                session.async_stop_v1 = true;
                session
            }),
        })
    }

    async fn stop_connection(
        &self,
        _access_token: &AccessSnapshot,
        _request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        unreachable!("stop is not used by this test")
    }

    async fn pin_stray(
        &self,
        _access_token: &AccessSnapshot,
        _request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        unreachable!("pin is not used by this test")
    }

    async fn unpin_stray(
        &self,
        _access_token: &AccessSnapshot,
        _request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        unreachable!("unpin is not used by this test")
    }
}

#[async_trait]
impl ApplicationApi for ProbeApi {
    #[cfg(not(target_os = "android"))]
    fn standby_probe_batch(self: Arc<Self>) -> Result<Arc<Self>, CoreApiError> {
        self.standby_batches.fetch_add(1, Ordering::SeqCst);
        Ok(self)
    }

    async fn peer_options(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<PeerOptions, CoreApiError> {
        unreachable!("peer options are not used by this test")
    }

    async fn bind_peer(
        &self,
        _access_token: &AccessSnapshot,
        request: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        self.bind_requests.lock().unwrap().push(request.clone());
        Ok(PeerBindingResponse {
            api_version: ApiVersion::V1,
            request_id: "bind".into(),
            binding: Some(nelomai_contracts::PeerBinding {
                id: "binding".into(),
                peer_id: request.peer_id.clone(),
                preference_revision: std::num::NonZeroU64::new(
                    self.binding_revision.load(Ordering::SeqCst) as u64,
                ),
                interface_id: "test".into(),
                interface_name: "test".into(),
                slot: 1,
                preferred_layer: request.preferred_layer,
                tic_connection_mode: request.tic_connection_mode,
                route_mode: request.route_mode,
                egress_mode: request.egress_mode,
            }),
            configuration: None,
        })
    }

    async fn unbind_peer(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        unreachable!("peer unbinding is not used by this test")
    }

    async fn server_candidates(
        &self,
        _access_token: &AccessSnapshot,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError> {
        self.measured_generations
            .lock()
            .unwrap()
            .push(self.transport_generation.load(Ordering::SeqCst));
        self.candidate_calls.fetch_add(1, Ordering::SeqCst);
        self.candidate_modes.lock().unwrap().push(egress_mode);
        if self.pause_candidates.load(Ordering::SeqCst) {
            self.candidates_entered.notify_one();
            self.candidates_release.notified().await;
        }
        if self.reject_first_candidates.swap(false, Ordering::SeqCst) {
            return Err(CoreApiError::Unauthorized);
        }
        if self.candidate_failure.load(Ordering::SeqCst)
            || self.fail_first_candidates.swap(false, Ordering::SeqCst)
        {
            return Err(CoreApiError::Retryable);
        }
        Ok(ServerCandidatesResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate-request".to_string(),
            candidates: vec![
                candidate("candidate-fast", layer, "https://fast.example/probe"),
                candidate("candidate-down", layer, "https://down.example/probe"),
            ]
            .into_iter()
            .filter(|candidate| {
                candidate.candidate_id != "candidate-down"
                    || self.down_listed.load(Ordering::SeqCst)
            })
            .collect(),
        })
    }

    async fn probe_candidate_sample(
        &self,
        probe_url: &str,
    ) -> Result<(f64, Option<nelomai_client_api::ProbePath>), nelomai_contracts::ProbeFailureCode>
    {
        if let Some(code) = self.forced_failure.lock().unwrap().clone() {
            return Err(code);
        }
        let ms = self.probe_candidate_latency_ms(probe_url).await?;
        let local = if self.altered_probe_source.swap(false, Ordering::SeqCst) {
            "127.0.0.2"
        } else {
            "127.0.0.1"
        };
        Ok((
            ms,
            Some(nelomai_client_api::ProbePath {
                local: local.parse().unwrap(),
                remote: "127.0.0.1:443".parse().unwrap(),
            }),
        ))
    }

    async fn probe_latency_ms(&self, probe_url: &str) -> Option<f64> {
        self.measured_generations
            .lock()
            .unwrap()
            .push(self.transport_generation.load(Ordering::SeqCst));
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        if self.pause_measurements.load(Ordering::SeqCst) {
            self.measurement_entered.notify_one();
            self.measurement_release.notified().await;
        }
        (!self.all_probes_fail.load(Ordering::SeqCst)
            && (probe_url.contains("fast") || self.down_recovered.load(Ordering::SeqCst)))
        .then_some(24.5)
    }
}

#[tokio::test]
async fn probe_cache_is_separate_for_ipv4_and_ipv6_pools() {
    let (application, api) = application();

    application
        .refresh_probes(Layer::Tic, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();
    application
        .refresh_probes(Layer::Tic, EgressMode::PreferIpv6, 1_800_000_001)
        .await
        .unwrap();

    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        *api.candidate_modes.lock().unwrap(),
        vec![EgressMode::Ipv4, EgressMode::PreferIpv6]
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn automatic_attempts_defer_when_power_changes_during_probes() {
    for (replacement, probes_fail) in [(false, false), (false, true), (true, false), (true, true)] {
        let (application, api) = application();
        api.all_probes_fail.store(probes_fail, Ordering::SeqCst);
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        };
        // Initially allowed; the actual probe phase crosses into a deferred state.
        let allowed = || api.probe_calls.load(Ordering::SeqCst) == 0;
        assert!(allowed());
        let result = if replacement {
            application
                .replace_stalled_connection_guarded(options.clone(), 1_800_000_000, allowed)
                .await
        } else {
            application
                .connection_intent_attempt_guarded(options.clone(), 1_800_000_000, allowed)
                .await
        };
        assert!(
            matches!(result, Err(ApplicationError::RecoveryDeferred)),
            "{result:?}"
        );
        assert!(api.start_request.lock().unwrap().is_none());
        // Manual starts keep their existing path, even while the automatic guard denies.
        api.all_probes_fail.store(false, Ordering::SeqCst);
        assert!(application.start(options, 1_800_000_001).await.is_ok());
        assert!(api.start_request.lock().unwrap().is_some());
    }
}

#[derive(Default)]
struct MemoryStore(Mutex<Option<StoredAuth>>, Arc<AtomicUsize>);

impl SecretStore for MemoryStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        self.1.fetch_add(1, Ordering::SeqCst);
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

struct StoppedTunnel(Arc<AtomicUsize>, Arc<AtomicBool>);

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_reserve_never_falls_back_to_single_on_an_old_helper() {
    let (app, api) = application();
    let options = ConnectOptions::unix_desktop_default();
    let result = app
        .desktop_connection_intent_attempt_guarded(options, 1_800_000_000, true, || true)
        .await;
    assert!(
        matches!(result, Err(ApplicationError::Core(CoreError::Tunnel(ref code))) if code == "desktop_redundancy_unsupported")
    );
    assert!(api.start_request.lock().unwrap().is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_reserve_guard_cancels_before_start_and_dynamic_single_uses_base_session() {
    let (app, api) = application();
    let options = ConnectOptions::unix_desktop_default();
    assert!(matches!(
        app.desktop_connection_intent_attempt_guarded(options.clone(), 1_800_000_000, true, || {
            false
        })
        .await,
        Err(ApplicationError::RecoveryDeferred)
    ));
    assert!(api.start_request.lock().unwrap().is_none());
    let started = app
        .connection_intent_attempt_guarded(options, 1_800_000_001, || true)
        .await
        .unwrap();
    let request = api
        .start_request
        .lock()
        .unwrap()
        .clone()
        .expect("dynamic single request");
    assert_eq!(request.recovery_contract_version, Some(2));
    assert_eq!(request.reserve_enabled, Some(false));
    assert!(started.session_id.is_some() && started.async_stop_v1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_tick_and_status_do_not_refresh_probes_or_start_an_ordinary_tunnel() {
    let (app, api) = application();
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();
    let calls = (
        api.candidate_calls.load(Ordering::SeqCst),
        api.probe_calls.load(Ordering::SeqCst),
    );
    for now in [1_800_000_001, 1_800_000_600, 1_900_000_000] {
        assert!(app.desktop_redundancy_tick(now).await.unwrap().is_none());
        assert!(app.desktop_redundancy_status().await.unwrap().is_none());
    }
    assert_eq!(
        (
            api.candidate_calls.load(Ordering::SeqCst),
            api.probe_calls.load(Ordering::SeqCst)
        ),
        calls
    );
    assert!(api.start_request.lock().unwrap().is_none());
}

#[cfg(not(target_os = "android"))]
mod desktop_reserve_probes {
    use super::*;
    use nelomai_client_storage::{
        RuntimeAuthScope, RuntimePaths, RuntimeStateStore, RuntimeStateV1, StoredDesktopRedundancy,
    };
    use nelomai_client_tunnel::redundancy::{
        protocol::{Command, Snapshot},
        session::SessionState,
        SessionScope, Slot,
    };
    use nelomai_contracts::RuntimeSlot;

    struct PairStore {
        paths: RuntimePaths,
        state: Mutex<RuntimeStateV1>,
    }
    impl RuntimeStateStore for PairStore {
        fn paths(&self) -> &RuntimePaths {
            &self.paths
        }
        fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
            Ok(Some(self.state.lock().unwrap().clone()))
        }
        fn save(&self, state: &RuntimeStateV1) -> Result<(), StorageError> {
            *self.state.lock().unwrap() = state.clone();
            Ok(())
        }
    }
    struct PairTunnel(Mutex<Snapshot>);
    #[async_trait]
    impl TunnelController for PairTunnel {
        async fn desktop_killswitch_supported(&self) -> Result<bool, TunnelError> {
            Ok(true)
        }
        async fn desktop_killswitch(
            &self,
            action: nelomai_client_tunnel::KillSwitchAction,
        ) -> Result<nelomai_client_tunnel::KillSwitchState, TunnelError> {
            assert_eq!(action, nelomai_client_tunnel::KillSwitchAction::Status);
            Ok(nelomai_client_tunnel::KillSwitchState::Enforced)
        }
        async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
            Ok(true)
        }
        async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
            panic!("no ordinary Start")
        }
        async fn stop(&self) -> Result<(), TunnelError> {
            panic!("no ordinary Stop")
        }
        async fn status(&self) -> Result<TunnelStatus, TunnelError> {
            Ok(if self.0.lock().unwrap().primary_ready {
                TunnelStatus::Running
            } else {
                TunnelStatus::Stopped
            })
        }
        async fn desktop_redundancy_command(
            &self,
            command: Command,
        ) -> Result<Snapshot, TunnelError> {
            let snapshot = self.0.lock().unwrap();
            assert_eq!(command.scope(), &snapshot.session.scope);
            assert!(
                matches!(command, Command::Status { .. }),
                "unexpected native effect"
            );
            Ok(snapshot.clone())
        }
    }
    type PairApp = ClientApplication<ProbeApi, PairStore, PairTunnel, NoopLogger>;
    fn pair_application() -> (PairApp, Arc<ProbeApi>, Arc<PairStore>, Arc<PairTunnel>) {
        let (_, api) = application();
        let response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();
        let mut session = response.redundancy.unwrap();
        session.standby = None;
        let pair = StoredDesktopRedundancy {
            primary_reported: true,
            runtime_generation: 1,
            connection_generation: 1,
            start_operation_id: "30000000-0000-4000-8000-000000000001".into(),
            request_fingerprint: "ab".repeat(32),
            connection: response.connection,
            session,
            pending_acquire: None,
            candidate: None,
            stop: None,
        };
        let scope = SessionScope {
            runtime: RuntimeSlot::Stable,
            runtime_generation: 1,
            connection_generation: 1,
            session_id: pair.session.session_id.clone(),
        };
        let mut native = SessionState::new(
            scope.clone(),
            Slot::A,
            pair.session.role_generation,
            pair.session.membership_generation,
        )
        .unwrap();
        native.primary_started(&scope).unwrap();
        let tunnel = Arc::new(PairTunnel(Mutex::new(Snapshot {
            session: native.snapshot(),
            leases: [Some(pair.connection.lease_id.clone()), None],
            current_leases: [Some(pair.connection.lease_id.clone()), None],
            primary_ready: true,
            standby_ready: false,
            standby_failed: false,
            stalled: false,
            cleanup_pending: false,
            retirement_pending: false,
            warm_stop_v1: pair.session.warm_stop_v1,
        })));
        let paths = RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            RuntimeSlot::Stable,
            "0.2.16",
        )
        .unwrap();
        let mut state = RuntimeStateV1::empty(&paths, false);
        let access = support::snapshot("access-token");
        state.auth_scope = Some(RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        state.desktop_redundancy = Some(pair);
        let store = Arc::new(PairStore {
            paths,
            state: Mutex::new(state),
        });
        let mut auth = StoredAuth::new_install();
        auth.access_token = Some("access-token".into());
        auth.refresh_token = Some("refresh-token".into());
        let auth_store = Arc::new(MemoryStore(Mutex::new(Some(auth)), Default::default()));
        let local = CoreLocalStop::new(tunnel.clone());
        let auth = Arc::new(support::TestOwner::new(
            api.clone(),
            auth_store,
            local.clone(),
        ));
        let app = ClientApplication::new(
            api.clone(),
            store.clone(),
            auth,
            local,
            Arc::new(NoopLogger),
        );
        (app, api, store, tunnel)
    }

    #[tokio::test]
    async fn redundant_start_retry_replays_when_candidate_http_or_probes_fail() {
        for candidate_http_failed in [true, false] {
            let (app, api, store, _) = pair_application();
            store.state.lock().unwrap().desktop_redundancy = None;
            let options = ConnectOptions::unix_desktop_default();
            let retryable = CoreApiError::Rejected {
                code: "connection_retryable".into(),
                message: "configuration issuance is unconfirmed".into(),
                retry_after_seconds: Some(2),
            };
            *api.next_start_error.lock().unwrap() = Some(retryable.clone());
            assert!(app
                .desktop_connection_intent_attempt_guarded(
                    options.clone(),
                    1_800_000_000,
                    true,
                    || true,
                )
                .await
                .is_err());
            let first = api.start_request.lock().unwrap().take().unwrap();
            assert_eq!(first.recovery_contract_version, Some(2));
            assert!(first.probes.iter().any(|probe| probe.latency_ms.is_some()));

            api.candidate_failure
                .store(candidate_http_failed, Ordering::SeqCst);
            api.all_probes_fail.store(true, Ordering::SeqCst);
            *api.next_start_error.lock().unwrap() = Some(retryable);
            let result = app
                .desktop_connection_intent_attempt_guarded(options, 1_800_000_600, true, || true)
                .await;
            assert!(
                matches!(
                    result,
                    Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                        ref code,
                        ..
                    }))) if code == "connection_retryable"
                ),
                "{result:?}, candidate_http_failed={candidate_http_failed}"
            );
            assert_eq!(*api.start_request.lock().unwrap(), Some(first));
        }
    }

    #[tokio::test]
    async fn retained_guard_recovers_a_session_when_no_direct_probe_can_leave() {
        use nelomai_contracts::ProbeFailureCode::*;
        for (error, guarded, measured, reserve) in [
            (Some(Timeout), true, false, true),
            (Some(NetworkError), true, false, true),
            (Some(Timeout), false, true, true),
            (Some(HttpError), true, true, true),
            (Some(InvalidUrl), true, true, true),
            (None, true, true, true),
            (Some(Timeout), true, false, false),
            (Some(NetworkError), true, false, false),
            (Some(Timeout), false, true, false),
            (Some(HttpError), true, true, false),
            (Some(InvalidUrl), true, true, false),
            (None, true, true, false),
        ] {
            let (app, api, store, _) = pair_application();
            store.state.lock().unwrap().desktop_redundancy = None;
            let options = ConnectOptions::unix_desktop_default();
            app.set_killswitch_preference(guarded);
            *api.forced_failure.lock().unwrap() = error;
            let attempt = |now| {
                app.desktop_connection_intent_attempt_guarded(options.clone(), now, reserve, || {
                    true
                })
            };
            *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
            assert!(attempt(1_800_000_000).await.is_err());
            let first = api.start_request.lock().unwrap().take().unwrap();
            assert_eq!(first.require_measured_selection, measured);
            assert_eq!(first.probes.is_empty(), !measured);
            assert_eq!(first.recovery_contract_version, Some(2));
            assert_eq!(first.reserve_enabled, Some(reserve));

            // A lost response must replay exactly, even if conditions changed.
            app.set_killswitch_preference(false);
            *api.forced_failure.lock().unwrap() = None;
            api.all_probes_fail.store(measured, Ordering::SeqCst);
            *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
            assert!(attempt(1_800_000_600).await.is_err());
            assert_eq!(api.start_request.lock().unwrap().take(), Some(first));
        }
    }

    #[tokio::test]
    async fn retired_pair_does_not_reuse_rejected_measurements_after_reconciliation() {
        let (app, api, store, tunnel) = pair_application();
        store.state.lock().unwrap().desktop_redundancy = None;
        let options = ConnectOptions::unix_desktop_default();
        *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
            code: "stale_probe_result".into(),
            message: "expired".into(),
            retry_after_seconds: None,
        });
        assert!(app
            .desktop_connection_intent_attempt_guarded(options.clone(), 1_800_000_000, true, || {
                true
            })
            .await
            .is_err());
        let first = api.start_request.lock().unwrap().take().unwrap();
        // A live owner prevents even a read for replacement.
        assert!(app
            .desktop_connection_intent_attempt_guarded(options.clone(), 1_800_000_001, true, || {
                true
            })
            .await
            .is_err());
        assert!(api.reconciled.lock().unwrap().is_empty());
        assert!(api.start_request.lock().unwrap().is_none());
        tunnel.0.lock().unwrap().primary_ready = false;
        // No in-memory scheduler hint survives a cold Start.
        *api.retired_operation.lock().unwrap() = Some(first.operation_id.clone());
        *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
        api.all_probes_fail.store(true, Ordering::SeqCst);
        assert!(app
            .desktop_connection_intent_attempt_guarded(options.clone(), 1_800_000_002, true, || {
                true
            })
            .await
            .is_err());
        assert!(
            api.start_request.lock().unwrap().is_none(),
            "no POST with rejected measurements"
        );
        api.all_probes_fail.store(false, Ordering::SeqCst);
        *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
        assert!(app
            .desktop_connection_intent_attempt_guarded(options, 1_800_000_004, true, || true)
            .await
            .is_err());
        let second = api.start_request.lock().unwrap().take().unwrap();
        assert_eq!(
            *api.reconciled.lock().unwrap(),
            [first.operation_id.clone()]
        );
        assert_ne!(second.operation_id, first.operation_id);
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 4);
        assert_ne!(second.probes, first.probes);
    }

    #[tokio::test]
    async fn redundant_start_with_rejected_probes_waits_for_new_measurements() {
        for (code, reserve) in [
            ("stale_probe_result", true),
            ("probe_targets_unreachable", true),
            // The pinned server may return between discovery and the POST.
            ("saved_stray_unavailable", false),
        ] {
            let (app, api, store, tunnel) = pair_application();
            tunnel.0.lock().unwrap().primary_ready = false;
            store.state.lock().unwrap().desktop_redundancy = None;
            let options = ConnectOptions::unix_desktop_default();
            let attempt = |now| {
                app.desktop_connection_intent_attempt_guarded(options.clone(), now, reserve, || {
                    true
                })
            };
            api.all_probes_fail
                .store(code == "probe_targets_unreachable", Ordering::SeqCst);
            *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
                code: code.into(),
                message: "probe measurements were rejected".into(),
                retry_after_seconds: None,
            });
            assert!(attempt(1_800_000_000).await.is_err());
            let first = api.start_request.lock().unwrap().take().unwrap();

            api.all_probes_fail.store(true, Ordering::SeqCst);
            *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
            assert!(attempt(1_800_000_002).await.is_err());
            assert!(api.start_request.lock().unwrap().is_none(), "{code}");

            api.all_probes_fail.store(false, Ordering::SeqCst);
            assert!(attempt(1_800_000_004).await.is_err());
            let second = api.start_request.lock().unwrap().take().unwrap();
            assert_eq!(second.operation_id, first.operation_id);
            assert_eq!(second.request_fingerprint, first.request_fingerprint);
            assert_ne!(second.probes, first.probes);
            assert!(second.probes.iter().any(|probe| probe.latency_ms.is_some()));
            assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
        }
    }

    #[tokio::test]
    async fn missing_reserve_refreshes_expired_cache_before_measured_acquire() {
        let (app, api, store, _) = pair_application();
        let first = app
            .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
            .await
            .unwrap();
        assert_eq!(api.standby_batches.load(Ordering::SeqCst), 0);
        assert!(app.desktop_redundancy_tick(1_800_000_600).await.is_err()); // synthetic acquire failure
        assert_eq!(api.standby_batches.load(Ordering::SeqCst), 1);
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
        let requests = api.acquire_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let probes = &requests[0].probes;
        assert_eq!(probes.len(), 2);
        let fast = probes
            .iter()
            .find(|p| p.candidate_id == "candidate-fast")
            .unwrap();
        assert_eq!(fast.latency_ms, Some(24.5));
        assert_ne!(
            fast.measured_at,
            first
                .probes
                .iter()
                .find(|p| p.candidate_id == "candidate-fast")
                .unwrap()
                .measured_at
        );
        assert_eq!(
            store
                .state
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .pending_acquire
                .as_ref()
                .unwrap()
                .probes,
            *probes
        );
        assert!(api.start_request.lock().unwrap().is_none());
    }
    #[tokio::test]
    async fn missing_reserve_refresh_error_never_sends_unmeasured_acquire() {
        let (app, api, store, _) = pair_application();
        app.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
            .await
            .unwrap();
        api.candidate_failure.store(true, Ordering::SeqCst);
        assert!(app.desktop_redundancy_tick(1_800_000_600).await.is_err());
        assert!(api.acquire_requests.lock().unwrap().is_empty());
        assert!(store
            .state
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .pending_acquire
            .is_none());
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    }
    #[tokio::test]
    async fn missing_reserve_reuses_fresh_scoped_measurement() {
        let (app, api, store, _) = pair_application();
        {
            let mut state = store.state.lock().unwrap();
            let connection = &mut state.desktop_redundancy.as_mut().unwrap().connection;
            connection.layer = Layer::Tic;
            connection.egress_mode = EgressMode::PreferIpv6;
        }
        app.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
            .await
            .unwrap();
        let measured = app
            .refresh_probes(Layer::Tic, EgressMode::PreferIpv6, 1_800_000_000)
            .await
            .unwrap();
        assert!(app.desktop_redundancy_tick(1_800_000_001).await.is_err());
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            api.acquire_requests.lock().unwrap()[0].probes,
            measured.probes
        );
    }
    #[tokio::test]
    async fn rejected_reserve_remeasures_recovered_candidate_on_next_allowed_tick() {
        for initially_listed in [true, false] {
            let (app, api, store, _) = pair_application();
            api.down_listed.store(initially_listed, Ordering::SeqCst);
            *api.acquire_error.lock().unwrap() =
                CoreApiError::from(nelomai_client_api::ClientApiError::Api {
                    status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    request_id: "standby-unavailable-regression".into(),
                    code: "standby_unavailable".into(),
                    message: "Suitable reserve is unavailable".into(),
                    retry_after_seconds: Some(15),
                });
            let mut expected_request = None;
            for (attempt, now) in [1_800_000_000, 1_800_000_015].into_iter().enumerate() {
                if attempt == 1 {
                    // B becomes listed and reachable during backoff.
                    api.down_listed.store(true, Ordering::SeqCst);
                    api.down_recovered.store(true, Ordering::SeqCst);
                }
                let result = app.desktop_redundancy_tick(now).await;
                assert!(
                    matches!(
                        result,
                        Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                            ref code,
                            ref message,
                            retry_after_seconds: Some(15),
                        }))) if code == "standby_unavailable" && message == "Suitable reserve is unavailable"
                    ),
                    "expected structured standby rejection, got {result:?}"
                );
                let requests = api.acquire_requests.lock().unwrap();
                assert_eq!(requests.len(), attempt + 1);
                let request = &requests[attempt];
                let expected = expected_request.get_or_insert_with(|| request.clone());
                // Only measurements may change: retain operation identity and scope.
                expected.probes = request.probes.clone();
                assert_eq!(request, expected);
                let state = store.state.lock().unwrap();
                let pair = state.desktop_redundancy.as_ref().unwrap();
                assert_eq!(pair.pending_acquire.as_ref(), Some(request));
                assert!(pair.candidate.is_none());
                assert_eq!(
                    request.probes.len(),
                    if attempt == 0 && !initially_listed { 1 } else { 2 },
                    "initially_listed={initially_listed}, attempt={attempt}: fresh discovery must include B"
                );
                let a = request
                    .probes
                    .iter()
                    .find(|p| p.candidate_id == "candidate-fast")
                    .unwrap();
                assert_eq!(a.latency_ms, Some(24.5));
                assert_eq!(a.failure_code, None);
                assert_eq!(
                    a.measured_at,
                    if attempt == 0 {
                        "2027-01-15T08:00:00Z"
                    } else {
                        "2027-01-15T08:00:15Z"
                    }
                );
                let b = request
                    .probes
                    .iter()
                    .find(|p| p.candidate_id == "candidate-down");
                if attempt == 0 && !initially_listed {
                    assert!(b.is_none());
                } else if attempt == 0 {
                    let b = b.unwrap();
                    assert_eq!(b.latency_ms, None);
                    assert_eq!(
                        b.failure_code,
                        Some(nelomai_contracts::ProbeFailureCode::Unknown)
                    );
                    assert_eq!(b.measured_at, "2027-01-15T08:00:00Z");
                } else {
                    let b = b.unwrap();
                    assert_eq!(b.latency_ms, Some(24.5), "recovered B must be remeasured");
                    assert_eq!(b.failure_code, None);
                    assert_eq!(b.measured_at, "2027-01-15T08:00:15Z");
                }
                assert_eq!(api.candidate_calls.load(Ordering::SeqCst), attempt + 1);
                assert_eq!(
                    api.probe_calls.load(Ordering::SeqCst),
                    1 + usize::from(initially_listed) + 2 * attempt
                );
                assert_eq!(
                    *api.candidate_modes.lock().unwrap(),
                    vec![pair.connection.egress_mode; attempt + 1]
                );
            }
            assert!(api.start_request.lock().unwrap().is_none());
        }
    }
    #[tokio::test]
    async fn reserve_errors_invalidate_only_exact_unavailable() {
        for error in [
            CoreApiError::Retryable,
            CoreApiError::Unauthorized,
            CoreApiError::Rejected {
                code: "other_rejection".into(),
                message: "Other rejection".into(),
                retry_after_seconds: Some(37),
            },
            CoreApiError::from(nelomai_client_api::ClientApiError::Api {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                request_id: "standby-unavailable-error-table".into(),
                code: "standby_unavailable".into(),
                message: "Suitable reserve is unavailable".into(),
                retry_after_seconds: Some(15),
            }),
        ] {
            for all_positive in [false, true] {
                let (app, api, _, _) = pair_application();
                *api.acquire_error.lock().unwrap() = error.clone();
                api.down_recovered.store(all_positive, Ordering::SeqCst);
                let measured = app
                    .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
                    .await
                    .unwrap();
                let result = app.desktop_redundancy_tick(1_800_000_001).await;
                assert!(
                    match (&error, &result) {
                        (
                            CoreApiError::Unauthorized,
                            Err(ApplicationError::Core(CoreError::SignedOut)),
                        ) => true,
                        (expected, Err(ApplicationError::Core(CoreError::Api(actual)))) =>
                            expected == actual,
                        _ => false,
                    },
                    "error={error:?}, all_positive={all_positive}: {result:?}"
                );
                {
                    let requests = api.acquire_requests.lock().unwrap();
                    if matches!(error, CoreApiError::Unauthorized) {
                        assert_eq!(requests.len(), 2);
                        assert_eq!(requests[0], requests[1]);
                    } else {
                        assert_eq!(requests.len(), 1);
                    }
                }
                assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 1);
                let cached = app
                    .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_002)
                    .await
                    .unwrap();
                let invalidated = matches!(&error, CoreApiError::Rejected { code, .. } if code == "standby_unavailable");
                assert_eq!(cached == measured, !invalidated);
                assert_eq!(
                    api.candidate_calls.load(Ordering::SeqCst),
                    1 + usize::from(invalidated)
                );
            }
        }
    }
    #[tokio::test]
    async fn rejected_reserve_invalidates_only_its_logical_cache_slot() {
        for (layer, mode) in [
            (Layer::Tic, EgressMode::Ipv4),
            (Layer::Tic, EgressMode::PreferIpv6),
            (Layer::Stray, EgressMode::Ipv4),
            (Layer::Stray, EgressMode::PreferIpv6),
        ] {
            let (app, api, store, _) = pair_application();
            {
                let mut state = store.state.lock().unwrap();
                let connection = &mut state.desktop_redundancy.as_mut().unwrap().connection;
                connection.layer = layer;
                connection.egress_mode = mode;
            }
            *api.acquire_error.lock().unwrap() = CoreApiError::Rejected {
                code: "standby_unavailable".into(),
                message: "Suitable reserve is unavailable".into(),
                retry_after_seconds: Some(15),
            };
            let mut measured = Vec::new();
            for (scope_layer, scope_mode) in [
                (Layer::Tic, EgressMode::Ipv4),
                (Layer::Tic, EgressMode::PreferIpv6),
                (Layer::Stray, EgressMode::Ipv4),
            ] {
                measured.push(
                    app.refresh_probes(scope_layer, scope_mode, 1_800_000_000)
                        .await
                        .unwrap(),
                );
            }
            assert!(matches!(
                app.desktop_redundancy_tick(1_800_000_001).await,
                Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected { ref code, .. })))
                    if code == "standby_unavailable"
            ));
            assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
            for original in measured {
                let same_slot = original.layer == layer
                    && (layer == Layer::Stray || original.egress_mode == mode);
                // Stray's two modes must both address the shared slot.
                let scope_mode = if original.layer == Layer::Stray {
                    EgressMode::PreferIpv6
                } else {
                    original.egress_mode
                };
                let cached = app
                    .refresh_probes(original.layer, scope_mode, 1_800_000_002)
                    .await
                    .unwrap();
                assert_eq!(cached == original, !same_slot);
            }
            assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 4);
            assert_eq!(api.acquire_requests.lock().unwrap().len(), 1);
        }
    }
    #[tokio::test]
    async fn delayed_reserve_rejection_preserves_fresher_same_slot_probes() {
        for (layer, mode) in [
            (Layer::Tic, EgressMode::Ipv4),
            (Layer::Tic, EgressMode::PreferIpv6),
            (Layer::Stray, EgressMode::Ipv4),
            (Layer::Stray, EgressMode::PreferIpv6),
        ] {
            let (app, api, store, _) = pair_application();
            {
                let mut state = store.state.lock().unwrap();
                let connection = &mut state.desktop_redundancy.as_mut().unwrap().connection;
                connection.layer = layer;
                connection.egress_mode = mode;
            }
            *api.acquire_error.lock().unwrap() = CoreApiError::Rejected {
                code: "standby_unavailable".into(),
                message: "Delayed reserve rejection".into(),
                retry_after_seconds: Some(15),
            };
            api.pause_acquire.store(true, Ordering::SeqCst);
            let used = app
                .refresh_probes(layer, mode, 1_800_000_000)
                .await
                .unwrap();
            let (result, fresher) =
                tokio::join!(app.desktop_redundancy_tick(1_800_000_001), async {
                    api.acquire_entered.notified().await;
                    assert_eq!(api.acquire_requests.lock().unwrap()[0].probes, used.probes);
                    // Keep IDs and outcomes identical: the full measurements must match.
                    let refresh_mode = if layer == Layer::Stray && mode == EgressMode::Ipv4 {
                        EgressMode::PreferIpv6
                    } else if layer == Layer::Stray {
                        EgressMode::Ipv4
                    } else {
                        mode
                    };
                    let fresher = app
                        .refresh_probes(layer, refresh_mode, 1_800_000_300)
                        .await
                        .unwrap();
                    assert_ne!(fresher.probes, used.probes);
                    api.acquire_release.notify_one();
                    fresher
                });
            assert!(matches!(
                result,
                Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                    ref code, ref message, retry_after_seconds: Some(15),
                }))) if code == "standby_unavailable" && message == "Delayed reserve rejection"
            ));
            assert_eq!(
                app.refresh_probes(layer, mode, 1_800_000_301)
                    .await
                    .unwrap(),
                fresher
            );
            assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
            assert_eq!(api.probe_calls.load(Ordering::SeqCst), 4);
            assert_eq!(api.acquire_requests.lock().unwrap().len(), 1);
            assert_eq!(
                store
                    .state
                    .lock()
                    .unwrap()
                    .desktop_redundancy
                    .as_ref()
                    .unwrap()
                    .pending_acquire
                    .as_ref()
                    .unwrap()
                    .probes,
                used.probes
            );
        }
    }
    #[tokio::test]
    async fn pending_acquire_replay_refreshes_measurements_but_keeps_operation_identity() {
        let (app, api, store, _) = pair_application();
        let measured = app
            .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
            .await
            .unwrap();
        let mut request = {
            let mut state = store.state.lock().unwrap();
            let pair = state.desktop_redundancy.as_mut().unwrap();
            let request = nelomai_contracts::RedundantStandbyAcquireRequest {
                operation_id: "30000000-0000-4000-8000-000000000002".into(),
                session_id: pair.session.session_id.clone(),
                expected_role_generation: 0,
                expected_membership_generation: 0,
                replace_lease_id: None,
                probes: measured.probes,
            };
            pair.pending_acquire = Some(request.clone());
            request
        };
        assert!(app.desktop_redundancy_tick(1_800_000_600).await.is_err());
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
        for probe in &mut request.probes {
            probe.measured_at = "2027-01-15T08:10:00Z".into();
        }
        assert_eq!(*api.acquire_requests.lock().unwrap(), vec![request.clone()]);
        assert_eq!(
            store
                .state
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .pending_acquire,
            Some(request)
        );
    }
    #[tokio::test]
    async fn healthy_absent_stopping_and_candidate_pairs_never_refresh() {
        for (case, delayed_candidate) in [
            ("healthy", false),
            ("absent", false),
            ("stopping", false),
            ("candidate", false),
            ("candidate", true),
        ] {
            let (app, api, store, tunnel) = pair_application();
            let measured = app
                .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
                .await
                .unwrap();
            api.pause_candidates
                .store(delayed_candidate, Ordering::SeqCst);
            let update = async {
                if delayed_candidate {
                    api.candidates_entered.notified().await;
                }
                let candidate = {
                    let mut state = store.state.lock().unwrap();
                    let mut native = tunnel.0.lock().unwrap();
                    let pair = state.desktop_redundancy.as_mut().unwrap();
                    match case {
                        "healthy" => {
                            let response: ConnectionStartResponse = serde_json::from_str(include_str!("../../../contracts/fixtures/valid/connection-start-redundant-response.json")).unwrap();
                            pair.session.standby = response.redundancy.unwrap().standby;
                            let lease = pair
                                .session
                                .standby
                                .as_ref()
                                .unwrap()
                                .connection
                                .lease_id
                                .clone();
                            native.leases[1] = Some(lease.clone());
                            native.current_leases[1] = Some(lease);
                            native.session.installed[1] = true;
                            native.session.committed[1] = true;
                            native.standby_ready = true;
                        }
                        "absent" => state.desktop_redundancy = None,
                        "stopping" => {
                            pair.stop = Some(nelomai_client_storage::StoredDesktopRedundantStop {
                                background_cleanup: false,
                                operation_id: "30000000-0000-4000-8000-000000000002".into(),
                                active_lease_id: pair.connection.lease_id.clone(),
                                role_generation: 0,
                                membership_generation: 0,
                                committed_leases: native.current_leases.clone(),
                                retain_active_peer: false,
                                role_confirmed: true,
                            });
                            native.session.phase =
                                nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping;
                            native.primary_ready = false;
                        }
                        "candidate" => {
                            let mut candidate: nelomai_contracts::RedundantStandbyAcquireResponse = serde_json::from_str(include_str!("../../../contracts/fixtures/valid/connection-redundant-standby-acquire-response.json")).unwrap();
                            candidate.candidate_slot = nelomai_contracts::RedundancyMemberSlot::B;
                            candidate.session.active_lease_id =
                                Some(pair.connection.lease_id.clone());
                            candidate.session.slot_b_lease_id = None;
                            candidate.session.role_generation = 0;
                            candidate.session.membership_generation = 0;
                            native.leases[1] = Some(candidate.candidate_lease_id.clone());
                            native.session.installed[1] = true;
                            pair.candidate = Some(candidate);
                        }
                        _ => unreachable!(),
                    }
                    state
                        .desktop_redundancy
                        .as_ref()
                        .and_then(|pair| pair.candidate.clone())
                };
                if delayed_candidate {
                    api.candidates_release.notify_one();
                }
                candidate
            };
            let expected_candidate = if delayed_candidate {
                // Candidate installation wins between probe-context selection and Core tick.
                let (result, candidate) =
                    tokio::join!(app.desktop_redundancy_tick(1_800_000_600), update);
                assert!(result.is_ok(), "{result:?}");
                api.pause_candidates.store(false, Ordering::SeqCst);
                app.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_601)
                    .await
                    .unwrap();
                candidate
            } else {
                let candidate = update.await;
                // Check successful coordination preserves the fresh cache, then an expired one.
                api.candidate_failure.store(true, Ordering::SeqCst);
                assert!(
                    app.desktop_redundancy_tick(1_800_000_001).await.is_ok(),
                    "{case}"
                );
                assert_eq!(
                    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_002)
                        .await
                        .unwrap(),
                    measured
                );
                assert!(
                    app.desktop_redundancy_tick(1_800_000_600).await.is_ok(),
                    "{case}"
                );
                candidate
            };
            let calls = 1 + usize::from(delayed_candidate);
            assert_eq!(api.candidate_calls.load(Ordering::SeqCst), calls, "{case}");
            assert_eq!(api.probe_calls.load(Ordering::SeqCst), 2 * calls, "{case}");
            assert!(api.acquire_requests.lock().unwrap().is_empty(), "{case}");
            let state = store.state.lock().unwrap();
            assert_eq!(
                state
                    .desktop_redundancy
                    .as_ref()
                    .and_then(|pair| pair.candidate.clone()),
                expected_candidate
            );
            assert!(state
                .desktop_redundancy
                .as_ref()
                .is_none_or(|pair| pair.pending_acquire.is_none()));
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_personal_tic_remains_single_even_when_preference_is_on() {
    let (app, api) = application();
    let _ = app
        .desktop_connection_intent_attempt_guarded(
            ConnectOptions::android_default(),
            1_800_000_000,
            true,
            || true,
        )
        .await;
    let request = api
        .start_request
        .lock()
        .unwrap()
        .clone()
        .expect("personal single request");
    assert_eq!(request.recovery_contract_version, Some(1));
    assert_eq!(request.reserve_enabled, None);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 0);
}

#[async_trait]
impl TunnelController for StoppedTunnel {
    async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
        if self.1.load(Ordering::SeqCst) {
            self.0.fetch_add(1, Ordering::SeqCst);
            return Ok(true);
        }
        Ok(false)
    }

    fn probe_network_reader(&self) -> Option<nelomai_client_tunnel::ProbeNetworkReader> {
        let network = self.0.clone();
        Some(Box::new(move || {
            let current = network.load(Ordering::SeqCst);
            (current != 0).then(|| current.to_string())
        }))
    }

    async fn physical_network_fingerprint(&self) -> Result<Option<String>, TunnelError> {
        panic!("probe preflight must not occupy the Start/Stop IPC stream")
    }

    async fn start(&self, _request: TunnelStartRequest) -> Result<(), TunnelError> {
        Ok(())
    }

    async fn stop(&self) -> Result<(), TunnelError> {
        Ok(())
    }

    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Stopped)
    }
}

#[tokio::test]
async fn probes_are_cached_for_five_minutes_with_failures() {
    let (application, api) = application();

    let first = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();
    let cached = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_299)
        .await
        .unwrap();
    let refreshed = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_300)
        .await
        .unwrap();

    assert_eq!(first, cached);
    assert_ne!(
        cached.probes[0].measured_at,
        refreshed.probes[0].measured_at
    );
    assert_eq!(first.probes.len(), 2);
    let fast = first
        .probes
        .iter()
        .find(|probe| probe.candidate_id == "candidate-fast")
        .unwrap();
    let down = first
        .probes
        .iter()
        .find(|probe| probe.candidate_id == "candidate-down")
        .unwrap();
    assert_eq!(fast.latency_ms, Some(24.5));
    assert_eq!(fast.failure_code, None);
    assert_eq!(down.latency_ms, None);
    assert_eq!(
        down.failure_code,
        Some(nelomai_contracts::ProbeFailureCode::Unknown)
    );
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn concurrent_refreshes_share_one_measurement() {
    let (application, api) = application();

    let (first, second) = tokio::join!(
        application.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000),
        application.refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000),
    );

    assert_eq!(first.unwrap(), second.unwrap());
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn completely_failed_probe_set_is_remeasured_on_next_attempt() {
    let (application, api) = application();
    api.all_probes_fail.store(true, Ordering::SeqCst);

    let first = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();
    let second = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_001)
        .await
        .unwrap();

    assert!(first.probes.iter().all(|probe| probe.latency_ms.is_none()));
    assert!(second.probes.iter().all(|probe| probe.latency_ms.is_none()));
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 4);
}

fn android_dynamic() -> ConnectOptions {
    ConnectOptions {
        tic_connection_mode: TicConnectionMode::Dynamic,
        ..ConnectOptions::android_default()
    }
}

fn unreachable_probes() -> CoreApiError {
    CoreApiError::Rejected {
        code: "probe_targets_unreachable".into(),
        message: "Повторяем подключение".into(),
        retry_after_seconds: None,
    }
}

#[tokio::test]
async fn android_start_reuses_preflight_probes_only_on_the_same_confirmed_binding_and_route() {
    use std::num::NonZeroU64;
    for (case, reuse) in [
        ("unchanged", true),
        ("own_vpn_return", true),
        ("lost_underlay", false),
        ("unknown_underlay", false),
        ("underlay_after_cache_read", false),
        ("unavailable_probe_observer", false),
        ("warmup_after_handoff", false),
        ("rejected", true),
        ("invalid_candidate", true),
        ("handoff_after_cache_read", false),
        ("handoff_and_return", false),
        ("unknown_at_begin", false),
        ("unknown_at_end", false),
        ("different_route", false),
        ("new_revision", false),
        ("legacy_binding", false),
        ("other_peer", false),
        ("expired_measurement", false),
        ("expiring_candidate", false),
    ] {
        let (app, api) = application();
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let route = Arc::new(AtomicUsize::new(1));
        let underlay = Arc::new(AtomicUsize::new(if case == "unavailable_probe_observer" {
            0
        } else {
            11
        }));
        let physical = underlay.clone();
        let change_probe_after_read = Arc::new(AtomicBool::new(false));
        let change_probe = change_probe_after_read.clone();
        let active = route.clone();
        let move_after_read = Arc::new(AtomicBool::new(false));
        let switch = move_after_read.clone();
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, move || {
                let id = active.load(Ordering::SeqCst);
                if switch.swap(false, Ordering::SeqCst) {
                    active.store(2, Ordering::SeqCst);
                }
                NonZeroU64::new(id as u64)
            });
        let app = if matches!(
            case,
            "own_vpn_return"
                | "lost_underlay"
                | "unknown_underlay"
                | "handoff_and_return"
                | "warmup_after_handoff"
                | "underlay_after_cache_read"
                | "unavailable_probe_observer"
        ) {
            app.with_android_probe_route(move || {
                let id = physical.load(Ordering::SeqCst);
                if change_probe.swap(false, Ordering::SeqCst) {
                    physical.store(12, Ordering::SeqCst);
                }
                NonZeroU64::new(id as u64)
            })
        } else {
            app
        };
        if case == "legacy_binding" {
            api.binding_revision.store(0, Ordering::SeqCst);
        }
        let options = android_dynamic();
        let mut bind = BindPeerRequest {
            peer_id: "first".into(),
            expected_binding_id: None,
            expected_preference_revision: None,
            preferred_layer: options.layer,
            tic_connection_mode: options.tic_connection_mode,
            route_mode: options.route_mode,
            egress_mode: options.egress_mode,
        };
        let fresh = app.bind_peer(bind.clone()).await.unwrap().binding.unwrap();
        let now = if case == "expiring_candidate" {
            1_893_456_000 - 40
        } else {
            1_800_000_000
        };
        if case == "unknown_at_begin" {
            route.store(0, Ordering::SeqCst);
        }
        api.pause_candidates.store(true, Ordering::SeqCst);
        let (measured, ()) = tokio::join!(
            app.refresh_probes(options.layer, options.egress_mode, now),
            async {
                api.candidates_entered.notified().await;
                route.store(usize::from(case != "unknown_at_end"), Ordering::SeqCst);
                api.pause_candidates.store(false, Ordering::SeqCst);
                api.candidates_release.notify_one();
            }
        );
        let changed_during_get = matches!(case, "unknown_at_begin" | "unknown_at_end");
        let initial_probes = if changed_during_get {
            // The route changed without a notification while the GET was held.
            // Discard the batch before probing any of its targets.
            assert!(
                matches!(
                    measured,
                    Err(ApplicationError::Core(CoreError::Api(
                        CoreApiError::Retryable
                    )))
                ),
                "{case}"
            );
            assert_eq!(api.probe_calls.load(Ordering::SeqCst), 0, "{case}");
            Vec::new()
        } else {
            measured.unwrap().probes
        };
        route.store(1, Ordering::SeqCst);
        bind.expected_binding_id = Some(fresh.id.clone());
        match case {
            "own_vpn_return" | "lost_underlay" | "unknown_underlay" => {
                route.store(2, Ordering::SeqCst);
                if case != "own_vpn_return" {
                    underlay.store(
                        if case == "lost_underlay" { 12 } else { 0 },
                        Ordering::SeqCst,
                    );
                }
                app.prepare_android_start_transport(std::time::Duration::ZERO)
                    .unwrap();
                assert!(api.transport_generation.load(Ordering::SeqCst) > 0);
            }
            "warmup_after_handoff" => {
                handoff.send_replace(());
                route.store(2, Ordering::SeqCst);
                underlay.store(12, Ordering::SeqCst);
                let refreshed = app
                    .refresh_probes(options.layer, options.egress_mode, now + 5)
                    .await
                    .unwrap();
                assert_ne!(refreshed.probes, initial_probes);
            }
            "handoff_and_return" => {
                handoff.send_replace(());
                handoff.send_replace(());
                app.prepare_android_start_transport(std::time::Duration::ZERO)
                    .unwrap();
            }
            "different_route" => route.store(2, Ordering::SeqCst),
            "new_revision" => api.binding_revision.store(2, Ordering::SeqCst),
            "other_peer" => bind.peer_id = "second".into(),
            "rejected" => *api.next_start_error.lock().unwrap() = Some(unreachable_probes()),
            "invalid_candidate" => {
                *api.next_start_error.lock().unwrap() = Some(CoreApiError::from(
                    nelomai_client_api::ClientApiError::Api {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        request_id: "stale-candidate".into(),
                        code: case.into(),
                        message: "Список серверов устарел.".into(),
                        retry_after_seconds: None,
                    },
                ));
            }
            _ => {}
        }
        let epoch = app.begin_start_attempt();
        app.bind_peer_for_start(bind, Some(&fresh), epoch)
            .await
            .unwrap();
        move_after_read.store(case == "handoff_after_cache_read", Ordering::SeqCst);
        change_probe_after_read.store(case == "underlay_after_cache_read", Ordering::SeqCst);
        let age = if case == "expired_measurement" {
            300
        } else {
            10
        };
        app.start_recovery_v2_with_cancellation_epoch(options, now + age, true, epoch)
            .await
            .unwrap();
        app.finish_start_attempt();
        let binds = api.bind_requests.lock().unwrap();
        assert_eq!(binds.len(), 2, "{case}");
        if case == "unchanged" {
            assert_eq!(binds[1].expected_preference_revision, NonZeroU64::new(1));
        }
        let starts = api.start_requests.lock().unwrap();
        assert_eq!(starts[0].probes == initial_probes, reuse, "{case}");
        if changed_during_get {
            assert_eq!(api.probe_calls.load(Ordering::SeqCst), 2, "{case}");
            assert!(starts[0]
                .probes
                .iter()
                .any(|probe| probe.latency_ms.is_some()));
        }
        assert_eq!(
            api.candidate_calls.load(Ordering::SeqCst),
            if matches!(case, "unchanged" | "own_vpn_return") {
                1
            } else {
                2
            },
            "{case}"
        );
        if matches!(case, "rejected" | "invalid_candidate") {
            assert_eq!(starts.len(), 2);
            assert_ne!(starts[0].operation_id, starts[1].operation_id);
            assert_ne!(starts[1].probes, initial_probes);
        }
    }
}

#[tokio::test]
async fn android_handoff_drops_a_stuck_candidate_read_or_probe_even_during_warmup() {
    for case in [
        "candidates",
        "probe",
        "warmup",
        "first_usable",
        "late_unauthorized",
    ] {
        let (app, api) = application();
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (usable, availability) = tokio::sync::watch::channel(());
        let route = Arc::new(AtomicUsize::new(usize::from(case != "first_usable")));
        let current = route.clone();
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, move || {
                std::num::NonZeroU64::new(current.load(Ordering::SeqCst) as u64)
            });
        let options = android_dynamic();
        api.pause_measurements
            .store(case == "probe", Ordering::SeqCst);
        api.pause_candidates
            .store(case != "probe", Ordering::SeqCst);
        let run = async {
            let warmup = async {
                if case == "warmup" {
                    assert!(app
                        .refresh_probes(options.layer, options.egress_mode, 1_800_000_000)
                        .await
                        .is_err());
                }
            };
            let start = async {
                if case == "warmup" {
                    api.candidates_entered.notified().await;
                }
                app.start_recovery_v2(android_dynamic(), 1_800_000_001, true)
                    .await
                    .unwrap();
            };
            let change = async {
                if case == "probe" {
                    api.measurement_entered.notified().await;
                } else if case == "warmup" {
                    while api.candidate_calls.load(Ordering::SeqCst) == 0 {
                        tokio::task::yield_now().await;
                    }
                } else {
                    api.candidates_entered.notified().await;
                }
                api.pause_measurements.store(false, Ordering::SeqCst);
                api.pause_candidates.store(false, Ordering::SeqCst);
                route.store(2, Ordering::SeqCst);
                // A stale 401 can beat the network notification. It must not
                // trigger owner refresh (the fixture panics on any refresh).
                // Other cases do not release the old request at all.
                if case == "late_unauthorized" {
                    api.reject_first_candidates.store(true, Ordering::SeqCst);
                    api.candidates_release.notify_one();
                } else if case == "first_usable" {
                    usable.send_replace(());
                } else {
                    handoff.send_replace(());
                }
            };
            tokio::join!(biased; warmup, start, change);
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), run)
            .await
            .expect("old network blocked the primary Start");
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2, "{case}");
        assert_eq!(api.start_requests.lock().unwrap().len(), 1, "{case}");
        let generations = api.measured_generations.lock().unwrap();
        assert!(
            generations.last().unwrap() > generations.first().unwrap(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn android_handoff_before_candidates_resets_the_pool_for_warmup_and_start() {
    for warmup in [false, true] {
        let (app, api) = application();
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        let options = android_dynamic();
        app.bind_peer(BindPeerRequest {
            peer_id: "first".into(),
            expected_binding_id: None,
            expected_preference_revision: None,
            preferred_layer: options.layer,
            tic_connection_mode: options.tic_connection_mode,
            route_mode: options.route_mode,
            egress_mode: options.egress_mode,
        })
        .await
        .unwrap();
        app.prepare_android_start_transport(std::time::Duration::ZERO)
            .unwrap();
        let before = api.transport_generation.load(Ordering::SeqCst);
        // Even a return to the same network ID invalidates the old sockets.
        handoff.send_replace(());
        handoff.send_replace(());
        if warmup {
            app.refresh_probes(options.layer, options.egress_mode, 1_800_000_000)
                .await
                .unwrap();
        }
        app.start_recovery_v2(options, 1_800_000_001, true)
            .await
            .unwrap();
        assert_eq!(
            *api.measured_generations.lock().unwrap(),
            vec![before + 1; 3]
        );
        assert_eq!(api.transport_generation.load(Ordering::SeqCst), before + 1);
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn android_provision_overlaps_only_reads_and_rechecks_route_before_dispatch() {
    for case in ["success", "failed_provision", "handoff", "cancel"] {
        let (app, api) = application();
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        let options = android_dynamic();
        app.bind_peer(BindPeerRequest {
            peer_id: "first".into(),
            expected_binding_id: None,
            expected_preference_revision: None,
            preferred_layer: options.layer,
            tic_connection_mode: options.tic_connection_mode,
            route_mode: options.route_mode,
            egress_mode: options.egress_mode,
        })
        .await
        .unwrap();
        api.pause_measurements.store(true, Ordering::SeqCst);
        let epoch = app.begin_start_attempt();
        let before = api.owner_reads.load(Ordering::SeqCst);
        let provision = async {
            // Dropping a pending owner IPC on a failed provision closes the
            // runtime channel. The cancellable half must contain only HTTP.
            let admitted = api.owner_reads.load(Ordering::SeqCst);
            assert!(
                admitted > before,
                "owner read still pending when provision began"
            );
            api.measurement_entered.notified().await;
            assert_eq!(api.owner_reads.load(Ordering::SeqCst), admitted);
            assert!(api.start_requests.lock().unwrap().is_empty());
            api.pause_measurements.store(false, Ordering::SeqCst);
            match case {
                "failed_provision" => return Err("denied"),
                "handoff" => {
                    handoff.send_replace(());
                    handoff.send_replace(());
                }
                "cancel" => assert!(app.signal_start_cancellation()),
                _ => api.measurement_release.notify_waiters(),
            }
            Ok(())
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            app.provision_with_android_probes(&options, 1_800_000_000, epoch, provision),
        )
        .await
        .expect("blocked provision or its read survived cancellation");
        assert!(api.start_requests.lock().unwrap().is_empty());
        if case == "failed_provision" {
            assert_eq!(result, Err("denied"));
            app.finish_start_attempt();
            // The abandoned read cannot hold the probe gate across a new tap.
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                app.start_recovery_v2(options, 1_800_000_001, false),
            )
            .await
            .unwrap()
            .unwrap();
        } else {
            result.unwrap();
            let start = app
                .start_recovery_v2_with_cancellation_epoch(options, 1_800_000_001, false, epoch)
                .await;
            app.finish_start_attempt();
            if case == "cancel" {
                assert!(matches!(
                    start,
                    Err(ApplicationError::Core(CoreError::StartCancelled))
                ));
                assert!(api.start_requests.lock().unwrap().is_empty());
                continue;
            }
            start.unwrap();
        }
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
        assert_eq!(
            api.candidate_calls.load(Ordering::SeqCst),
            if case == "success" { 1 } else { 2 },
            "{case}"
        );
    }
}

#[tokio::test]
async fn android_start_checks_the_measured_route_before_the_first_post() {
    for reserve in [true, false] {
        check_android_measured_route(reserve).await;
    }
}

async fn check_android_measured_route(reserve: bool) {
    for case in [
        "link_changed",
        "link_during_measurement",
        "link_changed_twice",
        "appeared",
        "lost_again",
        "new_route",
        "return",
        "measurement",
        "measurement_return",
        "another_change",
        "link_during_retry",
        "handoff_during_retry",
        "gap_during_retry",
        "continuous_changes",
        "cancel_last_refresh",
        "cancel",
        "rejection",
    ] {
        let during_retry = matches!(
            case,
            "link_during_retry" | "handoff_during_retry" | "gap_during_retry"
        );
        let extra_read = during_retry
            || matches!(
                case,
                "another_change"
                    | "link_changed_twice"
                    | "continuous_changes"
                    | "cancel_last_refresh"
            );
        let during_measurement = matches!(
            case,
            "measurement" | "measurement_return" | "link_during_measurement"
        );
        let (app, api) = application();
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (usable, availability) = tokio::sync::watch::channel(());
        let route = Arc::new(AtomicUsize::new(usize::from(!matches!(
            case,
            "appeared" | "lost_again"
        ))));
        let active = route.clone();
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, move || {
                std::num::NonZeroU64::new(active.load(Ordering::SeqCst) as u64)
            });
        let link = Arc::new(AtomicUsize::new(11));
        let active_link = link.clone();
        let app = if case.starts_with("link_") {
            app.with_android_probe_route(move || {
                std::num::NonZeroU64::new(active_link.load(Ordering::SeqCst) as u64)
            })
        } else {
            app
        };
        api.pause_candidates.store(true, Ordering::SeqCst);
        api.pause_measurements
            .store(during_measurement, Ordering::SeqCst);
        api.down_listed.store(false, Ordering::SeqCst);
        if case == "rejection" {
            *api.next_start_error.lock().unwrap() = Some(unreachable_probes());
        }
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                app.start_recovery_v2(android_dynamic(), 1_800_000_000, reserve),
                async {
                    api.candidates_entered.notified().await;
                    if during_measurement {
                        api.candidates_release.notify_one();
                        api.measurement_entered.notified().await;
                    }
                    if case.starts_with("link_") {
                        // Android kept the same default Network and changed its LinkProperties.
                        link.store(12, Ordering::SeqCst);
                    } else {
                        route.store(2, Ordering::SeqCst);
                        // The first usable route may be visible before the notification.
                        if case != "appeared" {
                            handoff.send_replace(());
                        }
                    }
                    if case == "lost_again" {
                        // B was verified, then lost before GET returned. The current
                        // identity is unknown again but the handoff still counts.
                        route.store(0, Ordering::SeqCst);
                    }
                    if matches!(case, "return" | "measurement_return") {
                        route.store(1, Ordering::SeqCst);
                        handoff.send_replace(());
                    }
                    if during_measurement {
                        api.pause_measurements.store(false, Ordering::SeqCst);
                        api.measurement_release.notify_one();
                    } else {
                        api.candidates_release.notify_one();
                    }
                    api.candidates_entered.notified().await;
                    assert!(api.start_requests.lock().unwrap().is_empty(), "{case}");
                    if case == "cancel" {
                        assert!(app.signal_start_cancellation());
                        return;
                    }
                    if matches!(
                        case,
                        "another_change" | "continuous_changes" | "cancel_last_refresh"
                    ) {
                        route.store(3, Ordering::SeqCst);
                        handoff.send_replace(());
                    }
                    if case == "link_changed_twice" {
                        link.store(13, Ordering::SeqCst);
                    }
                    api.pause_measurements.store(during_retry, Ordering::SeqCst);
                    api.down_listed.store(true, Ordering::SeqCst);
                    api.all_probes_fail
                        .store(case == "rejection", Ordering::SeqCst);
                    api.candidates_release.notify_one();
                    if during_retry {
                        api.measurement_entered.notified().await;
                        if case == "link_during_retry" {
                            link.store(13, Ordering::SeqCst);
                        } else {
                            route.store(
                                if case == "gap_during_retry" { 0 } else { 3 },
                                Ordering::SeqCst,
                            );
                            handoff.send_replace(());
                        }
                        api.pause_measurements.store(false, Ordering::SeqCst);
                        api.measurement_release.notify_waiters();
                    }
                    if case == "gap_during_retry" {
                        // Losing cellular may precede the usable Wi-Fi callback.
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
                        assert!(api.start_requests.lock().unwrap().is_empty());
                        route.store(3, Ordering::SeqCst);
                        usable.send_replace(());
                    }
                    if extra_read {
                        api.candidates_entered.notified().await;
                        assert!(api.start_requests.lock().unwrap().is_empty());
                        if case == "cancel_last_refresh" {
                            assert!(app.signal_start_cancellation());
                            return;
                        }
                        if case == "continuous_changes" {
                            handoff.send_replace(());
                        }
                        api.candidates_release.notify_one();
                    }
                    if case == "rejection" {
                        api.candidates_entered.notified().await;
                        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
                        api.all_probes_fail.store(false, Ordering::SeqCst);
                        api.candidates_release.notify_one();
                    }
                },
            )
        })
        .await
        .expect("handoffs must not leave the first Start waiting");
        let sent = api.start_requests.lock().unwrap();
        assert_eq!(
            api.candidate_calls.load(Ordering::SeqCst),
            2 + usize::from(case == "rejection" || extra_read)
        );
        if matches!(
            case,
            "cancel" | "cancel_last_refresh" | "continuous_changes"
        ) {
            assert!(sent.is_empty());
            if case != "continuous_changes" {
                assert!(matches!(
                    result,
                    Err(ApplicationError::Core(CoreError::StartCancelled))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ApplicationError::Core(CoreError::Api(
                        CoreApiError::Retryable
                    )))
                ));
            }
        } else {
            result.unwrap();
            assert_eq!(sent.len(), 1 + usize::from(case == "rejection"));
            assert!(sent
                .iter()
                .all(|request| request.reserve_enabled == Some(reserve)));
            assert_eq!(
                sent[0].probes.len(),
                2,
                "the initial measurement had one target"
            );
            if case == "rejection" {
                assert_ne!(sent[0].operation_id, sent[1].operation_id);
            }
        }
    }
}

#[tokio::test]
async fn failed_candidate_refresh_cannot_restore_an_old_android_route() {
    let (app, api) = application();
    let (handoff, changes) = tokio::sync::watch::channel(());
    let (_usable, availability) = tokio::sync::watch::channel(());
    let app = app
        .with_start_network_changes(changes)
        .with_android_start_route(availability, || std::num::NonZeroU64::new(1))
        .with_android_probe_route(|| std::num::NonZeroU64::new(11));
    let options = android_dynamic();
    app.bind_peer(BindPeerRequest {
        peer_id: "first".into(),
        expected_binding_id: None,
        expected_preference_revision: None,
        preferred_layer: options.layer,
        tic_connection_mode: options.tic_connection_mode,
        route_mode: options.route_mode,
        egress_mode: options.egress_mode,
    })
    .await
    .unwrap();
    let first = app
        .refresh_probes(options.layer, options.egress_mode, 1_800_000_000)
        .await
        .unwrap();
    assert!(first.probes.iter().any(|probe| probe.latency_ms.is_some()));
    handoff.send_replace(());
    api.candidate_failure.store(true, Ordering::SeqCst);
    app.start(options, 1_800_000_010).await.unwrap();
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    assert!(api.start_requests.lock().unwrap()[0].probes.is_empty());
}

#[tokio::test]
async fn android_start_recovers_a_failed_candidate_get_only_when_selection_requires_probes() {
    for requires_probes in [false, true] {
        let (app, api) = application();
        let (_handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        api.fail_first_candidates.store(true, Ordering::SeqCst);
        if requires_probes {
            *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
                code: "invalid_probe_results".into(),
                message: "Повторите проверку доступных серверов.".into(),
                retry_after_seconds: None,
            });
        }
        app.start_recovery_v2(android_dynamic(), 1_800_000_000, true)
            .await
            .unwrap();
        let sent = api.start_requests.lock().unwrap();
        let expected = 1 + usize::from(requires_probes);
        assert_eq!(sent.len(), expected);
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), expected);
        assert!(sent[0].require_measured_selection && sent[0].probes.is_empty());
        if requires_probes {
            assert_ne!(sent[0].operation_id, sent[1].operation_id);
            assert!(sent[1]
                .probes
                .iter()
                .any(|probe| probe.latency_ms.is_some()));
        }
    }
}

#[tokio::test]
async fn android_start_remeasures_when_the_panel_rejects_probes_on_the_same_route() {
    for code in [
        "candidate_expired",
        "stale_probe_result",
        "candidate_unavailable",
    ] {
        let (app, api) = application();
        let (_handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let app = app
            .with_start_network_changes(changes)
            .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
            code: code.into(),
            message: "expired".into(),
            retry_after_seconds: None,
        });
        app.start_recovery_v2(android_dynamic(), 1_800_000_000, true)
            .await
            .unwrap();
        let sent = api.start_requests.lock().unwrap();
        assert_eq!(sent.len(), 2, "{code}");
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2, "{code}");
        assert_eq!(api.probe_calls.load(Ordering::SeqCst), 4, "{code}");
        assert_ne!(sent[0].operation_id, sent[1].operation_id);
    }
}

#[tokio::test]
async fn android_reserve_unknown_route_keeps_the_first_start_and_remeasures_after_rejection() {
    let (application, api) = application();
    let (handoff, changes) = tokio::sync::watch::channel(());
    let app = application.with_start_network_changes(changes);
    api.pause_candidates.store(true, Ordering::SeqCst);
    api.all_probes_fail.store(true, Ordering::SeqCst);
    *api.next_start_error.lock().unwrap() = Some(unreachable_probes());
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(
            app.start_recovery_v2(android_dynamic(), 1_800_000_000, true),
            async {
                api.candidates_entered.notified().await;
                handoff.send_replace(());
                api.candidates_release.notify_one();
                api.candidates_entered.notified().await;
                assert_eq!(api.start_requests.lock().unwrap().len(), 1);
                api.all_probes_fail.store(false, Ordering::SeqCst);
                api.candidates_release.notify_one();
            }
        )
        .0
    })
    .await
    .expect("fresh measurements must follow the rejection");
    result.unwrap();
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0]
        .probes
        .iter()
        .all(|probe| probe.latency_ms.is_none()));
    assert!(requests[1]
        .probes
        .iter()
        .any(|probe| probe.latency_ms.is_some()));
    assert_ne!(requests[0].operation_id, requests[1].operation_id);
    assert_eq!(
        requests[0].request_fingerprint,
        requests[1].request_fingerprint
    );
    assert_eq!(requests[1].reserve_enabled, Some(true));
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn android_reserve_rejected_cache_cannot_be_reused_if_new_candidates_or_probes_fail() {
    for candidate_failure in [true, false] {
        let (app, api) = application();
        let options = android_dynamic();
        app.refresh_probes(options.layer, options.egress_mode, 1_800_000_000)
            .await
            .unwrap();
        api.candidate_failure
            .store(candidate_failure, Ordering::SeqCst);
        api.all_probes_fail.store(true, Ordering::SeqCst);
        *api.next_start_error.lock().unwrap() = Some(unreachable_probes());
        let result = app
            .start_recovery_v2(options.clone(), 1_800_000_001, true)
            .await;
        assert!(result.is_err());
        assert!(!result
            .unwrap_err()
            .to_string()
            .contains("Повторяем подключение"));
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);

        api.candidate_failure.store(false, Ordering::SeqCst);
        api.all_probes_fail.store(false, Ordering::SeqCst);
        app.start_recovery_v2(options, 1_800_000_002, true)
            .await
            .unwrap();
        let requests = api.start_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0].operation_id, requests[1].operation_id);
        assert_ne!(requests[0].probes, requests[1].probes);
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn android_stop_interrupts_initial_or_repeated_measurements_without_another_start() {
    for retry in [false, true] {
        let (app, api) = application();
        let options = android_dynamic();
        if retry {
            app.refresh_probes(options.layer, options.egress_mode, 1_800_000_000)
                .await
                .unwrap();
            *api.next_start_error.lock().unwrap() = Some(unreachable_probes());
        }
        api.pause_measurements.store(true, Ordering::SeqCst);
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(app.start_recovery_v2(options, 1_800_000_001, true), async {
                api.measurement_entered.notified().await;
                assert!(app.signal_start_cancellation());
            })
        })
        .await
        .expect("Stop must not wait for a stalled HTTP probe");
        assert!(matches!(
            result,
            Err(ApplicationError::Core(CoreError::StartCancelled))
        ));
        assert_eq!(api.start_requests.lock().unwrap().len(), usize::from(retry));
    }
}

#[tokio::test]
async fn expired_candidate_tokens_are_refreshed_before_connection() {
    let (application, api) = application();
    application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();

    application
        .start(
            ConnectOptions {
                layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
                probes: Vec::new(),
                allow_alternate: true,
            },
            1_893_456_001,
        )
        .await
        .unwrap();

    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn desktop_same_before_and_after_snapshot_rejects_probes_from_another_source() {
    let (app, api) = application();
    app.bootstrap(1_800_000_000).await.unwrap();
    api.altered_probe_source.store(true, Ordering::SeqCst);
    let _ = app
        .connection_intent_attempt(ConnectOptions::unix_desktop_default(), 1_800_000_001)
        .await;
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    assert_eq!(api.start_requests.lock().unwrap().len(), 1);
    assert!(!api.start_requests.lock().unwrap()[0].probes.is_empty());
}

#[tokio::test]
async fn desktop_handoff_during_measurement_refreshes_before_the_first_post() {
    // Missing route metadata disables caching. Only a confirmed change
    // consumes the one remeasurement before dispatch.
    for (after, expected) in [(0, 1), (2, 2)] {
        let (app, api) = application();
        app.bootstrap(1_800_000_000).await.unwrap();
        api.pause_measurements.store(true, Ordering::SeqCst);
        let attempt =
            app.connection_intent_attempt(ConnectOptions::unix_desktop_default(), 1_800_000_001);
        let (_, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(attempt, async {
                api.measurement_entered.notified().await;
                api.desktop_network.store(after, Ordering::SeqCst);
                api.pause_measurements.store(false, Ordering::SeqCst);
                api.measurement_release.notify_waiters();
            })
        })
        .await
        .unwrap();
        assert_eq!(api.candidate_calls.load(Ordering::SeqCst), expected);
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
        assert!(!api.start_requests.lock().unwrap()[0].probes.is_empty());
    }
}

#[tokio::test]
async fn desktop_initial_intent_releases_probe_gate_for_stop_before_panel_start() {
    let (app, api) = application();
    api.pause_measurements.store(true, Ordering::SeqCst);
    let mut start = Box::pin(
        app.connection_intent_attempt(ConnectOptions::unix_desktop_default(), 1_800_000_000),
    );
    tokio::select! {
        _ = api.measurement_entered.notified() => {}
        result = &mut start => panic!("expected active probes, got {result:?}"),
    }
    let (result, _) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        tokio::join!(start, app.stop())
    })
    .await
    .expect("Stop waited for uncancelled probes");
    assert!(matches!(
        result,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert!(api.start_requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn desktop_stop_cancels_the_late_remeasurement_and_releases_start_gates() {
    let (app, api) = application();
    let now = 1_800_000_000;
    app.bootstrap(now).await.unwrap();
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now)
        .await
        .unwrap();
    api.change_on_service_check.store(true, Ordering::SeqCst);
    api.pause_measurements.store(true, Ordering::SeqCst);
    let mut start = Box::pin(app.desktop_connection_intent_attempt_guarded(
        ConnectOptions::unix_desktop_default(),
        now + 1,
        true,
        || true,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::select! {
            _ = api.measurement_entered.notified() => {}
            result = &mut start => panic!("late probe missing: {result:?}"),
        }
        let (result, _) = tokio::join!(start, app.stop());
        assert!(matches!(
            result,
            Err(ApplicationError::Core(CoreError::StartCancelled))
        ));
        assert!(api.start_requests.lock().unwrap().is_empty());
        api.pause_measurements.store(false, Ordering::SeqCst);
        app.connection_intent_attempt(ConnectOptions::unix_desktop_default(), now + 2)
            .await
            .unwrap();
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
    })
    .await
    .expect("late refresh blocked Stop or the next Start");
}

#[tokio::test]
async fn desktop_handoff_during_a_probe_keeps_the_retry_guard_through_preflight() {
    let (app, api) = application();
    let now = 1_800_000_000;
    app.bootstrap(now).await.unwrap();
    api.pause_measurements.store(true, Ordering::SeqCst);
    api.change_on_service_check.store(true, Ordering::SeqCst);
    *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let start = app.desktop_connection_intent_attempt_guarded(
        ConnectOptions::unix_desktop_default(),
        now,
        true,
        || true,
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(start, async {
            api.measurement_entered.notified().await;
            api.desktop_network.store(2, Ordering::SeqCst);
            api.pause_measurements.store(false, Ordering::SeqCst);
            api.measurement_release.notify_waiters();
        });
        assert!(result.is_err());
    })
    .await
    .unwrap();
    assert_eq!(api.desktop_network.load(Ordering::SeqCst), 3);
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
    assert_eq!(api.start_requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn desktop_handoff_during_service_preflight_refreshes_only_before_first_dispatch() {
    let (app, api) = application();
    let now = 1_800_000_000;
    app.bootstrap(now).await.unwrap();
    let old = app
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, now)
        .await
        .unwrap();
    api.change_on_service_check.store(true, Ordering::SeqCst);
    *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let attempt = |at| {
        app.desktop_connection_intent_attempt_guarded(
            ConnectOptions::unix_desktop_default(),
            at,
            true,
            || true,
        )
    };
    assert!(attempt(now + 1).await.is_err());
    assert_eq!(api.desktop_network.load(Ordering::SeqCst), 2);
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    let sent = api.start_requests.lock().unwrap()[0].clone();
    assert_ne!(sent.probes[0].measured_at, old.probes[0].measured_at);
    api.desktop_network.store(3, Ordering::SeqCst);
    *api.next_start_error.lock().unwrap() = Some(CoreApiError::Retryable);
    assert!(attempt(now + 2).await.is_err());
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].operation_id, sent.operation_id);
    assert_eq!(requests[1].probes, sent.probes);
}

#[tokio::test]
async fn desktop_quick_start_rechecks_the_route_without_a_preference_revision() {
    for (network, expected) in [(1, 1), (2, 2), (0, 2)] {
        let (app, api) = application();
        let now = 1_800_000_000;
        api.binding_revision.store(0, Ordering::SeqCst);
        assert!(app
            .bootstrap(now)
            .await
            .unwrap()
            .binding
            .unwrap()
            .preference_revision
            .is_none());
        app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now)
            .await
            .unwrap();
        api.desktop_network.store(network, Ordering::SeqCst);
        app.bootstrap_guarded(now + 1, &|| true).await.unwrap();
        let _ = app
            .connection_intent_attempt(ConnectOptions::unix_desktop_default(), now + 2)
            .await;
        assert_eq!(
            api.candidate_calls.load(Ordering::SeqCst),
            expected,
            "network {network}"
        );
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
        assert!(!api.start_requests.lock().unwrap()[0].probes.is_empty());
    }
}

#[tokio::test]
async fn desktop_rebind_keeps_the_new_scope_and_checks_its_network() {
    let (app, api) = application();
    let now = 1_800_000_000;
    let old = app.bootstrap(now).await.unwrap().binding.unwrap();
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now)
        .await
        .unwrap();
    api.binding_revision.store(2, Ordering::SeqCst);
    let mut request = BindPeerRequest {
        peer_id: "another".into(),
        expected_binding_id: Some(old.id),
        expected_preference_revision: old.preference_revision,
        preferred_layer: Layer::Stray,
        tic_connection_mode: old.tic_connection_mode,
        route_mode: old.route_mode,
        egress_mode: EgressMode::Ipv4,
    };
    let fresh = app
        .bind_peer(request.clone())
        .await
        .unwrap()
        .binding
        .unwrap();
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now + 1)
        .await
        .unwrap();
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    request.expected_binding_id = Some(fresh.id.clone());
    request.expected_preference_revision = fresh.preference_revision;
    app.ensure_desktop_start_binding(request, Some(&fresh), &|| true)
        .await
        .unwrap();
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now + 2)
        .await
        .unwrap();
    assert_eq!(api.bind_requests.lock().unwrap().len(), 1);
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);
    api.desktop_network.store(2, Ordering::SeqCst);
    app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now + 3)
        .await
        .unwrap();
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn android_preflight_avoids_only_the_unchanged_preference_write() {
    let (app, api) = application();
    let now = 1_800_000_000;
    let epoch = app.begin_start_attempt();
    let fresh = app
        .bootstrap_for_android_start(now, epoch)
        .await
        .unwrap()
        .binding
        .unwrap();
    let request = BindPeerRequest {
        peer_id: fresh.peer_id.clone(),
        expected_binding_id: Some(fresh.id.clone()),
        expected_preference_revision: None,
        preferred_layer: fresh.preferred_layer,
        tic_connection_mode: fresh.tic_connection_mode,
        route_mode: fresh.route_mode,
        egress_mode: fresh.egress_mode,
    };
    assert!(app
        .start_binding_is_current(&request, Some(&fresh))
        .unwrap());
    assert!(!app.start_binding_is_current(&request, None).unwrap());
    for change in 0..5 {
        let mut other = request.clone();
        match change {
            0 => other.expected_binding_id = None,
            1 => other.peer_id.push('2'),
            2 => other.preferred_layer = Layer::Tic,
            3 => other.egress_mode = EgressMode::PreferIpv6,
            _ => other.expected_preference_revision = std::num::NonZeroU64::new(4),
        }
        assert!(
            !app.start_binding_is_current(&other, Some(&fresh)).unwrap(),
            "{change}"
        );
    }
    api.binding_revision.store(2, Ordering::SeqCst);
    let next = app
        .bootstrap_for_android_start(now + 1, epoch)
        .await
        .unwrap();
    assert!(!app
        .start_binding_is_current(&request, Some(&fresh))
        .unwrap());
    assert!(app
        .start_binding_is_current(&request, next.binding.as_ref())
        .unwrap());
    api.binding_revision.store(0, Ordering::SeqCst);
    let legacy = app
        .bootstrap_for_android_start(now + 2, epoch)
        .await
        .unwrap();
    assert!(!app
        .start_binding_is_current(&request, legacy.binding.as_ref())
        .unwrap());
    app.finish_start_attempt();
}

#[tokio::test]
async fn desktop_preflight_skips_only_a_fresh_unchanged_binding_and_reuses_its_probes() {
    for case in [
        "network_changed",
        "network_unknown",
        "unchanged",
        "changed",
        "different_id",
        "stale",
        "legacy",
        "interrupted",
        "expired",
    ] {
        let (app, api) = application();
        let now = 1_800_000_000;
        app.bootstrap(now).await.unwrap();
        app.refresh_probes(Layer::Stray, EgressMode::Ipv4, now)
            .await
            .unwrap();
        if case == "legacy" {
            api.binding_revision.store(0, Ordering::SeqCst);
        }
        let fresh = app
            .bootstrap_guarded(now + 1, &|| true)
            .await
            .unwrap()
            .binding
            .unwrap();
        let mut request = BindPeerRequest {
            peer_id: fresh.peer_id.clone(),
            expected_binding_id: Some(fresh.id.clone()),
            expected_preference_revision: None,
            preferred_layer: fresh.preferred_layer,
            tic_connection_mode: fresh.tic_connection_mode,
            route_mode: fresh.route_mode,
            egress_mode: fresh.egress_mode,
        };
        match case {
            "network_changed" => api.desktop_network.store(2, Ordering::SeqCst),
            "network_unknown" => api.desktop_network.store(0, Ordering::SeqCst),
            "changed" => request.preferred_layer = Layer::Tic,
            "different_id" => request.expected_binding_id = Some("old".into()),
            "stale" => request.expected_preference_revision = std::num::NonZeroU64::new(4),
            "interrupted" => {
                api.binding_revision.store(2, Ordering::SeqCst);
                app.bootstrap(now + 2).await.unwrap();
            }
            _ => {}
        }
        app.ensure_desktop_start_binding(request, Some(&fresh), &|| true)
            .await
            .unwrap();
        assert_eq!(
            api.bind_requests.lock().unwrap().len(),
            usize::from(!matches!(
                case,
                "unchanged" | "expired" | "network_changed" | "network_unknown"
            )),
            "{case}"
        );
        let at = if case == "expired" {
            now + 301
        } else {
            now + 3
        };
        app.refresh_probes(Layer::Stray, EgressMode::Ipv4, at)
            .await
            .unwrap();
        assert_eq!(
            api.candidate_calls.load(Ordering::SeqCst),
            if case == "unchanged" { 1 } else { 2 },
            "{case}"
        );
    }
}

#[tokio::test]
async fn connection_uses_native_probe_cache_instead_of_webview_values() {
    let (application, api) = application();
    application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();

    application
        .start(
            ConnectOptions {
                layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
                probes: vec![ProbeResult {
                    candidate_id: "injected-from-webview".to_string(),
                    latency_ms: Some(0.1),
                    failure_code: None,
                    measured_at: "2026-01-01T00:00:00Z".to_string(),
                }],
                allow_alternate: true,
            },
            1_800_000_010,
        )
        .await
        .unwrap();

    let request = api.start_request.lock().unwrap().clone().unwrap();
    assert_eq!(request.probes.len(), 2);
    assert!(request
        .probes
        .iter()
        .any(|probe| probe.candidate_id == "candidate-fast" && probe.latency_ms == Some(24.5)));
    assert!(request.probes.iter().any(|probe| {
        probe.candidate_id == "candidate-down"
            && probe.failure_code == Some(nelomai_contracts::ProbeFailureCode::Unknown)
    }));
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn base_session_replays_the_exact_start_after_uncertain_issuance() {
    let (application, api) = application();
    let options = ConnectOptions::unix_desktop_default();
    *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: "connection_retryable".into(),
        message: "pending issuance".into(),
        retry_after_seconds: Some(2),
    });
    assert!(application
        .connection_intent_attempt(options.clone(), 1_800_000_000)
        .await
        .is_err());
    let first = api.start_request.lock().unwrap().take().unwrap();
    assert_eq!(first.reserve_enabled, Some(false));
    api.candidate_failure.store(true, Ordering::SeqCst);
    application
        .connection_intent_attempt(options, 1_800_000_002)
        .await
        .unwrap();
    assert_eq!(api.start_request.lock().unwrap().take(), Some(first));
}

#[cfg(not(target_os = "android"))]
fn rejected_measurements(
    legacy: bool,
) -> (
    ClientApplication<ProbeApi, support::LegacyRuntime<MemoryStore>, StoppedTunnel, NoopLogger>,
    Arc<ProbeApi>,
) {
    // Resume a V1 journal from before the update. A new V2 operation can
    // remeasure only on explicit probe rejection, not uncertain issuance.
    let pending = legacy.then(|| nelomai_client_storage::StoredPendingStart {
        operation_id: "30000000-0000-4000-8000-000000000009".into(),
        issued_lease_id: None,
        native_start_attempted: Some(false),
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: true,
        probes: vec![ProbeResult {
            candidate_id: "candidate-fast".into(),
            latency_ms: Some(24.5),
            failure_code: None,
            measured_at: "2027-01-15T08:00:00Z".into(),
        }],
        refresh_probes_on_retry: false,
        recovery_contract_version: Some(1),
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: Some(
            "b359819586b12285e3c8636ac51d823ade7f87a084f4097bf3f3735bae8c3c39".into(),
        ),
        cancel_operation_id: None,
    });
    let (application, api) =
        application_with_pending(Arc::new(nelomai_client_core::AllowRuntimeStart), pending);
    *api.next_start_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: if legacy {
            "connection_retryable"
        } else {
            "stale_probe_result"
        }
        .into(),
        message: "recheck measurements".into(),
        retry_after_seconds: Some(2),
    });
    (application, api)
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn cleanup_retry_bypasses_the_probe_cache_and_waits_for_new_probes() {
    assert_refreshes_rejected_measurements(true).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn base_session_retry_bypasses_cache_after_definitive_probe_rejection() {
    assert_refreshes_rejected_measurements(false).await;
}

#[cfg(not(target_os = "android"))]
async fn assert_refreshes_rejected_measurements(legacy: bool) {
    let (application, api) = rejected_measurements(legacy);
    let options = ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    };
    api.down_listed.store(false, Ordering::SeqCst);
    assert!(application
        .connection_intent_attempt(options.clone(), 1_800_000_000)
        .await
        .is_err());
    let first = api.start_request.lock().unwrap().clone().unwrap();
    assert_eq!(
        first.recovery_contract_version,
        Some(if legacy { 1 } else { 2 })
    );
    assert_eq!(first.probes.len(), 1);

    api.down_listed.store(true, Ordering::SeqCst);
    api.down_recovered.store(true, Ordering::SeqCst);
    api.candidate_failure.store(true, Ordering::SeqCst);
    assert!(application
        .connection_intent_attempt(options.clone(), 1_800_000_002)
        .await
        .is_err());
    assert_eq!(*api.start_request.lock().unwrap(), Some(first.clone()));
    api.candidate_failure.store(false, Ordering::SeqCst);
    application
        .connection_intent_attempt(options, 1_800_000_004)
        .await
        .unwrap();
    let retried = api.start_request.lock().unwrap().clone().unwrap();
    assert_eq!(retried.operation_id, first.operation_id);
    assert_eq!(retried.probes.len(), 2);
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 3);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn stop_cancels_pending_candidate_fetch_before_retrying_start() {
    assert_stop_cancels_probe_refresh(ProbeRefreshPause::CandidateRequest).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn stop_cancels_pending_measurements_before_retrying_start() {
    assert_stop_cancels_probe_refresh(ProbeRefreshPause::Measurement).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn stop_cancels_probe_refresh_queued_behind_background_request() {
    assert_stop_cancels_probe_refresh(ProbeRefreshPause::BackgroundRequest).await;
}

#[cfg(not(target_os = "android"))]
#[derive(Clone, Copy)]
enum ProbeRefreshPause {
    CandidateRequest,
    Measurement,
    BackgroundRequest,
}

#[cfg(not(target_os = "android"))]
async fn assert_stop_cancels_probe_refresh(pause: ProbeRefreshPause) {
    for legacy in [true, false] {
        assert_cancelled_probe_retry(pause, legacy).await;
    }
}

#[cfg(not(target_os = "android"))]
async fn assert_cancelled_probe_retry(pause: ProbeRefreshPause, legacy: bool) {
    let (application, api) = rejected_measurements(legacy);
    let options = ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    };
    assert!(application
        .connection_intent_attempt(options.clone(), 1_800_000_000)
        .await
        .is_err());
    let first = api.start_request.lock().unwrap().clone().unwrap();
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 1);

    let measuring = matches!(pause, ProbeRefreshPause::Measurement);
    api.pause_candidates.store(!measuring, Ordering::SeqCst);
    api.pause_measurements.store(measuring, Ordering::SeqCst);
    let deadline = std::time::Duration::from_secs(2);
    let mut background = matches!(pause, ProbeRefreshPause::BackgroundRequest)
        .then(|| Box::pin(application.refresh_probes(Layer::Tic, EgressMode::Ipv4, 1_800_000_002)));
    if let Some(background) = background.as_mut() {
        tokio::select! {
            ready = tokio::time::timeout(deadline, api.candidates_entered.notified()) => ready.unwrap(),
            result = background => panic!("background request did not take the probe lock: {result:?}"),
        }
    }
    let mut retry = Box::pin(application.connection_intent_attempt(options, 1_800_000_002));
    if background.is_some() {
        let queued = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(retry.as_mut(), cx).is_pending())
        })
        .await;
        assert!(queued);
    } else {
        let waiting = if measuring {
            &api.measurement_entered
        } else {
            &api.candidates_entered
        };
        tokio::select! {
            ready = tokio::time::timeout(deadline, waiting.notified()) => ready.unwrap(),
            result = &mut retry => panic!("probe refresh did not wait: {result:?}"),
        }
    }
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 2);

    let (retried, stopped) =
        tokio::time::timeout(deadline, async { tokio::join!(retry, application.stop()) })
            .await
            .expect("Stop must cancel the probe refresh while its request is pending");
    assert!(matches!(
        retried,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert!(matches!(
        stopped,
        Err(ApplicationError::Core(
            CoreError::SavedConnectionUnavailable
        ))
    ));
    assert_eq!(*api.start_request.lock().unwrap(), Some(first));
    if let Some(background) = background {
        api.candidates_release.notify_one();
        background.await.unwrap();
    }
}

#[tokio::test]
async fn personal_tic_connection_skips_server_candidates() {
    let (application, api) = application();

    application
        .start(
            ConnectOptions {
                layer: Layer::Tic,
                tic_connection_mode: TicConnectionMode::Personal,
                route_mode: RouteMode::ViaTak,
                egress_mode: EgressMode::Ipv4,
                probes: Vec::new(),
                allow_alternate: true,
            },
            1_800_000_000,
        )
        .await
        .unwrap();

    let request = api.start_request.lock().unwrap().clone().unwrap();
    assert!(request.probes.is_empty());
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn quick_connection_sends_no_probes_and_does_not_measure_candidates() {
    let (application, api) = application();

    application
        .start_without_probe_refresh(
            ConnectOptions {
                layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
                probes: vec![ProbeResult {
                    candidate_id: "must-be-discarded".to_string(),
                    latency_ms: Some(1.0),
                    failure_code: None,
                    measured_at: "2026-01-01T00:00:00Z".to_string(),
                }],
                allow_alternate: true,
            },
            1_800_000_000,
        )
        .await
        .unwrap();

    let request = api.start_request.lock().unwrap().clone().unwrap();
    assert!(request.probes.is_empty());
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.probe_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn probe_tokens_are_not_reused_after_logout() {
    let (application, _) = application();
    application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_000)
        .await
        .unwrap();

    application.logout().await.unwrap();
    let error = application
        .refresh_probes(Layer::Stray, EgressMode::Ipv4, 1_800_000_010)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ApplicationError::Core(CoreError::SignedOut)
    ));
}

fn application() -> (
    ClientApplication<ProbeApi, support::LegacyRuntime<MemoryStore>, StoppedTunnel, NoopLogger>,
    Arc<ProbeApi>,
) {
    application_with_preflight(Arc::new(nelomai_client_core::AllowRuntimeStart))
}

fn application_with_preflight(
    preflight: Arc<dyn RuntimeStartPreflight>,
) -> (
    ClientApplication<ProbeApi, support::LegacyRuntime<MemoryStore>, StoppedTunnel, NoopLogger>,
    Arc<ProbeApi>,
) {
    application_with_pending(preflight, None)
}

fn application_with_pending(
    preflight: Arc<dyn RuntimeStartPreflight>,
    pending: Option<nelomai_client_storage::StoredPendingStart>,
) -> (
    ClientApplication<ProbeApi, support::LegacyRuntime<MemoryStore>, StoppedTunnel, NoopLogger>,
    Arc<ProbeApi>,
) {
    let store = Arc::new(MemoryStore::default());
    let api = Arc::new(ProbeApi {
        owner_reads: store.1.clone(),
        desktop_network: Arc::new(AtomicUsize::new(1)),
        change_on_service_check: Arc::new(AtomicBool::new(false)),
        altered_probe_source: AtomicBool::new(false),
        bind_requests: Mutex::new(Vec::new()),
        binding_revision: AtomicUsize::new(1),
        standby_batches: AtomicUsize::new(0),
        candidate_calls: AtomicUsize::new(0),
        transport_generation: AtomicUsize::new(0),
        measured_generations: Mutex::new(Vec::new()),
        probe_calls: AtomicUsize::new(0),
        all_probes_fail: AtomicBool::new(false),
        forced_failure: Mutex::new(None),
        down_recovered: AtomicBool::new(false),
        down_listed: AtomicBool::new(true),
        start_request: Mutex::new(None),
        start_requests: Mutex::new(Vec::new()),
        next_start_error: Mutex::new(None),
        retired_operation: Mutex::new(None),
        reconciled: Mutex::new(Vec::new()),
        candidate_modes: Mutex::new(Vec::new()),
        candidate_failure: AtomicBool::new(false),
        fail_first_candidates: AtomicBool::new(false),
        reject_first_candidates: AtomicBool::new(false),
        acquire_requests: Mutex::new(Vec::new()),
        acquire_error: Mutex::new(CoreApiError::Retryable),
        pause_acquire: AtomicBool::new(false),
        acquire_entered: tokio::sync::Notify::new(),
        acquire_release: tokio::sync::Notify::new(),
        pause_candidates: AtomicBool::new(false),
        candidates_entered: tokio::sync::Notify::new(),
        candidates_release: tokio::sync::Notify::new(),
        pause_measurements: AtomicBool::new(false),
        measurement_entered: tokio::sync::Notify::new(),
        measurement_release: tokio::sync::Notify::new(),
    });
    let mut auth = StoredAuth::new_install();
    auth.pending_start = pending;
    auth.access_token = Some("access-token".to_string());
    auth.refresh_token = Some("refresh-token".to_string());
    auth.compatibility = Some(StoredCompatibility {
        update_required: false,
        observed_at_unix: 1_800_000_000,
    });
    *store.0.lock().unwrap() = Some(auth);
    let local = CoreLocalStop::new(Arc::new(StoppedTunnel(
        api.desktop_network.clone(),
        api.change_on_service_check.clone(),
    )));
    let auth = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let application = ClientApplication::with_split_tunnel_store_and_preflight(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store)),
        Arc::new(MemorySplitTunnelStore::default()),
        auth,
        local,
        Arc::new(NoopLogger),
        preflight,
    );
    (application, api)
}

struct RejectStart {
    preflight_calls: AtomicUsize,
    reject_in_preflight: bool,
}

#[derive(Default)]
struct PausedPreflight {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait]
impl RuntimeStartPreflight for PausedPreflight {
    async fn before_tunnel_start(&self) -> Result<(), CoreError> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok(())
    }
    fn check_start_barrier(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

#[tokio::test]
async fn recovery_v2_keeps_user_cancellation_across_preflight() {
    let preflight = Arc::new(PausedPreflight::default());
    let (application, api) = application_with_preflight(preflight.clone());
    let application = Arc::new(application);
    let task_application = application.clone();
    let start = tokio::spawn(async move {
        task_application
            .start_recovery_v2(
                ConnectOptions {
                    layer: Layer::Stray,
                    tic_connection_mode: TicConnectionMode::Dynamic,
                    route_mode: RouteMode::Standalone,
                    egress_mode: EgressMode::Ipv4,
                    probes: Vec::new(),
                    allow_alternate: true,
                },
                1_800_000_000,
                true,
            )
            .await
    });
    preflight.entered.notified().await;
    assert!(application.signal_start_cancellation());
    preflight.release.notify_one();
    assert!(matches!(
        start.await.unwrap(),
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 0);
    assert!(api.start_request.lock().unwrap().is_none());
}

#[async_trait]
impl RuntimeStartPreflight for RejectStart {
    async fn before_tunnel_start(&self) -> Result<(), CoreError> {
        self.preflight_calls.fetch_add(1, Ordering::SeqCst);
        if self.reject_in_preflight {
            Err(CoreError::AuthRecoveryRequired)
        } else {
            Ok(())
        }
    }
    fn check_start_barrier(&self) -> Result<(), CoreError> {
        Err(CoreError::AuthRecoveryRequired)
    }
}

#[tokio::test]
async fn every_application_start_path_runs_transition_preflight_before_network_or_tunnel_work() {
    for reject_in_preflight in [true, false] {
        assert_all_start_paths_reject(Arc::new(RejectStart {
            preflight_calls: AtomicUsize::new(0),
            reject_in_preflight,
        }))
        .await;
    }
}

async fn assert_all_start_paths_reject(preflight: Arc<RejectStart>) {
    let (application, api) = application_with_preflight(preflight.clone());
    let options = ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    };
    assert!(matches!(
        application.start(options.clone(), 1_800_000_000).await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    assert!(matches!(
        application
            .start_recovery_v2(options.clone(), 1_800_000_000, true)
            .await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    assert!(matches!(
        application
            .start_without_probe_refresh(options.clone(), 1_800_000_000)
            .await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    #[cfg(not(target_os = "android"))]
    assert!(matches!(
        application
            .connection_intent_attempt(options.clone(), 1_800_000_000)
            .await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    #[cfg(not(target_os = "android"))]
    assert!(matches!(
        application
            .replace_stalled_connection(options, 1_800_000_000)
            .await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    assert!(matches!(
        application.start_saved_stray_offline(1_800_000_000).await,
        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
    ));
    #[cfg(not(target_os = "android"))]
    assert_eq!(preflight.preflight_calls.load(Ordering::SeqCst), 6);
    assert!(api.start_request.lock().unwrap().is_none());
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 0);
}

fn candidate(id: &str, layer: Layer, probe_url: &str) -> ServerCandidate {
    ServerCandidate {
        candidate_id: id.to_string(),
        layer,
        region_label: "Тест".to_string(),
        probe_url: probe_url.to_string(),
        expires_at: "2030-01-01T00:00:00Z".to_string(),
    }
}

#[async_trait]
impl support::TestAuthApi for ProbeApi {
    async fn refresh(&self, refresh_token: &str) -> Result<TokenResponse, CoreApiError> {
        use nelomai_client_api::AuthDevice;
        use nelomai_contracts::{Access, AccessState, Platform};
        assert_eq!(refresh_token, "refresh-token");
        assert_eq!(
            *self.acquire_error.lock().unwrap(),
            CoreApiError::Unauthorized
        );
        Ok(TokenResponse {
            api_version: ApiVersion::V1,
            request_id: "req-auth".to_string(),
            token_type: "bearer".to_string(),
            access_token: "fresh-access".into(),
            access_expires_in: 900,
            refresh_token: "fresh-refresh".into(),
            refresh_expires_in: 7_776_000,
            access: Access {
                state: AccessState::Active,
                can_login: true,
                can_connect: true,
                expires_at: None,
            },
            device: AuthDevice {
                id: "device-1".to_string(),
                name: "Mac".to_string(),
                platform: Platform::Macos,
                container_version: None,
                runtime_version: None,
                runtime_contract_version: None,
                runtime_slot: None,
                session_generation: None,
            },
        })
    }

    async fn login(&self, _request: &LoginRequest) -> Result<TokenResponse, CoreApiError> {
        unreachable!("login is not used by this test")
    }

    async fn logout(&self, _access_token: &str) -> Result<(), CoreApiError> {
        Ok(())
    }
}

#[tokio::test]
async fn desktop_intent_keeps_cancellation_across_preflight_wait() {
    let preflight = Arc::new(PausedPreflight::default());
    let (application, api) = application_with_preflight(preflight.clone());
    let application = Arc::new(application);
    let task_application = application.clone();
    let start = tokio::spawn(async move {
        task_application
            .desktop_connection_intent_attempt_guarded(
                ConnectOptions {
                    layer: Layer::Stray,
                    tic_connection_mode: TicConnectionMode::Dynamic,
                    route_mode: RouteMode::Standalone,
                    egress_mode: EgressMode::Ipv4,
                    probes: Vec::new(),
                    allow_alternate: true,
                },
                1_800_000_000,
                true,
                || true,
            )
            .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        preflight.entered.notified(),
    )
    .await
    .unwrap();
    application.signal_start_cancellation();
    preflight.release.notify_one();
    assert!(matches!(
        start.await.unwrap(),
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert_eq!(api.candidate_calls.load(Ordering::SeqCst), 0);
    assert!(api.start_request.lock().unwrap().is_none());
}
