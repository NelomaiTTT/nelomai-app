//! Real App/Core/intent composition; only auth, storage, panel and helper I/O
//! are injected. No UI, filesystem journal, native routes or singleton calls.
use super::*;
use async_trait::async_trait;
use nelomai_client_api::{AccessSnapshot, RuntimeAuthState, RuntimeLogin};
use nelomai_client_application::{ApplicationApi, ClientApplication};
use nelomai_client_core::{CoreApi, CoreLocalStop, NoopLogger, RuntimeAuthProvider};
use nelomai_client_storage::{
    RuntimeAuthScope, RuntimePaths, RuntimeStateStore, RuntimeStateV1, StorageError,
    StoredConnection, StoredConnectionKind, StoredDesktopRedundancy,
};
use nelomai_client_tunnel::{
    redundancy::{protocol::Command, session::SessionState, SessionScope, Slot},
    TunnelController, TunnelError, TunnelStartRequest, TunnelStatus,
};
use nelomai_contracts::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex as StdMutex,
};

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
        panic!("no login")
    }
    async fn logout(&self) -> Result<(), CoreError> {
        panic!("no logout")
    }
}

struct Journal {
    paths: RuntimePaths,
    value: StdMutex<RuntimeStateV1>,
    lose_ack: AtomicBool,
    lost_ack_write: StdMutex<Option<RuntimeStateV1>>,
}
impl RuntimeStateStore for Journal {
    fn paths(&self) -> &RuntimePaths {
        &self.paths
    }
    fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
        Ok(Some(self.value.lock().unwrap().clone()))
    }
    fn save(&self, value: &RuntimeStateV1) -> Result<(), StorageError> {
        *self.value.lock().unwrap() = value.clone();
        if self.lose_ack.swap(false, Ordering::SeqCst) {
            *self.lost_ack_write.lock().unwrap() = Some(value.clone());
            return Err(StorageError::RecoveryRequired(
                "write persisted; acknowledgement lost",
            ));
        }
        Ok(())
    }
}

struct Panel {
    stopped: Connection,
    current: Connection,
    base: bool,
    successor: AtomicBool,
    fail_stop: AtomicBool,
    start_error: StdMutex<Option<CoreApiError>>,
    fail_unbind: AtomicBool,
    async_stop: AtomicBool,
    starts: StdMutex<Vec<ConnectionStartRequest>>,
    requests: StdMutex<Vec<RedundantStopRequest>>,
}
#[async_trait]
impl CoreApi for Panel {
    async fn bootstrap(&self, _: &AccessSnapshot) -> Result<Bootstrap, CoreApiError> {
        let mut bootstrap: Bootstrap = serde_json::from_str(include_str!(
            "../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        bootstrap.connection = Some(self.current.clone());
        Ok(bootstrap)
    }
    async fn start_connection(
        &self,
        _: &AccessSnapshot,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        self.starts.lock().unwrap().push(request.clone());
        if let Some(error) = self.start_error.lock().unwrap().take() {
            return Err(error);
        }
        if self.current.session_id.is_none() && request.reserve_enabled != Some(false) {
            let mut response: ConnectionStartResponse = serde_json::from_str(include_str!(
                "../../contracts/fixtures/valid/connection-start-response.json"
            ))
            .unwrap();
            if self.current.pinned {
                assert_eq!(request.operation_id, self.current.lease_id);
                response.connection = self.current.clone();
                response.connection.status = LeaseStatus::Issued;
            }
            response.configuration = "[Peer]\nEndpoint = 192.0.2.1:51820\n".into();
            return Ok(response);
        }
        let mut response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();
        let session = response.redundancy.as_mut().unwrap();
        session.session_id = "40000000-0000-4000-8000-000000000001".into();
        session.standby = None;
        if self.base || request.reserve_enabled == Some(false) {
            assert_eq!(request.recovery_contract_version, Some(2));
            assert_eq!(request.reserve_enabled, Some(false));
            session.state = RedundancyState::Disabled;
            session.standby_desired = false;
            session.async_stop_v1 = self.base;
            response.health_probe = None;
        }
        if self.current.pinned {
            response.connection = self.current.clone();
            response.connection.status = LeaseStatus::Issued;
        } else {
            response.connection.lease_id = "40000000-0000-4000-8000-000000000002".into();
        }
        response.connection.session_id = Some(session.session_id.clone());
        response
            .configuration
            .push_str("[Peer]\nEndpoint = 192.0.2.1:51820\n");
        Ok(response)
    }
    async fn stop_connection(
        &self,
        _: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        assert!(self.current.session_id.is_none());
        assert_eq!(request.lease_id, self.current.lease_id);
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        let mut connection = self.stopped.clone();
        if self.async_stop.load(Ordering::SeqCst) {
            connection.status = LeaseStatus::Connected;
            connection.stopped_at = None;
        }
        Ok(ConnectionOperationResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "singleton-cleanup".into(),
            connection,
        })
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
    async fn stop_redundant_connection(
        &self,
        _: &AccessSnapshot,
        request: &RedundantStopRequest,
        _: Option<nelomai_client_api::SessionStopHint>,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.requests.lock().unwrap().push(request.clone());
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        Ok(ConnectionOperationResponse {
            stop_acceptance: self.async_stop.load(Ordering::SeqCst).then(|| {
                assert!(request.background_cleanup);
                StopAcceptance {
                    operation_id: request.operation_id.clone(),
                    session_id: request.session_id.clone(),
                    lease_id: request.lease_id.clone(),
                    accepted: true,
                    cleanup_pending: true,
                }
            }),
            api_version: ApiVersion::V1,
            request_id: "cold-cleanup".into(),
            connection: if self.async_stop.load(Ordering::SeqCst) {
                let mut accepted = self.current.clone();
                accepted.lease_id = request.lease_id.clone();
                accepted.status = LeaseStatus::Issued;
                if self.base {
                    // A Stop receipt is scoped independently of the current
                    // lease view, which may have lost or changed its session.
                    accepted.session_id = self
                        .successor
                        .load(Ordering::SeqCst)
                        .then(|| "60000000-0000-4000-8000-000000000001".into());
                }
                accepted
            } else if request.lease_id == self.stopped.lease_id {
                self.stopped.clone()
            } else {
                let mut stopped = self.current.clone();
                stopped.lease_id = request.lease_id.clone();
                stopped.status = LeaseStatus::Released;
                stopped.session_id = None;
                stopped.stopped_at = self.stopped.stopped_at.clone();
                stopped
            },
        })
    }
}
#[async_trait]
impl ApplicationApi for Panel {
    async fn peer_options(&self, _: &AccessSnapshot) -> Result<PeerOptions, CoreApiError> {
        panic!("no peers")
    }
    async fn bind_peer(
        &self,
        _: &AccessSnapshot,
        _: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        panic!("no bind")
    }
    async fn unbind_peer(&self, _: &AccessSnapshot) -> Result<PeerBindingResponse, CoreApiError> {
        if self.fail_unbind.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        Ok(PeerBindingResponse {
            api_version: ApiVersion::V1,
            request_id: "peer-unbound".into(),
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
        // Measure the initial replacement. The replay has to reuse its
        // journaled probes even when a fresh candidate read is unavailable.
        if self.start_error.lock().unwrap().is_some() {
            return Ok(serde_json::from_str(include_str!(
                "../../contracts/fixtures/valid/server-candidates.json"
            ))
            .unwrap());
        }
        Err(CoreApiError::Retryable)
    }
    async fn probe_latency_ms(&self, _: &str) -> Option<f64> {
        Some(10.0)
    }
}

struct Helper {
    reserve: bool,
    crashed: AtomicBool,
    unknown: AtomicBool,
    starts: std::sync::atomic::AtomicUsize,
    snapshot: StdMutex<PairSnapshot>,
    fail_close: AtomicBool,
}
#[async_trait]
impl TunnelController for Helper {
    async fn start(&self, request: TunnelStartRequest) -> Result<(), TunnelError> {
        assert!(!self.reserve);
        assert!(request.redundancy.is_none());
        self.crashed.store(false, Ordering::SeqCst);
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        assert!(!self.reserve);
        self.crashed.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        assert!(self.crashed.load(Ordering::SeqCst));
        Ok(())
    }
    async fn desktop_redundancy_absent(&self) -> Result<bool, TunnelError> {
        Ok(self.crashed.load(Ordering::SeqCst) && !self.unknown.load(Ordering::SeqCst))
    }
    async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
        Ok(true)
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        if self.unknown.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("status_unavailable".into()));
        }
        if self.crashed.load(Ordering::SeqCst) {
            return Ok(TunnelStatus::Stopped);
        }
        Ok(
            if self.snapshot.lock().unwrap().session.phase == SessionPhase::Stopped {
                TunnelStatus::Stopped
            } else {
                TunnelStatus::Running
            },
        )
    }
    async fn desktop_redundancy_command(
        &self,
        command: Command,
    ) -> Result<PairSnapshot, TunnelError> {
        if let Command::Start {
            scope,
            primary,
            role_generation,
            membership_generation,
            ..
        } = &command
        {
            let mut native = SessionState::new(
                scope.clone(),
                Slot::A,
                *role_generation,
                *membership_generation,
            )
            .unwrap();
            native.primary_started(scope).unwrap();
            let snapshot = PairSnapshot {
                session: native.snapshot(),
                leases: [Some(primary.lease_id.clone()), None],
                current_leases: [Some(primary.lease_id.clone()), None],
                primary_ready: true,
                standby_ready: false,
                standby_failed: false,
                stalled: false,
                cleanup_pending: false,
                retirement_pending: false,
                warm_stop_v1: false,
            };
            *self.snapshot.lock().unwrap() = snapshot.clone();
            self.crashed.store(false, Ordering::SeqCst);
            self.starts.fetch_add(1, Ordering::SeqCst);
            return Ok(snapshot);
        }
        if self.crashed.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("engine_not_running".into()));
        }
        let mut snapshot = self.snapshot.lock().unwrap();
        assert_eq!(command.scope(), &snapshot.session.scope);
        match command {
            Command::Status { .. } => (),
            #[cfg(any(target_os = "macos", windows))]
            Command::PrepareStop { .. } if !snapshot.stalled && snapshot.standby_ready => {
                assert_eq!(snapshot.session.phase, SessionPhase::Running);
                snapshot.session.phase = SessionPhase::Stopping;
                snapshot.session.local_revision += 1;
                snapshot.primary_ready = false;
                snapshot.standby_ready = false;
            }
            Command::PrepareRecoveryStop {
                expected_revision,
                expected_network_epoch,
                ..
            } => {
                assert_eq!(expected_revision, snapshot.session.local_revision);
                assert_eq!(expected_network_epoch, snapshot.session.network_epoch);
                assert!(snapshot.stalled && !snapshot.primary_ready);
                if snapshot.session.phase == SessionPhase::Running {
                    snapshot.session.phase = SessionPhase::Stopping;
                    snapshot.session.local_revision += 1;
                }
            }
            Command::Stop { .. } => {
                if self.fail_close.load(Ordering::SeqCst) {
                    return Err(TunnelError::Backend("cleanup pending".into()));
                }
                snapshot.session.phase = SessionPhase::Stopped;
                snapshot.session.installed = [false; 2];
                snapshot.session.committed = [false; 2];
                snapshot.session.local_revision += 1;
            }
            _ => panic!("unexpected redundancy command"),
        }
        Ok(snapshot.clone())
    }
}

type App = ClientApplication<Panel, Journal, Helper, NoopLogger>;
struct Fixture {
    app: Arc<App>,
    writers: Arc<nelomai_client_core::RuntimeWriterGates>,
    state: Mutex<RuntimeState>,
    journal: Arc<Journal>,
    helper: Arc<Helper>,
    panel: Arc<Panel>,
    generation: IntentGeneration,
}
fn fixture(lose_ack: bool) -> Fixture {
    fixture_with_connection(lose_ack, true, false)
}

fn fixture_for_reserve(lose_ack: bool, reserve: bool) -> Fixture {
    fixture_with_connection(lose_ack, reserve, false)
}

fn fixture_with_connection(lose_ack: bool, reserve: bool, pinned: bool) -> Fixture {
    session_fixture(lose_ack, reserve, pinned, false)
}

fn session_fixture(lose_ack: bool, reserve: bool, pinned: bool, base: bool) -> Fixture {
    let response: ConnectionStartResponse = serde_json::from_str(include_str!(
        "../../contracts/fixtures/valid/connection-start-redundant-response.json"
    ))
    .unwrap();
    let session = response.redundancy.unwrap();
    let mut current = response.connection;
    current.session_id = (reserve || base).then(|| session.session_id.clone());
    current.async_stop_v1 = base;
    current.pinned = pinned;
    let session_id = session.session_id.clone();
    current.status = LeaseStatus::Connected;
    let mut stopped = if reserve {
        session.standby.as_ref().unwrap().connection.clone()
    } else {
        current.clone()
    };
    // A full session Stop receipt has no remaining session association.
    stopped.session_id = None;
    stopped.status = if pinned {
        LeaseStatus::Warm
    } else {
        LeaseStatus::Released
    };
    stopped.stopped_at = Some("2026-09-27T00:00:00Z".into());
    let access = AccessSnapshot::new(
        "synthetic-access".into(),
        RuntimeIdentity {
            slot: RuntimeSlot::Latest,
            runtime_version: "0.3.3".into(),
            container_version: "0.3.3".into(),
            runtime_contract_version: 1,
            session_generation: Some(1),
        },
        0,
        "synthetic-family".into(),
    )
    .unwrap();
    let paths = RuntimePaths::new(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../.tmp/recovery-test-no-io"),
        RuntimeSlot::Latest,
        "0.3.3",
    )
    .unwrap();
    let mut value = RuntimeStateV1::empty(&paths, false);
    if base {
        value.saved_connection = Some(StoredConnection {
            lease_id: current.lease_id.clone(),
            pool_id: current.pool_id.clone(),
            layer: current.layer,
            tic_connection_mode: current.tic_connection_mode,
            route_mode: current.route_mode,
            egress_mode: current.egress_mode,
            probe_url: current.probe_url.clone(),
            kind: StoredConnectionKind::SessionOnly(session_id.clone()),
            configuration: response.configuration,
            valid_until_unix: None,
        });
    }
    value.auth_scope = Some(RuntimeAuthScope {
        auth_epoch: access.auth_epoch(),
        family: access.family().into(),
        identity: access.identity().clone(),
    });
    value.desktop_redundancy = reserve.then_some(StoredDesktopRedundancy {
        primary_reported: true,
        runtime_generation: 1,
        connection_generation: 7,
        start_operation_id: "30000000-0000-4000-8000-000000000001".into(),
        request_fingerprint: "ab".repeat(32),
        connection: current.clone(),
        session,
        pending_acquire: None,
        candidate: None,
        stop: None,
    });
    let scope = SessionScope {
        runtime: RuntimeSlot::Latest,
        runtime_generation: 1,
        connection_generation: 7,
        session_id,
    };
    let mut native = SessionState::new(scope.clone(), Slot::B, 0, 0).unwrap();
    native.primary_started(&scope).unwrap();
    native
        .standby_installed(native.install_ticket(&scope, Slot::A).unwrap(), 0)
        .unwrap();
    let leases = [
        Some(current.lease_id.clone()),
        Some(stopped.lease_id.clone()),
    ];
    let snapshot = PairSnapshot {
        session: native.snapshot(),
        current_leases: leases.clone(),
        leases,
        primary_ready: false,
        standby_ready: false,
        standby_failed: true,
        stalled: true,
        cleanup_pending: false,
        retirement_pending: false,
        warm_stop_v1: false,
    };
    let helper = Arc::new(Helper {
        reserve,
        crashed: AtomicBool::new(false),
        unknown: AtomicBool::new(false),
        starts: std::sync::atomic::AtomicUsize::new(0),
        snapshot: StdMutex::new(snapshot.clone()),
        fail_close: AtomicBool::new(true),
    });
    let journal = Arc::new(Journal {
        paths,
        value: StdMutex::new(value),
        lose_ack: AtomicBool::new(lose_ack),
        lost_ack_write: StdMutex::new(None),
    });
    let panel = Arc::new(Panel {
        stopped,
        current: current.clone(),
        base,
        successor: AtomicBool::new(false),
        fail_stop: AtomicBool::new(false),
        start_error: StdMutex::new(None),
        fail_unbind: AtomicBool::new(false),
        async_stop: AtomicBool::new(base),
        starts: StdMutex::new(Vec::new()),
        requests: StdMutex::new(Vec::new()),
    });
    let local = CoreLocalStop::new(helper.clone());
    let writers = local.runtime_writer_gates();
    let app = Arc::new(ClientApplication::new(
        panel.clone(),
        journal.clone(),
        Arc::new(Auth(access)),
        local,
        Arc::new(NoopLogger),
    ));
    let mut state = RuntimeState::default();
    let options = quick_toggle_placeholder_options();
    let StartDisposition::Recovering { generation, .. } = state
        .coordinator
        .start_or_resume(options.clone(), 10)
        .unwrap()
    else {
        panic!("new intent")
    };
    initialize_episode(&mut state, options, generation, 10, reserve);
    assert!(state.coordinator.begin_attempt(generation));
    assert_eq!(
        state
            .coordinator
            .mark_connected(generation, current.clone()),
        RecoveryDecision::Accept
    );
    state.cancel_epoch = Some(app.start_cancellation_epoch());
    state.armed = true;
    state.owned_lease_id = Some(current.lease_id.clone());
    if reserve {
        assert!(queue_redundant_recovery(
            &mut state, generation, &current, snapshot, 20
        ));
    }
    Fixture {
        app,
        writers,
        state: Mutex::new(state),
        journal,
        helper,
        panel,
        generation,
    }
}

#[tokio::test]
async fn redundant_stall_accepted_receipt_survives_cleanup_before_start_attempt() {
    for lose_ack in [false, true] {
        let f = fixture(lose_ack);
        let app = &f.app;
        let run = advance_redundant_recovery(
            &f.state,
            20,
            || f.app.desktop_redundancy_status(),
            |snapshot| async move { app.prepare_desktop_recovery(&snapshot).await },
        )
        .await;
        assert_eq!(
            run,
            Some(f.generation),
            "durable cold request is acceptance even when native close needs retry"
        );
        let stored = f.journal.value.lock().unwrap().clone();
        let pending = stored.pending_compensation_stop.as_ref().unwrap();
        let stop = stored
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .stop
            .as_ref()
            .unwrap();
        assert_eq!(pending.lease_id, "20000000-0000-4000-8000-000000000003");
        assert_eq!(
            pending.redundant_session_id.as_deref(),
            Some("20000000-0000-4000-8000-000000000001")
        );
        assert_eq!(pending.recovery_contract_version, Some(2));
        assert!(!pending.accept_warm && !stop.retain_active_peer);
        assert_eq!(stop.operation_id, pending.operation_id);
        if lose_ack {
            assert!(
                f.journal.lost_ack_write.lock().unwrap().as_ref() == Some(&stored),
                "complete actual write, not inferred stop metadata"
            );
        }
        // Acceptance is not completion: the very same reconciliation used by
        // run_attempt must reject while the scoped native close still fails.
        assert!(f.app.reconcile_pending_operation_for_retry().await.is_err());
        assert_eq!(
            f.journal
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(pending)
        );
        f.helper.fail_close.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_millis(50), f.app.wait_for_pending_stop())
            .await
            .unwrap();
        assert!(f.app.retry_pending_stop().await.unwrap().is_some());
        assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_none());
        assert!(f.app.desktop_redundancy_status().await.unwrap().is_none());
        f.app.reconcile_pending_operation_for_retry().await.unwrap();
        let expected = RedundantStopRequest {
            background_cleanup: false,
            operation_id: pending.operation_id.clone(),
            lease_id: pending.lease_id.clone(),
            session_id: pending.redundant_session_id.clone().unwrap(),
            recovery_contract_version: RecoveryContractV2,
            retain_active_peer: false,
        };
        {
            let requests = f.panel.requests.lock().unwrap();
            assert!(!requests.is_empty());
            assert!(
                requests.iter().all(|request| request == &expected),
                "worker must replay the exact persisted request"
            );
        }
        assert_eq!(
            advance_redundant_recovery(
                &f.state,
                21,
                || async { panic!("accepted receipt needs no later Status") },
                |_| async { panic!("no second prepare") }
            )
            .await,
            None
        );
        let mut state = f.state.lock().await;
        assert_eq!(
            state.coordinator.status(),
            ConnectionIntentStatus::Recovering
        );
        assert_eq!(state.attempt_kind, AttemptKind::Start);
        assert!(state.reconcile_before_attempt && state.reserve_requested);
        assert!(state.coordinator.begin_attempt(run.unwrap()));
    }
}

#[tokio::test]
async fn redundant_stall_actual_lost_ack_receipt_does_not_override_user_stop() {
    let f = fixture(true);
    let fixture = &f;
    let run = advance_redundant_recovery(
        &f.state,
        20,
        || f.app.desktop_redundancy_status(),
        |snapshot| async move {
            let accepted = fixture.app.prepare_desktop_recovery(&snapshot).await;
            assert!(matches!(accepted, Ok(true)));
            assert!(fixture
                .state
                .lock()
                .await
                .coordinator
                .cancel_intent(fixture.generation));
            accepted
        },
    )
    .await;
    assert_eq!(run, None);
    let mut state = f.state.lock().await;
    assert!(!state.coordinator.begin_attempt(f.generation));
    assert!(!state.reconcile_before_attempt);
    assert!(f
        .journal
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_some());
}

#[tokio::test]
async fn pending_stop_scheduler_delivers_cleanup_receipt_after_retry_once() {
    let f = fixture(false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    let epoch = f.app.start_cancellation_epoch();
    {
        let mut state = f.state.lock().await;
        state.pending_redundant_recovery = None;
        state.next_retry_at_unix = None;
    }
    f.helper.crashed.store(true, Ordering::SeqCst);
    f.panel.fail_stop.store(true, Ordering::SeqCst);
    let observation = f.app.begin_foreground_observation().await;
    assert_eq!(
        f.app
            .foreground_state_guarded(observation, None, || true)
            .await
            .phase,
        Phase::Stopping
    );
    crate::retry_pending_stop_once(f.app.retry_pending_stop(), |_| async {
        panic!("failed cleanup must not deliver a recovery receipt")
    })
    .await;
    assert_eq!(f.state.lock().await.next_retry_at_unix, None);
    assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_some());

    f.panel.fail_stop.store(false, Ordering::SeqCst);
    let delivered = std::sync::atomic::AtomicUsize::new(0);
    let receiver = &delivered;
    let fixture = &f;
    crate::retry_pending_stop_once(f.app.retry_pending_stop(), |completion| async move {
        receiver.fetch_add(1, Ordering::SeqCst);
        assert_eq!(completion.cancel_epoch, epoch);
        assert!(fixture
            .app
            .check_start_cancellation(completion.cancel_epoch)
            .is_ok());
        assert!(queue_engine_recovery(
            &mut *fixture.state.lock().await,
            fixture.generation,
            &completion,
            22
        ));
    })
    .await;
    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    let state = f.state.lock().await;
    assert_eq!(
        state.coordinator.status(),
        ConnectionIntentStatus::Recovering
    );
    assert_eq!(state.next_retry_at_unix, Some(22));
    assert_eq!(state.cancel_epoch, Some(epoch));
    assert!(state.reserve_requested);
    drop(state);
    assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_none());
    crate::retry_pending_stop_once(f.app.retry_pending_stop(), |_| async {
        panic!("completed cleanup must not deliver a second receipt")
    })
    .await;
}

#[tokio::test]
async fn pending_stop_scheduler_cancellation_while_cleanup_is_blocked_does_not_rearm() {
    let f = fixture(false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    {
        let mut state = f.state.lock().await;
        state.pending_redundant_recovery = None;
        state.next_retry_at_unix = None;
    }
    f.helper.crashed.store(true, Ordering::SeqCst);
    let observation = f.app.begin_foreground_observation().await;
    f.app
        .foreground_state_guarded(observation, None, || true)
        .await;

    let gate = f.writers.lifecycle();
    let held = gate.lock().await;
    let fixture = &f;
    let retry =
        crate::retry_pending_stop_once(f.app.retry_pending_stop(), |completion| async move {
            assert!(!queue_engine_recovery(
                &mut *fixture.state.lock().await,
                fixture.generation,
                &completion,
                22
            ));
        });
    tokio::pin!(retry);
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut retry)
        .await
        .is_err());
    f.app.signal_start_cancellation();
    drop(held);
    tokio::time::timeout(Duration::from_secs(1), retry)
        .await
        .unwrap();
    assert_eq!(f.state.lock().await.next_retry_at_unix, None);
    assert!(f.panel.starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn engine_crash_cleanup_preserves_original_start_cancellation_epoch() {
    let f = fixture(false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    assert_eq!(f.app.state().await.phase, Phase::Connected);
    let original_epoch = f.app.begin_start_attempt();
    f.app.finish_start_attempt();
    f.helper.crashed.store(true, Ordering::SeqCst);
    let observation = f.app.begin_foreground_observation().await;
    assert_eq!(
        f.app
            .foreground_state_guarded(observation, None, || true)
            .await
            .phase,
        Phase::Stopping
    );
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    let mut intent = f.state.lock().await;
    intent.pending_redundant_recovery = None;
    assert_eq!(
        pending_stop_action(&mut intent, f.generation, &completion, true, 22),
        Some(StopCompletionAction::Recover)
    );
    assert_eq!(intent.cancel_epoch, Some(original_epoch));
    assert_eq!(intent.next_retry_at_unix, Some(22));
    assert!(intent.reserve_requested);
    assert!(
        !queue_engine_recovery(&mut intent, f.generation, &completion, 22),
        "receipt is consumed once"
    );
    let after_cleanup = f.app.begin_start_attempt();
    f.app.finish_start_attempt();
    assert_eq!(
        original_epoch, after_cleanup,
        "background cleanup must not impersonate a user Stop and cancel recovery"
    );
    assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_none());
    assert!(!f.panel.requests.lock().unwrap()[0].retain_active_peer);
}

#[tokio::test]
async fn engine_cleanup_receipt_cannot_restart_after_logout_signal_before_owner_reply() {
    let f = fixture(false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    f.helper.crashed.store(true, Ordering::SeqCst);
    let observation = f.app.begin_foreground_observation().await;
    f.app
        .foreground_state_guarded(observation, None, || true)
        .await;
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    let mut state = f.state.lock().await;
    assert!(queue_engine_recovery(
        &mut state,
        f.generation,
        &completion,
        22
    ));
    let options = state.options.clone().unwrap();
    let epoch = state.cancel_epoch.unwrap();
    drop(state);
    // This is the immediate signal used by Stop and Core::sign_out, before
    // either operation waits for a lifecycle gate or the protected owner.
    f.app.signal_start_cancellation();
    assert!(matches!(
        f.app
            .desktop_connection_intent_attempt_at_epoch(
                options,
                1_800_000_001,
                true,
                epoch,
                &|| { true },
            )
            .await,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
}

#[tokio::test]
async fn manual_stop_cleanup_does_not_arm_engine_recovery() {
    for reserve in [false, true] {
        let f = fixture_for_reserve(false, reserve);
        f.app
            .bootstrap_without_refresh(1_800_000_000)
            .await
            .unwrap();
        f.helper.crashed.store(true, Ordering::SeqCst);
        f.app.stop().await.unwrap();
        let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
        assert!(!queue_engine_recovery(
            &mut *f.state.lock().await,
            f.generation,
            &completion,
            22
        ));
    }
}

#[cfg(any(target_os = "macos", windows))]
#[tokio::test]
async fn manual_stop_cleanup_refreshes_only_the_completed_generation() {
    for reserve in [false, true] {
        let f = fixture_for_reserve(false, reserve);
        f.helper.fail_close.store(false, Ordering::SeqCst);
        if reserve {
            let mut snapshot = f.helper.snapshot.lock().unwrap();
            snapshot.stalled = false;
            snapshot.primary_ready = true;
            snapshot.standby_ready = true;
            snapshot.standby_failed = false;
            let mut stored = f.journal.value.lock().unwrap();
            stored
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .session
                .async_stop_v1 = true;
        }
        f.app
            .bootstrap_without_refresh(1_800_000_000)
            .await
            .unwrap();
        assert_eq!(f.app.state().await.phase, Phase::Connected);
        {
            let mut state = f.state.lock().await;
            assert!(state.coordinator.cancel_intent(f.generation));
            state.armed = false;
            state.cancel_epoch = None;
            state.pending_redundant_recovery = None;
            state.next_retry_at_unix = None;
        }
        f.panel.async_stop.store(true, Ordering::SeqCst);
        f.app.stop().await.unwrap();
        assert!(f.app.local_stop_pending_cleanup().await);
        let retry = || {
            f.app
                .retry_pending_stop_observed(pending_stop_generation(&f.state))
        };
        if !reserve {
            // Only the pair advertises asynchronous acceptance. A singleton
            // still reported as connected must wait for the next receipt.
            assert!(matches!(
                retry().await,
                Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected { code, .. })))
                    if code == "connection_release_pending"
            ));
            assert_eq!(f.app.state().await.phase, Phase::Stopping);
            f.panel.async_stop.store(false, Ordering::SeqCst);
        }
        let (generation, mut completion) = retry().await.unwrap().unwrap();
        assert_eq!(f.app.state().await.phase, Phase::Ready);
        assert!(retry().await.unwrap().is_none());
        let mut state = f.state.lock().await;
        let pair = completion.cleaned_pair.take();
        let single = std::mem::take(&mut completion.cleaned_singleton);
        assert_eq!(
            pending_stop_action(&mut state, generation, &completion, true, 21),
            None
        );
        completion.cleaned_pair = pair;
        completion.cleaned_singleton = single;
        let mut observe = |generation| {
            pending_stop_action(
                &mut state,
                generation,
                &completion,
                f.app
                    .check_start_cancellation(completion.cancel_epoch)
                    .is_ok(),
                22,
            )
        };
        assert_eq!(observe(f.generation), None);
        assert_eq!(observe(generation), Some(StopCompletionAction::Refresh));
        f.app.signal_start_cancellation();
        assert_eq!(observe(generation), None);
        assert!(!state.armed);
        assert_eq!(state.coordinator.status(), ConnectionIntentStatus::None);
        assert!(state.next_retry_at_unix.is_none());
    }
}

#[tokio::test]
async fn journaled_stop_finishes_while_a_cancelled_start_is_unwinding() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    {
        let mut state = f.state.lock().await;
        let options = state.options.clone().unwrap();
        state
            .coordinator
            .handle_stall(
                f.generation,
                StallTrigger {
                    options,
                    pinned: false,
                    transport: RecoveryTransport::Other,
                },
            )
            .unwrap();
        assert!(state.coordinator.begin_attempt(f.generation));
        assert!(state.coordinator.cancel_intent(f.generation));
    }
    f.app.stop().await.unwrap();
    assert!(f
        .journal
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_some());
    assert!(f
        .app
        .retry_pending_stop_observed(pending_stop_generation(&f.state))
        .await
        .unwrap()
        .is_none());
    assert!(f
        .journal
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(f.app.state().await.phase, Phase::Ready);
}

#[tokio::test]
async fn engine_cleanup_receipt_rejects_changed_session_and_intent() {
    for changed in ["session", "epoch", "generation"] {
        let f = fixture(false);
        f.app
            .bootstrap_without_refresh(1_800_000_000)
            .await
            .unwrap();
        f.helper.crashed.store(true, Ordering::SeqCst);
        let observation = f.app.begin_foreground_observation().await;
        f.app
            .foreground_state_guarded(observation, None, || true)
            .await;
        let mut completion = f.app.retry_pending_stop().await.unwrap().unwrap();
        let mut state = f.state.lock().await;
        match changed {
            "session" => {
                completion.cleaned_pair.as_mut().unwrap().session_id = "another-session".into()
            }
            "epoch" => {
                f.app.signal_start_cancellation();
                completion.cancel_epoch = f.app.start_cancellation_epoch();
            }
            "generation" => {
                let options = state.options.clone().unwrap();
                let previous = state.coordinator.completed_connection().unwrap().clone();
                state.coordinator.cancel_intent(f.generation);
                let StartDisposition::Recovering { generation, .. } =
                    state.coordinator.start_or_resume(options, 21).unwrap()
                else {
                    panic!("a new Start was expected");
                };
                assert!(state.coordinator.begin_attempt(generation));
                assert_eq!(
                    state.coordinator.mark_connected(generation, previous),
                    RecoveryDecision::Accept
                );
            }
            _ => unreachable!(),
        }
        assert!(
            !queue_engine_recovery(&mut state, f.generation, &completion, 22),
            "{changed}"
        );
    }
}

#[tokio::test]
async fn base_stall_replays_pending_start_after_accepted_stop() {
    for failure in [
        CoreApiError::Retryable,
        CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "retry".into(),
            retry_after_seconds: Some(2),
        },
    ] {
        let f = session_fixture(false, false, false, true);
        let now = 1_780_000_000;
        if failure == CoreApiError::Retryable {
            let mut journal = f.journal.value.lock().unwrap();
            journal
                .saved_connection
                .as_mut()
                .unwrap()
                .configuration
                .push_str("HeaderProtectionKey = test\nContentPaddingAddition = 3\n");
        }
        f.app.bootstrap_without_refresh(now).await.unwrap();
        f.helper.crashed.store(true, Ordering::SeqCst);
        *f.panel.start_error.lock().unwrap() = Some(failure.clone());
        let mut state = f.state.lock().await;
        let options = state.options.clone().unwrap();
        let epoch = state.cancel_epoch.unwrap();
        #[cfg(target_os = "macos")]
        let admission = nelomai_client_core::MacosStartWake::new(None, || true);
        #[cfg(not(target_os = "macos"))]
        let admission = || true;
        let plan = state
            .coordinator
            .handle_stall(
                f.generation,
                StallTrigger {
                    options: options.clone(),
                    pinned: false,
                    transport: f
                        .app
                        .connection_recovery_transport(&f.panel.current.lease_id)
                        .unwrap(),
                },
            )
            .unwrap();
        state.attempt_kind = attempt_kind_for_stall_plan(plan);
        assert_eq!(state.attempt_kind, AttemptKind::StallReplacement);
        if failure == CoreApiError::Retryable {
            f.panel.fail_stop.store(true, Ordering::SeqCst);
            assert!(state.coordinator.begin_attempt(f.generation));
            let error = f
                .app
                .replace_stalled_connection_at_epoch(options.clone(), now, epoch, &admission)
                .await
                .unwrap_err();
            assert_eq!(stable_error_code(&error), "transport_error");
            let current = f.app.state().await;
            assert_eq!(current.connection.as_ref(), Some(&f.panel.current));
            advance_stall_retry(&mut state, f.generation, &current, &error);
            assert_eq!(state.attempt_kind, AttemptKind::StallReplacement);
            assert!(f.panel.starts.lock().unwrap().is_empty());
            assert!(f
                .journal
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .is_some());
            assert_eq!(
                state.coordinator.accept_result(f.generation),
                RecoveryDecision::Accept
            );
            f.panel.fail_stop.store(false, Ordering::SeqCst);
        }
        assert!(state.coordinator.begin_attempt(f.generation));
        let error = f
            .app
            .replace_stalled_connection_at_epoch(options, now, epoch, &admission)
            .await
            .unwrap_err();
        assert!(matches!(&error, ApplicationError::Core(CoreError::Api(e)) if *e == failure));
        let current = f.app.state().await;
        assert_eq!(current.phase, Phase::ServerUnavailable);
        assert!(current.connection.is_none());
        let stop_count = f.panel.requests.lock().unwrap().len();
        assert_eq!(f.panel.starts.lock().unwrap().len(), 1);
        let pending = {
            let journal = f.journal.value.lock().unwrap();
            assert!(journal.pending_compensation_stop.is_none());
            assert!(journal.saved_connection.is_none());
            journal.pending_start.clone().unwrap()
        };
        assert_eq!(pending.native_start_attempted, Some(false));
        assert_eq!(pending.reserve_enabled, Some(false));
        assert!(pending.allow_alternate && !pending.probes.is_empty());
        advance_stall_retry(&mut state, f.generation, &current, &error);
        assert_eq!(state.attempt_kind, AttemptKind::Start);
        assert_eq!(
            state.coordinator.accept_result(f.generation),
            RecoveryDecision::Accept
        );
        assert!(state.coordinator.begin_attempt(f.generation));
        let replacement = f
            .app
            .desktop_connection_intent_attempt_at_epoch(
                state.options.clone().unwrap(),
                now + 2,
                state.reserve_requested,
                epoch,
                &admission,
            )
            .await
            .unwrap();
        assert_ne!(replacement.session_id, f.panel.current.session_id);
        assert_eq!(
            state.coordinator.mark_connected(f.generation, replacement),
            RecoveryDecision::Accept
        );
        assert_eq!(f.app.state().await.phase, Phase::Connected);
        assert!(f.journal.value.lock().unwrap().pending_start.is_none());
        assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
        let stops = f.panel.requests.lock().unwrap();
        assert_eq!(stops.len(), stop_count);
        assert!(stops[0].background_cleanup);
        assert!(stops.iter().all(|request| request == &stops[0]));
        if failure != CoreApiError::Retryable {
            assert_eq!(stops.len(), 1);
        }
        let starts = f.panel.starts.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[0].operation_id, pending.operation_id);
        assert_eq!(starts[0], starts[1]);
    }
}

#[tokio::test]
async fn base_stop_restarts_only_the_original_session_after_confirmed_cleanup() {
    for successor in [false, true] {
        let f = session_fixture(false, false, false, true);
        f.app
            .bootstrap_without_refresh(1_800_000_000)
            .await
            .unwrap();
        assert_eq!(f.app.state().await.phase, Phase::Connected);
        f.panel.successor.store(successor, Ordering::SeqCst);
        f.helper.crashed.store(true, Ordering::SeqCst);
        let (generation, mut completion) = f
            .app
            .retry_pending_stop_observed(pending_stop_generation(&f.state))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.app.state().await.phase, Phase::Ready);
        assert!(!f.app.has_pending_stop_cleanup().unwrap());
        assert!(completion.cleaned_pair.is_none());
        assert!(!completion.cleaned_singleton);
        let mut state = f.state.lock().await;
        let mut receipt = completion.cleaned_base.take().unwrap();
        assert!(receipt.can_recover);
        assert_eq!(receipt.lease_id, f.panel.current.lease_id);
        assert_eq!(
            Some(&receipt.session_id),
            f.panel.current.session_id.as_ref()
        );
        assert!(!queue_engine_recovery(
            &mut state,
            generation,
            &completion,
            21
        ));
        receipt.session_id.push('x');
        completion.cleaned_base = Some(receipt);
        assert!(!queue_engine_recovery(
            &mut state,
            generation,
            &completion,
            21
        ));
        let receipt = completion.cleaned_base.as_mut().unwrap();
        receipt.session_id.pop();
        receipt.can_recover = false;
        assert!(!queue_engine_recovery(
            &mut state,
            generation,
            &completion,
            21
        ));
        completion.cleaned_base.as_mut().unwrap().can_recover = true;
        assert_eq!(
            pending_stop_action(&mut state, generation, &completion, true, 22),
            Some(StopCompletionAction::Recover)
        );
        assert!(!queue_engine_recovery(
            &mut state,
            generation,
            &completion,
            23
        ));
        assert!(state.coordinator.begin_attempt(generation));
        let options = state.options.clone().unwrap();
        let epoch = state.cancel_epoch.unwrap();
        drop(state);
        f.app.reconcile_pending_operation_for_retry().await.unwrap();
        let started = f
            .app
            .desktop_connection_intent_attempt_at_epoch(
                options,
                1_800_000_001,
                false,
                epoch,
                &|| true,
            )
            .await
            .unwrap();
        assert_ne!(started.session_id, f.panel.current.session_id);
        assert!(started.async_stop_v1);
        assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
        assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_none());
        let requests = f.panel.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].background_cleanup);
        assert_eq!(
            requests[0].session_id,
            f.panel.current.session_id.as_deref().unwrap()
        );
    }
}

#[cfg(any(target_os = "macos", windows))]
#[tokio::test]
async fn base_stop_manual_refresh_does_not_rearm_the_owned_intent() {
    let f = session_fixture(false, false, false, true);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    {
        let mut state = f.state.lock().await;
        assert!(state.coordinator.cancel_intent(f.generation));
        state.armed = false;
        state.cancel_epoch = None;
    }
    f.app.stop().await.unwrap();
    assert!(f.app.local_stop_pending_cleanup().await);
    f.panel.fail_stop.store(true, Ordering::SeqCst);
    assert!(f.app.retry_pending_stop().await.is_err());
    assert!(f.app.has_pending_stop_cleanup().unwrap());
    f.panel.fail_stop.store(false, Ordering::SeqCst);
    let (generation, completion) = f
        .app
        .retry_pending_stop_observed(pending_stop_generation(&f.state))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.app.state().await.phase, Phase::Ready);
    assert!(f.app.retry_pending_stop().await.unwrap().is_none());
    let mut state = f.state.lock().await;
    assert_eq!(
        pending_stop_action(&mut state, f.generation, &completion, true, 22),
        None
    );
    assert_eq!(
        pending_stop_action(&mut state, generation, &completion, false, 22),
        None
    );
    assert_eq!(
        pending_stop_action(&mut state, generation, &completion, true, 22),
        Some(StopCompletionAction::Refresh)
    );
    assert!(!state.armed && state.next_retry_at_unix.is_none());
    let requests = f.panel.requests.lock().unwrap();
    assert!(requests.len() >= 2 && requests.iter().all(|request| request == &requests[0]));
}

#[tokio::test]
async fn singleton_engine_crash_restarts_the_same_intent_without_a_foreground_poll() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    assert_eq!(f.app.state().await.phase, Phase::Connected);
    f.panel.starts.lock().unwrap().clear();

    f.helper.crashed.store(true, Ordering::SeqCst);
    f.panel.async_stop.store(true, Ordering::SeqCst);
    let incomplete = f.app.retry_pending_stop().await.unwrap().unwrap();
    assert_eq!(f.app.state().await.phase, Phase::Stopping);
    assert!(!queue_engine_recovery(
        &mut *f.state.lock().await,
        f.generation,
        &incomplete,
        21
    ));
    f.panel.async_stop.store(false, Ordering::SeqCst);
    let mut completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    assert_eq!(f.app.state().await.phase, Phase::Ready);
    let (options, cancel_epoch) = {
        let mut state = f.state.lock().await;
        let lease = std::mem::replace(&mut completion.connection.lease_id, "other-lease".into());
        assert!(!queue_engine_recovery(
            &mut state,
            f.generation,
            &completion,
            22
        ));
        completion.connection.lease_id = lease;
        assert!(queue_engine_recovery(
            &mut state,
            f.generation,
            &completion,
            22
        ));
        assert!(!queue_engine_recovery(
            &mut state,
            f.generation,
            &completion,
            22
        ));
        assert!(state.coordinator.begin_attempt(f.generation));
        assert!(!state.reserve_requested);
        (state.options.clone().unwrap(), state.cancel_epoch.unwrap())
    };
    f.app.reconcile_pending_operation_for_retry().await.unwrap();
    let connection = f
        .app
        .desktop_connection_intent_attempt_at_epoch(
            options,
            1_800_000_001,
            false,
            cancel_epoch,
            &|| true,
        )
        .await
        .unwrap();
    assert!(connection.session_id.is_some());
    assert!(!connection.async_stop_v1);
    assert_eq!(f.app.state().await.phase, Phase::Connected);
    assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
    {
        let starts = f.panel.starts.lock().unwrap();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].layer, Layer::Stray);
        assert_eq!(starts[0].recovery_contract_version, Some(2));
        assert_eq!(starts[0].reserve_enabled, Some(false));
    }
    // A V2 panel without async_stop_v1 still needs full-session, blocking Stop.
    f.app.stop().await.unwrap();
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    let base = completion.cleaned_base.unwrap();
    assert_eq!(Some(base.session_id), connection.session_id);
    assert_eq!(completion.connection.status, LeaseStatus::Released);
    let requests = f.panel.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].background_cleanup);
}

#[tokio::test]
async fn pinned_singleton_engine_crash_resumes_the_selected_peer() {
    let f = fixture_with_connection(false, false, true);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    f.panel.starts.lock().unwrap().clear();
    f.helper.crashed.store(true, Ordering::SeqCst);

    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    assert_eq!(completion.connection.status, LeaseStatus::Warm);
    let (options, epoch) = {
        let mut state = f.state.lock().await;
        assert!(queue_engine_recovery(
            &mut state,
            f.generation,
            &completion,
            22
        ));
        assert!(state.coordinator.begin_attempt(f.generation));
        (state.options.clone().unwrap(), state.cancel_epoch.unwrap())
    };
    let connection = f
        .app
        .desktop_connection_intent_attempt_at_epoch(options, 1_800_000_001, false, epoch, &|| true)
        .await
        .unwrap();
    assert!(connection.pinned);
    assert_eq!(connection.lease_id, f.panel.current.lease_id);
    assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
    assert_eq!(f.panel.starts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn failed_unbind_keeps_the_current_peer_recoverable() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    let epoch = f.state.lock().await.cancel_epoch.unwrap();
    f.panel.fail_unbind.store(true, Ordering::SeqCst);
    assert!(f.app.unbind_peer().await.is_err());
    assert_eq!(f.app.state().await.phase, Phase::Connected);
    f.app.check_start_cancellation(epoch).unwrap();

    f.helper.crashed.store(true, Ordering::SeqCst);
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    f.app
        .check_start_cancellation(completion.cancel_epoch)
        .unwrap();
    assert!(queue_engine_recovery(
        &mut *f.state.lock().await,
        f.generation,
        &completion,
        22
    ));
}

#[tokio::test]
async fn unbinding_peer_invalidates_a_queued_singleton_restart() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    f.panel.starts.lock().unwrap().clear();
    f.helper.crashed.store(true, Ordering::SeqCst);
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    let (options, epoch) = {
        let mut state = f.state.lock().await;
        assert!(queue_engine_recovery(
            &mut state,
            f.generation,
            &completion,
            22
        ));
        (state.options.clone().unwrap(), state.cancel_epoch.unwrap())
    };

    f.app.unbind_peer().await.unwrap();
    assert_eq!(f.app.state().await.phase, Phase::NeedsPeerBinding);
    assert!(matches!(
        f.app.check_start_cancellation(epoch),
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert!(matches!(
        f.app
            .desktop_connection_intent_attempt_at_epoch(
                options,
                1_800_000_001,
                false,
                epoch,
                &|| true
            )
            .await,
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert!(f.panel.starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stop_worker_waits_for_the_new_intent_before_claiming_its_crash() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    let lifecycle = f.writers.lifecycle();
    let written_start = lifecycle.lock().await;
    let finish_old_attempt = async {
        let (generation, completion) = f
            .app
            .retry_pending_stop_observed(pending_stop_generation(&f.state))
            .await
            .unwrap()
            .unwrap();
        assert!(queue_engine_recovery(
            &mut *f.state.lock().await,
            generation,
            &completion,
            22
        ));
    };
    tokio::pin!(finish_old_attempt);
    tokio::select! {
        biased;
        _ = &mut finish_old_attempt => panic!("the worker bypassed the lifecycle gate"),
        _ = std::future::ready(()) => {},
    }
    {
        let mut state = f.state.lock().await;
        let options = state.options.clone().unwrap();
        state.coordinator.cancel_intent(f.generation);
        let StartDisposition::Recovering { generation, .. } =
            state.coordinator.start_or_resume(options, 21).unwrap()
        else {
            panic!("a new Start was expected");
        };
        assert!(state.coordinator.begin_attempt(generation));
        assert_eq!(
            state
                .coordinator
                .mark_connected(generation, f.panel.current.clone()),
            RecoveryDecision::Accept
        );
    }
    f.helper.crashed.store(true, Ordering::SeqCst);
    drop(written_start);
    finish_old_attempt.await;
}

#[tokio::test]
async fn stop_worker_does_not_consume_an_outage_before_start_is_published() {
    let f = fixture_for_reserve(false, false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    let generation = {
        let mut state = f.state.lock().await;
        let options = state.options.clone().unwrap();
        state.coordinator.cancel_intent(f.generation);
        let StartDisposition::Recovering { generation, .. } =
            state.coordinator.start_or_resume(options, 21).unwrap()
        else {
            panic!("a new Start was expected");
        };
        assert!(state.coordinator.begin_attempt(generation));
        generation
    };
    f.helper.crashed.store(true, Ordering::SeqCst);
    assert!(f
        .app
        .retry_pending_stop_observed(pending_stop_generation(&f.state))
        .await
        .unwrap()
        .is_none());
    {
        let mut state = f.state.lock().await;
        assert_eq!(
            state
                .coordinator
                .mark_connected(generation, f.panel.current.clone()),
            RecoveryDecision::Accept
        );
    }
    let (observed_generation, completion) = f
        .app
        .retry_pending_stop_observed(pending_stop_generation(&f.state))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed_generation, generation);
    assert!(queue_engine_recovery(
        &mut *f.state.lock().await,
        generation,
        &completion,
        22
    ));
}

#[tokio::test]
async fn engine_crash_restarts_same_intent_only_after_cold_cleanup_retry() {
    let f = fixture(false);
    f.app
        .bootstrap_without_refresh(1_800_000_000)
        .await
        .unwrap();
    f.helper.crashed.store(true, Ordering::SeqCst);
    f.helper.unknown.store(true, Ordering::SeqCst);
    assert!(
        f.app.retry_pending_stop().await.unwrap().is_none(),
        "unknown helper is not proof of an outage"
    );
    assert!(f.panel.requests.lock().unwrap().is_empty());
    f.helper.unknown.store(false, Ordering::SeqCst);
    f.panel.fail_stop.store(true, Ordering::SeqCst);
    assert!(f.app.retry_pending_stop().await.is_err());
    assert!(f
        .journal
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_some());
    assert_eq!(f.helper.starts.load(Ordering::SeqCst), 0);
    f.panel.fail_stop.store(false, Ordering::SeqCst);
    let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
    let mut state = f.state.lock().await;
    assert!(queue_engine_recovery(
        &mut state,
        f.generation,
        &completion,
        22
    ));
    let options = state.options.clone().unwrap();
    let epoch = state.cancel_epoch.unwrap();
    assert!(state.coordinator.begin_attempt(f.generation));
    drop(state);
    f.app.reconcile_pending_operation_for_retry().await.unwrap();
    let connection = f
        .app
        .desktop_connection_intent_attempt_at_epoch(options, 1_800_000_001, true, epoch, &|| true)
        .await
        .unwrap();
    assert_eq!(
        connection.session_id.as_deref(),
        Some("40000000-0000-4000-8000-000000000001")
    );
    assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
    assert_eq!(f.app.state().await.phase, Phase::Connected);
    assert_eq!(
        f.state
            .lock()
            .await
            .coordinator
            .mark_connected(f.generation, connection),
        RecoveryDecision::Accept
    );
    let requests = f.panel.requests.lock().unwrap();
    assert!(requests.len() >= 2);
    assert!(
        requests.iter().all(|request| request == &requests[0]),
        "partial cleanup replays exact operation"
    );
    assert!(!requests[0].retain_active_peer);
    let starts = f.panel.starts.lock().unwrap();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].reserve_enabled, Some(true));
}

#[tokio::test]
async fn engine_cleanup_acceptance_and_changed_member_preserve_recovery() {
    for changed_member in [false, true] {
        let f = fixture(false);
        f.app
            .bootstrap_without_refresh(1_800_000_000)
            .await
            .unwrap();
        {
            let mut stored = f.journal.value.lock().unwrap();
            let pair = stored.desktop_redundancy.as_mut().unwrap();
            pair.session.async_stop_v1 = !changed_member;
            if changed_member {
                pair.connection.lease_id = "50000000-0000-4000-8000-000000000002".into();
            }
        }
        // A dead engine has no frozen last-active proof. Desktop recovery
        // requests cold background cleanup when the session advertises async
        // Stop, and waits for terminal cleanup otherwise.
        let background_cleanup = !changed_member;
        f.panel
            .async_stop
            .store(background_cleanup, Ordering::SeqCst);
        f.helper.crashed.store(true, Ordering::SeqCst);
        let completion = f.app.retry_pending_stop().await.unwrap().unwrap();
        {
            let requests = f.panel.requests.lock().unwrap();
            assert!(!requests.is_empty());
            assert!(requests.iter().all(|request| {
                request.background_cleanup == background_cleanup && !request.retain_active_peer
            }));
        }
        assert!(f.journal.value.lock().unwrap().desktop_redundancy.is_none());
        let mut state = f.state.lock().await;
        assert!(
            queue_engine_recovery(&mut state, f.generation, &completion, 22),
            "changed_member={changed_member}"
        );
        let options = state.options.clone().unwrap();
        let epoch = state.cancel_epoch.unwrap();
        drop(state);
        f.app.reconcile_pending_operation_for_retry().await.unwrap();
        f.app
            .desktop_connection_intent_attempt_at_epoch(
                options,
                1_800_000_001,
                true,
                epoch,
                &|| true,
            )
            .await
            .unwrap();
        assert_eq!(f.helper.starts.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn queued_engine_restart_cannot_adopt_new_epoch_after_busy_lifecycle_gate() {
    let f = fixture(false);
    let epoch = f.app.start_cancellation_epoch();
    let gate = f.writers.lifecycle();
    let held = gate.lock().await;
    let app = f.app.clone();
    let mut attempt = tokio::spawn(async move {
        app.desktop_connection_intent_attempt_at_epoch(
            quick_toggle_placeholder_options(),
            1_800_000_001,
            true,
            epoch,
            &|| true,
        )
        .await
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut attempt)
            .await
            .is_err()
    );
    f.app.signal_start_cancellation();
    drop(held);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), attempt)
            .await
            .unwrap()
            .unwrap(),
        Err(ApplicationError::Core(CoreError::StartCancelled))
    ));
    assert!(f.panel.starts.lock().unwrap().is_empty());
    assert_eq!(f.helper.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn wfp_cleanup_wakes_only_the_waiting_pair_without_bypassing_retry_after() {
    for case in [
        "matching",
        "changed",
        "cancelled",
        "other_intent",
        "server",
        "new_attempt",
        "reconciled",
    ] {
        let f = fixture(false);
        let app = &f.app;
        let generation = advance_redundant_recovery(
            &f.state,
            20,
            || app.desktop_redundancy_status(),
            |snapshot| async move { app.prepare_desktop_recovery(&snapshot).await },
        )
        .await
        .unwrap();
        assert_eq!(generation, f.generation);
        assert!(app.reconcile_pending_operation_for_retry().await.is_err());
        {
            let mut state = f.state.lock().await;
            let mut retry = None;
            for _ in 0..5 {
                retry = state.coordinator.schedule_retry(generation, 30);
            }
            assert_eq!(retry, Some(90));
            state.next_retry_at_unix = retry;
        }
        f.helper.fail_close.store(false, Ordering::SeqCst);
        let (old, mut completion) = app
            .retry_pending_stop_observed(pending_stop_generation(&f.state))
            .await
            .unwrap()
            .unwrap();
        let mut state = f.state.lock().await;
        match case {
            "changed" => {
                completion
                    .cleaned_pair
                    .as_mut()
                    .unwrap()
                    .connection_generation += 1
            }
            "cancelled" => state.cancel_epoch = None,
            "other_intent" => assert!(state.coordinator.cancel_intent(old)),
            "server" => state.retry_not_before_unix = Some(90),
            "new_attempt" => assert!(state.coordinator.begin_attempt(old)),
            "reconciled" => state.reconcile_before_attempt = false,
            _ => {}
        }
        let queued = queue_engine_recovery(&mut state, old, &completion, 32);
        assert_eq!(queued, case == "matching", "{case}");
        assert_eq!(
            state.next_retry_at_unix,
            Some(if queued { 32 } else { 90 }),
            "{case}"
        );
        if queued {
            assert!(state.reconcile_before_attempt);
            assert!(!queue_engine_recovery(&mut state, old, &completion, 33));
            assert!(state.coordinator.begin_attempt(old));
            assert!(!state.coordinator.begin_attempt(old));
            drop(state);
            app.reconcile_pending_operation_for_retry().await.unwrap();
        }
    }
}
