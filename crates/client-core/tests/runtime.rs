mod support;
use async_trait::async_trait;
use nelomai_client_api::AccessSnapshot;
use nelomai_client_api::{AuthDevice, BackgroundTokenResponse, TokenResponse};
#[cfg(target_os = "macos")]
use nelomai_client_core::StalledDataPlaneRestartOutcome;
use nelomai_client_core::{
    classify_recovery, stall_recovery_plan, ConnectOptions, ConnectionIntentCoordinator, CoreApi,
    CoreApiError, CoreError, CoreLogEvent, CoreLogger, NativeConnectionIntent, Phase,
    RecoveryDecision, RecoveryPolicyContext, RecoveryTransport, RetryPolicy, RetrySchedule,
    StallRecoveryPlan, StallTrigger, StalledDataPlaneRecovery, StalledDataPlaneRecoveryOutcome,
    StartDisposition, StartProbeRetries,
};
use nelomai_client_storage::{
    SecretStore, StorageError, StoredAuth, StoredCompatibility, StoredConnection,
    StoredConnectionKind, StoredPendingCompensationStop, StoredPendingStalledStop,
    StoredPendingStart,
};
use nelomai_client_tunnel::{
    KillSwitchAction, KillSwitchState, QuickConnection, QuickReconnect, TunnelController,
    TunnelError, TunnelMetrics, TunnelOptions, TunnelStartRequest, TunnelStatus,
};
#[cfg(target_os = "macos")]
use nelomai_client_tunnel::{StallRebindGuard, WakeDispatchGuard, WAKE_DISPATCH_DEFERRED};
use nelomai_contracts::{
    Access, AccessState, ApiVersion, Bootstrap, BootstrapDefaults, Connection,
    ConnectionOperationRequest, ConnectionOperationResponse, ConnectionStartRequest,
    ConnectionStartResponse, Device, EgressMode, Layer, LeaseStatus, OperationReconcileRequest,
    OperationReconcileResponse, OperationState, PeerBinding, Platform, ProbeResult,
    RedundantStopRequest, RouteMode, TicConnectionMode, UpdateState,
};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::sync::Notify;

// Models the authenticated IPC boundary: dropping an in-flight access request
// closes its channel (client-container::ipc::transport::RequestLifetime).
// Keep that fail-closed property; local Stop must not cancel access issuance.
struct DropSensitiveAuth {
    inner: Arc<dyn nelomai_client_core::RuntimeAuthProvider>,
    blocked: AtomicBool,
    closed: AtomicBool,
}
struct CancelAccessOnDrop<'a>(&'a AtomicBool);
impl Drop for CancelAccessOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
#[async_trait]
impl nelomai_client_core::RuntimeAuthProvider for DropSensitiveAuth {
    async fn start_bootstrap(&self, _: &AccessSnapshot) -> Result<Option<Bootstrap>, CoreError> {
        let guard = CancelAccessOnDrop(&self.closed);
        tokio::task::yield_now().await;
        std::mem::forget(guard);
        let mut value = bootstrap();
        value.request_id = "from-common".into();
        Ok(Some(value))
    }

    async fn state(&self) -> Result<nelomai_client_api::RuntimeAuthState, CoreError> {
        self.inner.state().await
    }
    async fn login(
        &self,
        request: nelomai_client_api::RuntimeLogin,
    ) -> Result<AccessSnapshot, CoreError> {
        self.inner.login(request).await
    }
    async fn logout(&self) -> Result<(), CoreError> {
        self.inner.logout().await
    }
    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::StartCancelled);
        }
        if self.blocked.load(Ordering::SeqCst) {
            let _request = CancelAccessOnDrop(&self.closed);
            std::future::pending::<()>().await;
        }
        self.inner.access(stale).await
    }
}

// Hold a real owner response, not its storage/auth work, to exercise the
// foreground/native race at the asynchronous IPC boundary.
struct HeldCleanupAuth {
    inner: Arc<dyn nelomai_client_core::RuntimeAuthProvider>,
    hold_refresh: bool,
    entered: Notify,
    release: Notify,
    completed: AtomicUsize,
}

#[async_trait]
impl nelomai_client_core::RuntimeAuthProvider for HeldCleanupAuth {
    async fn state(&self) -> Result<nelomai_client_api::RuntimeAuthState, CoreError> {
        self.inner.state().await
    }
    async fn login(
        &self,
        request: nelomai_client_api::RuntimeLogin,
    ) -> Result<AccessSnapshot, CoreError> {
        self.inner.login(request).await
    }
    async fn logout(&self) -> Result<(), CoreError> {
        self.inner.logout().await
    }
    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        let snapshot = self.inner.access(stale).await?;
        if stale.is_some() == self.hold_refresh {
            self.entered.notify_one();
            self.release.notified().await;
            self.completed.fetch_add(1, Ordering::SeqCst);
        }
        Ok(snapshot)
    }
}

struct MemoryStore(Mutex<Option<StoredAuth>>);

impl MemoryStore {
    fn new(auth: StoredAuth) -> Self {
        Self(Mutex::new(Some(auth)))
    }
}

struct FailingSaveStore(Mutex<Option<StoredAuth>>);

impl FailingSaveStore {
    fn new(auth: StoredAuth) -> Self {
        Self(Mutex::new(Some(auth)))
    }
}

struct ToggleLoadStore {
    stored: Mutex<Option<StoredAuth>>,
    fail_load: AtomicBool,
}

struct RejectCompensationJournalOnceStore {
    stored: Mutex<Option<StoredAuth>>,
    reject_compensation_journal: AtomicBool,
}

impl RejectCompensationJournalOnceStore {
    fn new(auth: StoredAuth) -> Self {
        Self {
            stored: Mutex::new(Some(auth)),
            reject_compensation_journal: AtomicBool::new(true),
        }
    }
}

impl ToggleLoadStore {
    fn new(auth: StoredAuth) -> Self {
        Self {
            stored: Mutex::new(Some(auth)),
            fail_load: AtomicBool::new(false),
        }
    }
}

struct RejectDynamicCacheRemovalStore(Mutex<Option<StoredAuth>>);

impl RejectDynamicCacheRemovalStore {
    fn new(auth: StoredAuth) -> Self {
        Self(Mutex::new(Some(auth)))
    }
}

impl SecretStore for RejectDynamicCacheRemovalStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        let mut stored = self.0.lock().unwrap();
        let removes_existing_dynamic_cache = stored
            .as_ref()
            .is_some_and(|current| current.saved_connection.is_some())
            && auth.saved_connection.is_none();
        if removes_existing_dynamic_cache {
            return Err(StorageError::SplitTunnelStateLock);
        }
        *stored = Some(auth.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

impl SecretStore for FailingSaveStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, _auth: &StoredAuth) -> Result<(), StorageError> {
        Err(StorageError::SplitTunnelStateLock)
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

impl SecretStore for ToggleLoadStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        if self.fail_load.load(Ordering::SeqCst) {
            return Err(StorageError::SplitTunnelStateLock);
        }
        Ok(self.stored.lock().unwrap().clone())
    }

    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        *self.stored.lock().unwrap() = Some(auth.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.stored.lock().unwrap() = None;
        Ok(())
    }
}

impl SecretStore for RejectCompensationJournalOnceStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.stored.lock().unwrap().clone())
    }

    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        if auth.pending_compensation_stop.is_some()
            && self
                .reject_compensation_journal
                .swap(false, Ordering::SeqCst)
        {
            return Err(StorageError::SplitTunnelStateLock);
        }
        *self.stored.lock().unwrap() = Some(auth.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.stored.lock().unwrap() = None;
        Ok(())
    }
}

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
struct MemoryLogger(Mutex<Vec<CoreLogEvent>>);

#[tokio::test]
async fn native_owner_appearing_after_status_read_is_fenced_at_stop_execution() {
    let mut saved = auth();
    saved.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "old-ui-stop".into(),
        lease_id: "old-lease".into(),
        recovery_contract_version: Some(2),
        redundant_session_id: Some("20000000-0000-4000-8000-000000000001".into()),
        accept_warm: true,
        failure_code: None,
    });
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        Arc::new(MemoryStore::new(saved)),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let task = tokio::spawn({
        let core = core.clone();
        async move { core.stop().await }
    });
    tunnel.status_entered.notified().await;
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    tunnel.status_release.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert!(core.has_pending_stop_cleanup().unwrap());
}

#[tokio::test]
async fn native_owned_stop_projection_cannot_create_a_second_cleanup_owner() {
    let store = Arc::new(MemoryStore::new(auth()));
    let api = Arc::new(MockApi::new(0));
    let mut old = connection("old-lease");
    old.session_id = Some("20000000-0000-4000-8000-000000000001".into());
    *api.bootstrap_connection.lock().unwrap() = Some(old);
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(core.stop().await.is_err());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn old_stop_journal_cannot_stop_a_new_native_owner_or_guess_unreadable_ownership() {
    for unreadable in [false, true] {
        let mut saved = auth();
        saved.pending_compensation_stop = Some(StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "old-ui-stop".into(),
            lease_id: "old-lease".into(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some("20000000-0000-4000-8000-000000000001".into()),
            accept_warm: true,
            failure_code: None,
        });
        let store = Arc::new(MemoryStore::new(saved));
        let api = Arc::new(MockApi::new(0));
        let mut old = connection("old-lease");
        old.session_id = Some("20000000-0000-4000-8000-000000000001".into());
        *api.bootstrap_connection.lock().unwrap() = Some(old);
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store,
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        *tunnel.redundant_session_id.lock().unwrap() = Some("new-tile-session".into());
        tunnel.native_session_owned.store(true, Ordering::SeqCst);
        tunnel
            .redundant_ownership_unavailable
            .store(unreadable, Ordering::SeqCst);
        assert!(core.stop().await.is_err());
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
        assert!(core.has_pending_stop_cleanup().unwrap());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        // The old journal remains usable once the native owner has finished.
        tunnel.native_session_owned.store(false, Ordering::SeqCst);
        tunnel
            .redundant_ownership_unavailable
            .store(false, Ordering::SeqCst);
        *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
        core.stop().await.unwrap();
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert_eq!(
            api.redundant_stop_requests.lock().unwrap()[0].session_id,
            "20000000-0000-4000-8000-000000000001"
        );
    }
}

impl CoreLogger for MemoryLogger {
    fn record(&self, event: CoreLogEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct HeldStallStart {
    entered: Notify,
    release: Notify,
    finished: Notify,
    caller_closed: AtomicBool,
    accepted_before_reply: AtomicBool,
}

#[derive(Default)]
struct MemoryTunnel {
    link_pending: AtomicBool,
    rejected_start_operations: Mutex<Vec<String>>,
    start_operations: Mutex<Vec<String>>,
    starts: AtomicUsize,
    killswitch_supported: AtomicBool,
    killswitch_enforced: AtomicBool,
    killswitch_status_error: Mutex<Option<&'static str>>,
    fail_killswitch_arm: AtomicBool,
    fail_killswitch_release: AtomicBool,
    lose_killswitch_arm_reply: AtomicBool,
    lose_killswitch_release_reply: AtomicBool,
    healthy_killswitch_path: AtomicBool,
    async_stop_supported: AtomicBool,
    stops: AtomicUsize,
    fail_next_starts: AtomicUsize,
    start_failure_code: Mutex<Option<String>>,
    start_failure_status: Mutex<Option<TunnelStatus>>,
    take_native_ownership_on_start_failure: AtomicBool,
    hold_status_after_start_failure: AtomicBool,
    fail_next_stops: AtomicUsize,
    stop_failure_code: Mutex<Option<String>>,
    #[cfg(target_os = "macos")]
    hold_guarded_stop: AtomicBool,
    #[cfg(target_os = "macos")]
    guarded_stop_entered: Notify,
    #[cfg(target_os = "macos")]
    release_guarded_stop: Notify,
    #[cfg(target_os = "macos")]
    guarded_stop_stamps: Mutex<Vec<Option<i64>>>,
    #[cfg(target_os = "macos")]
    guarded_stops_dispatched: AtomicUsize,
    hold_next_stop: AtomicBool,
    stop_entered: Notify,
    stop_release: Notify,
    leave_running_on_start_failure: AtomicBool,
    leave_failed_on_start_failure: AtomicBool,
    start_delay_millis: AtomicU64,
    block_start: AtomicBool,
    start_release: Notify,
    status_failures: AtomicUsize,
    hold_next_status: AtomicBool,
    status_entered: Notify,
    status_release: Notify,
    metrics_supported: AtomicBool,
    metrics_calls: AtomicUsize,
    metric_successes_before_failures: AtomicUsize,
    metric_failures: AtomicUsize,
    fail_tunnel_on_metrics_error: AtomicBool,
    metrics_delay_millis: AtomicU64,
    block_metrics: AtomicBool,
    block_metrics_after_rebind: AtomicBool,
    blocked_metrics_calls: AtomicUsize,
    metrics_release: Notify,
    handshake_before_rebind: AtomicBool,
    handshake_after_rebind: AtomicBool,
    zero_handshake_before_rebind: AtomicBool,
    zero_handshake_after_rebind: AtomicBool,
    rebinds: AtomicUsize,
    rebind_supported: AtomicBool,
    rebind_failures: AtomicUsize,
    rebind_delay_millis: AtomicU64,
    block_rebind: AtomicBool,
    blocked_rebinds: AtomicUsize,
    rebind_release: Notify,
    #[cfg(target_os = "macos")]
    hold_next_native_rebind: AtomicBool,
    #[cfg(target_os = "macos")]
    native_rebind_entered: Notify,
    #[cfg(target_os = "macos")]
    rebind_guard: Mutex<Option<StallRebindGuard>>,
    #[cfg(target_os = "macos")]
    stall_start_wake_stamp: Arc<Mutex<Option<i64>>>,
    #[cfg(target_os = "macos")]
    hold_next_stall_start: Mutex<Option<Arc<HeldStallStart>>>,
    configuration: Mutex<Option<String>>,
    redundant_session_id: Mutex<Option<String>>,
    native_session_owned: AtomicBool,
    redundant_ownership_unavailable: AtomicBool,
    hold_next_ownership: AtomicBool,
    ownership_entered: Notify,
    standby_configuration: Mutex<Option<String>>,
    quick_connection: Mutex<Option<QuickConnection>>,
    quick_reconnect: Mutex<QuickReconnect>,
    options: Mutex<Option<TunnelOptions>>,
    status: Arc<Mutex<TunnelStatus>>,
    operation_events: Mutex<Option<Arc<Mutex<Vec<&'static str>>>>>,
}

#[async_trait]
impl TunnelController for MemoryTunnel {
    async fn desktop_killswitch_supported(&self) -> Result<bool, TunnelError> {
        Ok(self.killswitch_supported.load(Ordering::SeqCst))
    }

    async fn desktop_killswitch(
        &self,
        action: KillSwitchAction,
    ) -> Result<KillSwitchState, TunnelError> {
        assert!(self.killswitch_supported.load(Ordering::SeqCst));
        match action {
            KillSwitchAction::Status => {
                if let Some(code) = *self.killswitch_status_error.lock().unwrap() {
                    return Err(TunnelError::Backend(code.into()));
                }
            }
            KillSwitchAction::Arm => {
                assert_eq!(*self.status.lock().unwrap(), TunnelStatus::Running);
                if self.fail_killswitch_arm.swap(false, Ordering::SeqCst) {
                    return Err(TunnelError::Backend(
                        "desktop_killswitch_unconfirmed".into(),
                    ));
                }
                self.killswitch_enforced.store(true, Ordering::SeqCst);
                *self.killswitch_status_error.lock().unwrap() = None;
                if self.lose_killswitch_arm_reply.swap(false, Ordering::SeqCst) {
                    return Err(TunnelError::Backend(
                        "desktop_killswitch_unconfirmed".into(),
                    ));
                }
            }
            KillSwitchAction::Release => {
                if !self.healthy_killswitch_path.load(Ordering::SeqCst) {
                    assert_eq!(*self.status.lock().unwrap(), TunnelStatus::Stopped);
                }
                if self.fail_killswitch_release.swap(false, Ordering::SeqCst) {
                    return Err(TunnelError::Backend(
                        "desktop_killswitch_unconfirmed".into(),
                    ));
                }
                self.killswitch_enforced.store(false, Ordering::SeqCst);
                if self
                    .lose_killswitch_release_reply
                    .swap(false, Ordering::SeqCst)
                {
                    return Err(TunnelError::Backend("lost_release_reply".into()));
                }
            }
        }
        Ok(if self.killswitch_enforced.load(Ordering::SeqCst) {
            KillSwitchState::Enforced
        } else {
            KillSwitchState::Off
        })
    }

    async fn release_stopped_killswitch(&self) -> Result<(), TunnelError> {
        if *self.status.lock().unwrap() != TunnelStatus::Stopped {
            return Err(TunnelError::Backend(
                "desktop_killswitch_stop_unconfirmed".into(),
            ));
        }
        self.desktop_killswitch(KillSwitchAction::Release).await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn start_guarded(
        &self,
        request: TunnelStartRequest,
        guard: WakeDispatchGuard,
    ) -> Result<(), TunnelError> {
        let wake_stamp = self.stall_start_wake_stamp.clone();
        let can_dispatch = move || {
            let current_wake_stamp = *wake_stamp.lock().unwrap();
            guard.is_current()
                && (current_wake_stamp.is_none() || current_wake_stamp == guard.wake_stamp())
        };
        let held = self.hold_next_stall_start.lock().unwrap().take();
        let admitted = if let Some(held) = held {
            // Model the worker surviving cancellation of the transport waiter.
            let (reply, response) = tokio::sync::oneshot::channel();
            let worker = held.clone();
            let status = self.status.clone();
            tokio::spawn(async move {
                if worker.accepted_before_reply.load(Ordering::SeqCst) {
                    assert!(can_dispatch());
                    *status.lock().unwrap() = TunnelStatus::Starting;
                    worker.entered.notify_one();
                    worker.release.notified().await;
                    *status.lock().unwrap() = TunnelStatus::Running;
                    worker
                        .caller_closed
                        .store(reply.is_closed(), Ordering::SeqCst);
                    let _ = reply.send(true);
                    worker.finished.notify_one();
                    return;
                }
                worker.release.notified().await;
                let caller_closed = reply.is_closed();
                worker.caller_closed.store(caller_closed, Ordering::SeqCst);
                let _ = reply.send(!caller_closed && can_dispatch());
                worker.finished.notify_one();
            });
            if !held.accepted_before_reply.load(Ordering::SeqCst) {
                held.entered.notify_one();
            }
            response.await.unwrap()
        } else {
            can_dispatch()
        };
        if !admitted {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.start_for_restart(request).await
    }

    #[cfg(target_os = "macos")]
    async fn stop_if_unowned_guarded(
        &self,
        mut guard: WakeDispatchGuard,
    ) -> Result<(), TunnelError> {
        self.guarded_stop_stamps
            .lock()
            .unwrap()
            .push(guard.wake_stamp());
        if self.hold_guarded_stop.swap(false, Ordering::SeqCst) {
            self.guarded_stop_entered.notify_one();
            let revoked = guard
                .take_cancellation()
                .expect("queued automatic Stop must be revocable");
            tokio::select! {
                _ = revoked => return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into())),
                _ = self.release_guarded_stop.notified() => {}
            }
        }
        let native_wake = *self.stall_start_wake_stamp.lock().unwrap();
        if !guard.is_current() || native_wake.is_some() && native_wake != guard.wake_stamp() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.guarded_stops_dispatched.fetch_add(1, Ordering::SeqCst);
        self.stop_if_unowned().await
    }

    async fn start_for_attempt(
        &self,
        request: TunnelStartRequest,
        operation_id: &str,
    ) -> Result<(), TunnelError> {
        self.start_operations
            .lock()
            .unwrap()
            .push(operation_id.into());
        self.start(request).await
    }

    async fn stop_failed_start(&self, operation_id: &str) -> Result<(), TunnelError> {
        self.rejected_start_operations
            .lock()
            .unwrap()
            .push(operation_id.into());
        if !matches!(self.status().await, Ok(TunnelStatus::Stopped)) {
            self.stop_if_unowned().await?;
        }
        Ok(())
    }

    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        if self.owns_redundant_session().await? {
            return Err(TunnelError::Backend("native_owned".into()));
        }
        self.stop().await
    }

    async fn owns_redundant_session(&self) -> Result<bool, TunnelError> {
        if self.hold_next_ownership.swap(false, Ordering::SeqCst) {
            self.ownership_entered.notify_one();
            std::future::pending::<()>().await;
        }
        if self.redundant_ownership_unavailable.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("owner_unreadable".into()));
        }
        Ok(self.native_session_owned.load(Ordering::SeqCst))
    }

    async fn start(&self, request: TunnelStartRequest) -> Result<(), TunnelError> {
        if request.protect_start {
            self.killswitch_enforced.store(true, Ordering::SeqCst);
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        *self.quick_connection.lock().unwrap() = request.quick_connection.clone();
        *self.quick_reconnect.lock().unwrap() = request.quick_reconnect;
        if let Some(redundancy) = request.redundancy.as_ref() {
            self.async_stop_supported
                .store(redundancy.async_stop_v1, Ordering::SeqCst);
            *self.redundant_session_id.lock().unwrap() = Some(redundancy.session_id.clone());
            *self.standby_configuration.lock().unwrap() = redundancy
                .standby
                .as_ref()
                .map(|standby| standby.configuration.expose().to_string());
        }
        if self.block_start.load(Ordering::SeqCst) {
            self.start_release.notified().await;
        }
        let delay_millis = self.start_delay_millis.load(Ordering::SeqCst);
        if delay_millis > 0 {
            tokio::time::sleep(Duration::from_millis(delay_millis)).await;
        }
        if self
            .fail_next_starts
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            if self
                .take_native_ownership_on_start_failure
                .load(Ordering::SeqCst)
            {
                self.native_session_owned.store(true, Ordering::SeqCst);
            }
            if self.hold_status_after_start_failure.load(Ordering::SeqCst) {
                self.hold_next_status.store(true, Ordering::SeqCst);
            }
            *self.status.lock().unwrap() =
                if let Some(status) = *self.start_failure_status.lock().unwrap() {
                    status
                } else if self.leave_running_on_start_failure.load(Ordering::SeqCst) {
                    TunnelStatus::Running
                } else if self.leave_failed_on_start_failure.load(Ordering::SeqCst) {
                    TunnelStatus::Failed
                } else {
                    TunnelStatus::Stopped
                };
            return Err(TunnelError::Backend(
                self.start_failure_code
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "test_start_failed".to_string()),
            ));
        }
        *self.configuration.lock().unwrap() = Some(request.configuration.expose().to_string());
        *self.options.lock().unwrap() = Some(request.options);
        *self.status.lock().unwrap() = TunnelStatus::Running;
        Ok(())
    }

    async fn stop(&self) -> Result<(), TunnelError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.hold_next_stop.swap(false, Ordering::SeqCst) {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
        }
        if let Some(events) = self.operation_events.lock().unwrap().as_ref() {
            events.lock().unwrap().push("local_stop");
        }
        if self
            .fail_next_stops
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(TunnelError::Backend(
                self.stop_failure_code
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "test_stop_failed".to_string()),
            ));
        }
        *self.status.lock().unwrap() = TunnelStatus::Stopped;
        Ok(())
    }

    async fn status_with_readiness(&self) -> Result<(TunnelStatus, bool), TunnelError> {
        let status = self.status().await?;
        Ok((
            status,
            status == TunnelStatus::Running && !self.link_pending.load(Ordering::SeqCst),
        ))
    }

    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        if self
            .status_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(TunnelError::Backend("service_unavailable".to_string()));
        }
        let status = *self.status.lock().unwrap();
        if self.hold_next_status.swap(false, Ordering::SeqCst) {
            self.status_entered.notify_one();
            self.status_release.notified().await;
        }
        Ok(status)
    }

    async fn rebind_udp(&self) -> Result<bool, TunnelError> {
        self.rebinds.fetch_add(1, Ordering::SeqCst);
        if self.block_rebind.load(Ordering::SeqCst) {
            self.blocked_rebinds.fetch_add(1, Ordering::SeqCst);
            self.rebind_release.notified().await;
        }
        let delay_millis = self.rebind_delay_millis.load(Ordering::SeqCst);
        if delay_millis > 0 {
            tokio::time::sleep(Duration::from_millis(delay_millis)).await;
        }
        if self
            .rebind_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(TunnelError::Backend("test_rebind_failed".to_string()));
        }
        Ok(self.rebind_supported.load(Ordering::SeqCst))
    }

    #[cfg(target_os = "macos")]
    async fn rebind_udp_for_stall(&self, guard: StallRebindGuard) -> Result<bool, TunnelError> {
        if self.hold_next_native_rebind.swap(false, Ordering::SeqCst) {
            self.native_rebind_entered.notify_one();
            self.rebind_release.notified().await;
            if !guard.is_current() {
                return Err(TunnelError::Backend("udp_rebind_cancelled".into()));
            }
        }
        *self.rebind_guard.lock().unwrap() = Some(guard);
        self.rebind_udp().await
    }

    async fn metrics(&self, _probe: bool) -> Result<Option<TunnelMetrics>, TunnelError> {
        self.metrics_calls.fetch_add(1, Ordering::SeqCst);
        let rebound = self.rebinds.load(Ordering::SeqCst) > 0;
        if self.block_metrics.load(Ordering::SeqCst)
            || rebound && self.block_metrics_after_rebind.load(Ordering::SeqCst)
        {
            self.blocked_metrics_calls.fetch_add(1, Ordering::SeqCst);
            self.metrics_release.notified().await;
        }
        let delay_millis = self.metrics_delay_millis.load(Ordering::SeqCst);
        if delay_millis > 0 {
            tokio::time::sleep(Duration::from_millis(delay_millis)).await;
        }
        let forced_success = self
            .metric_successes_before_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok();
        if !forced_success
            && self
                .metric_failures
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
        {
            if self.fail_tunnel_on_metrics_error.load(Ordering::SeqCst) {
                *self.status.lock().unwrap() = TunnelStatus::Failed;
            }
            return Err(TunnelError::Backend("test_metrics_failed".to_string()));
        }
        if !self.metrics_supported.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let established = if rebound {
            self.handshake_after_rebind.load(Ordering::SeqCst)
        } else {
            self.handshake_before_rebind.load(Ordering::SeqCst)
        };
        let zero_handshake = if rebound {
            self.zero_handshake_after_rebind.load(Ordering::SeqCst)
        } else {
            self.zero_handshake_before_rebind.load(Ordering::SeqCst)
        };
        Ok(Some(TunnelMetrics {
            latest_handshake_epoch_millis: if self.healthy_killswitch_path.load(Ordering::SeqCst) {
                Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64,
                )
            } else if established {
                Some(1)
            } else if zero_handshake {
                Some(0)
            } else {
                None
            },
            ..TunnelMetrics::default()
        }))
    }
}

struct MockApi {
    stop_response_override: Mutex<Option<Connection>>,
    redundant_stop_responses: Mutex<VecDeque<Result<Connection, CoreApiError>>>,
    async_stop_responses: Mutex<VecDeque<serde_json::Value>>,
    accept_async_stop: AtomicBool,
    transport_resets: AtomicUsize,
    fail_transport_reset: AtomicBool,
    refresh_calls: AtomicUsize,
    refresh_completions: AtomicUsize,
    start_calls: AtomicUsize,
    hold_start: AtomicBool,
    start_seen: Notify,
    release_start: Notify,
    hold_restore: AtomicBool,
    restore_entered: Notify,
    restore_release: Notify,
    start_failures: AtomicUsize,
    start_errors: Mutex<VecDeque<CoreApiError>>,
    start_requests: Mutex<Vec<ConnectionStartRequest>>,
    operation_ids: Mutex<Vec<String>>,
    stop_calls: AtomicUsize,
    hold_stop: AtomicBool,
    stop_seen: Notify,
    release_stop: Notify,
    stop_errors: Mutex<VecDeque<CoreApiError>>,
    redundant_stop_calls: AtomicUsize,
    redundant_stop_requests: Mutex<Vec<RedundantStopRequest>>,
    desktop_role_responses: Mutex<VecDeque<nelomai_contracts::RedundantRoleResponse>>,
    desktop_acquire_responses: Mutex<VecDeque<nelomai_contracts::RedundantStandbyAcquireResponse>>,
    desktop_acquire_errors: Mutex<VecDeque<CoreApiError>>,
    desktop_acquire_block: AtomicBool,
    desktop_acquire_entered: Notify,
    desktop_acquire_release: Notify,
    desktop_acquire_requests: Mutex<Vec<nelomai_contracts::RedundantStandbyAcquireRequest>>,
    desktop_commit_responses: Mutex<VecDeque<nelomai_contracts::RedundantSessionResponse>>,
    desktop_role_block: AtomicBool,
    desktop_role_calls: AtomicUsize,
    desktop_role_required_transport_resets: AtomicUsize,
    stop_failures: AtomicUsize,
    stop_error: Mutex<Option<CoreApiError>>,
    stop_apply_then_fail_once: AtomicBool,
    applied_stop_replays_as_released: AtomicBool,
    stop_operation_ids: Mutex<Vec<String>>,
    stop_failure_codes: Mutex<Vec<Option<String>>>,
    stop_as_released: AtomicBool,
    stop_as_failed: AtomicBool,
    server_observed_handshake: AtomicBool,
    bootstrap_fails: AtomicBool,
    bootstrap_error: Mutex<Option<CoreApiError>>,
    hold_bootstrap: AtomicBool,
    bootstrap_entered: Notify,
    release_bootstrap: Notify,
    reject_stale_bootstrap: AtomicBool,
    reject_stale_start: AtomicBool,
    reject_stale_stop: AtomicBool,
    pinned_start: AtomicBool,
    awg3_start: AtomicBool,
    warm_start: AtomicBool,
    redundant_start: AtomicBool,
    async_stop_start: AtomicBool,
    invalidated_start_lease_ids: Mutex<Option<Vec<String>>>,
    desktop_endpoint_override: Mutex<Option<String>>,
    mismatched_egress: AtomicBool,
    start_lease_override: Mutex<Option<String>>,
    bootstrap_connection: Mutex<Option<Connection>>,
    bootstrap_binding_without_connection: AtomicBool,
    bootstrap_reply: Mutex<Option<Bootstrap>>,
    pin_calls: AtomicUsize,
    hold_pin: AtomicBool,
    pin_entered: Notify,
    pin_release: Notify,
    unpin_calls: AtomicUsize,
    pin_fails: AtomicBool,
    reconcile_requests: Mutex<Vec<OperationReconcileRequest>>,
    reconcile_responses: Mutex<VecDeque<OperationReconcileResponse>>,
    reconcile_outcomes: Mutex<VecDeque<Result<OperationReconcileResponse, CoreApiError>>>,
    background_token_calls: AtomicUsize,
    reconcile_access_tokens: Mutex<Vec<String>>,
    reconcile_errors: Mutex<VecDeque<CoreApiError>>,
    reconcile_seen: Notify,
    hold_reconcile: AtomicBool,
    release_reconcile: Notify,
    operation_events: Mutex<Option<Arc<Mutex<Vec<&'static str>>>>>,
}

impl MockApi {
    fn new(start_failures: usize) -> Self {
        Self {
            stop_response_override: Mutex::new(None),
            redundant_stop_responses: Mutex::new(VecDeque::new()),
            async_stop_responses: Mutex::new(VecDeque::new()),
            accept_async_stop: AtomicBool::new(false),
            transport_resets: AtomicUsize::new(0),
            fail_transport_reset: AtomicBool::new(false),
            refresh_calls: AtomicUsize::new(0),
            refresh_completions: AtomicUsize::new(0),
            start_calls: AtomicUsize::new(0),
            hold_start: AtomicBool::new(false),
            start_seen: Notify::new(),
            release_start: Notify::new(),
            hold_restore: AtomicBool::new(false),
            restore_entered: Notify::new(),
            restore_release: Notify::new(),
            start_failures: AtomicUsize::new(start_failures),
            start_errors: Mutex::new(VecDeque::new()),
            start_requests: Mutex::new(Vec::new()),
            operation_ids: Mutex::new(Vec::new()),
            stop_calls: AtomicUsize::new(0),
            hold_stop: AtomicBool::new(false),
            stop_seen: Notify::new(),
            release_stop: Notify::new(),
            stop_errors: Mutex::new(VecDeque::new()),
            redundant_stop_calls: AtomicUsize::new(0),
            redundant_stop_requests: Mutex::new(Vec::new()),
            desktop_role_responses: Mutex::new(VecDeque::new()),
            desktop_acquire_responses: Mutex::new(VecDeque::new()),
            desktop_acquire_errors: Mutex::new(VecDeque::new()),
            desktop_acquire_block: AtomicBool::new(false),
            desktop_acquire_entered: Notify::new(),
            desktop_acquire_release: Notify::new(),
            desktop_acquire_requests: Mutex::new(Vec::new()),
            desktop_commit_responses: Mutex::new(VecDeque::new()),
            desktop_role_block: AtomicBool::new(false),
            desktop_role_calls: AtomicUsize::new(0),
            desktop_role_required_transport_resets: AtomicUsize::new(0),
            stop_failures: AtomicUsize::new(0),
            stop_error: Mutex::new(None),
            stop_apply_then_fail_once: AtomicBool::new(false),
            applied_stop_replays_as_released: AtomicBool::new(false),
            stop_operation_ids: Mutex::new(Vec::new()),
            stop_failure_codes: Mutex::new(Vec::new()),
            stop_as_released: AtomicBool::new(false),
            stop_as_failed: AtomicBool::new(false),
            server_observed_handshake: AtomicBool::new(false),
            bootstrap_fails: AtomicBool::new(false),
            bootstrap_error: Mutex::new(None),
            hold_bootstrap: AtomicBool::new(false),
            bootstrap_entered: Notify::new(),
            release_bootstrap: Notify::new(),
            reject_stale_bootstrap: AtomicBool::new(false),
            reject_stale_start: AtomicBool::new(false),
            reject_stale_stop: AtomicBool::new(false),
            pinned_start: AtomicBool::new(false),
            awg3_start: AtomicBool::new(false),
            warm_start: AtomicBool::new(false),
            redundant_start: AtomicBool::new(false),
            async_stop_start: AtomicBool::new(false),
            invalidated_start_lease_ids: Mutex::new(Some(Vec::new())),
            desktop_endpoint_override: Mutex::new(None),
            mismatched_egress: AtomicBool::new(false),
            start_lease_override: Mutex::new(None),
            bootstrap_connection: Mutex::new(None),
            bootstrap_binding_without_connection: AtomicBool::new(false),
            bootstrap_reply: Mutex::new(None),
            pin_calls: AtomicUsize::new(0),
            hold_pin: AtomicBool::new(false),
            pin_entered: Notify::new(),
            pin_release: Notify::new(),
            unpin_calls: AtomicUsize::new(0),
            pin_fails: AtomicBool::new(false),
            reconcile_requests: Mutex::new(Vec::new()),
            reconcile_responses: Mutex::new(VecDeque::new()),
            reconcile_outcomes: Mutex::new(VecDeque::new()),
            background_token_calls: AtomicUsize::new(0),
            reconcile_access_tokens: Mutex::new(Vec::new()),
            reconcile_errors: Mutex::new(VecDeque::new()),
            reconcile_seen: Notify::new(),
            hold_reconcile: AtomicBool::new(false),
            release_reconcile: Notify::new(),
            operation_events: Mutex::new(None),
        }
    }
}

#[async_trait]
impl CoreApi for MockApi {
    fn reset_transport(&self) -> Result<(), CoreApiError> {
        self.transport_resets.fetch_add(1, Ordering::SeqCst);
        if self.fail_transport_reset.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        Ok(())
    }

    async fn bootstrap(&self, access_token: &AccessSnapshot) -> Result<Bootstrap, CoreApiError> {
        if let Some(error) = self.bootstrap_error.lock().unwrap().clone() {
            return Err(error);
        }
        if self.hold_bootstrap.load(Ordering::SeqCst) {
            self.bootstrap_entered.notify_one();
            self.release_bootstrap.notified().await;
        }
        if self.reject_stale_bootstrap.load(Ordering::SeqCst)
            && access_token.access_token() == "stale-access"
        {
            return Err(CoreApiError::Unauthorized);
        }
        if self.bootstrap_fails.load(Ordering::SeqCst) {
            return Err(CoreApiError::Retryable);
        }
        let mut response = bootstrap();
        response.connection = self.bootstrap_connection.lock().unwrap().clone();
        if response.connection.is_some()
            || self
                .bootstrap_binding_without_connection
                .load(Ordering::SeqCst)
        {
            response.binding = Some(PeerBinding {
                id: "binding-1".to_string(),
                peer_id: "peer-1".to_string(),
                preference_revision: None,
                interface_id: "interface-1".to_string(),
                interface_name: "Основной".to_string(),
                slot: 1,
                preferred_layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
            });
        }
        Ok(self
            .bootstrap_reply
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(response))
    }

    async fn background_token(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<BackgroundTokenResponse, CoreApiError> {
        self.background_token_calls.fetch_add(1, Ordering::SeqCst);
        Ok(BackgroundTokenResponse {
            api_version: ApiVersion::V1,
            request_id: "background-token-request".to_string(),
            token: "background-token".to_string(),
            expires_in: 3_600,
        })
    }

    async fn reconcile_operation(
        &self,
        access_token: &AccessSnapshot,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        self.reconcile_access_tokens
            .lock()
            .unwrap()
            .push(access_token.access_token().into());
        self.reconcile_requests
            .lock()
            .unwrap()
            .push(request.clone());
        self.reconcile_seen.notify_one();
        if self.hold_reconcile.load(Ordering::SeqCst) {
            self.release_reconcile.notified().await;
        }
        if let Some(outcome) = self.reconcile_outcomes.lock().unwrap().pop_front() {
            return outcome;
        }
        if let Some(error) = self.reconcile_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        Ok(self
            .reconcile_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| cleanup_reconciliation(OperationState::Cancelled)))
    }

    async fn reconcile_background_operation(
        &self,
        _background_token: &str,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        self.reconcile_requests
            .lock()
            .unwrap()
            .push(request.clone());
        Ok(self
            .reconcile_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "reconcile-request".to_string(),
                state: OperationState::Cancelled,
                cancel_requested: true,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: None,
                lease_status: None,
                retry_count: 0,
                next_attempt_at: None,
            }))
    }

    async fn start_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        if self.hold_restore.load(Ordering::SeqCst) {
            self.restore_entered.notify_one();
            self.restore_release.notified().await;
        }
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.start_requests.lock().unwrap().push(request.clone());
        self.operation_ids
            .lock()
            .unwrap()
            .push(request.operation_id.clone());
        self.start_seen.notify_one();
        if self.hold_start.load(Ordering::SeqCst) {
            self.release_start.notified().await;
        }
        if self.reject_stale_start.load(Ordering::SeqCst)
            && access_token.access_token() == "stale-access"
        {
            return Err(CoreApiError::Unauthorized);
        }
        if let Some(error) = self.start_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        if self
            .start_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_sub(1)
            })
            .is_ok()
        {
            return Err(CoreApiError::Retryable);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let lease_id = self
            .start_lease_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| request.operation_id.clone());
        let mut response = start_response(&lease_id);
        if self.awg3_start.load(Ordering::SeqCst) {
            response.configuration = awg3_configuration("tunnel-secret");
        }
        response.connection.layer = request.layer;
        response.connection.tic_connection_mode = request.tic_connection_mode;
        response.connection.route_mode = request.route_mode;
        if !self.mismatched_egress.load(Ordering::SeqCst) {
            response.connection.egress_mode = request.egress_mode;
        }
        response.connection.pool_id = (request.tic_connection_mode == TicConnectionMode::Dynamic)
            .then(|| "pool-test".to_string());
        response.connection.pinned = self.pinned_start.load(Ordering::SeqCst);
        if self.warm_start.load(Ordering::SeqCst) {
            response.connection.status = LeaseStatus::Warm;
        }
        if self.redundant_start.load(Ordering::SeqCst) {
            response = serde_json::from_str(include_str!(
                "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
            ))
            .unwrap();
            if request.reserve_enabled == Some(false) {
                let single = response.redundancy.as_mut().unwrap();
                single.state = nelomai_contracts::RedundancyState::Disabled;
                single.standby = None;
                single.standby_desired = false;
                response.health_probe = None;
            }
            response.redundancy.as_mut().unwrap().async_stop_v1 =
                self.async_stop_start.load(Ordering::SeqCst);
            response.redundancy.as_mut().unwrap().invalidated_lease_ids =
                self.invalidated_start_lease_ids.lock().unwrap().clone();
            // The shared wire fixture omits native AWG markers. Desktop also
            // validates that the advertised transport matches the configuration.
            let endpoint = self
                .desktop_endpoint_override
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "192.0.2.4:20004".into());
            let awg = format!("HeaderProtectionKey = synthetic\nContentPaddingAddition = 1\n[Peer]\nPublicKey = synthetic\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n");
            response.configuration.push_str(&awg);
            if let Some(standby) = response
                .redundancy
                .as_mut()
                .and_then(|r| r.standby.as_mut())
            {
                standby.configuration.push_str(&awg);
            }
        }
        Ok(response)
    }

    async fn stop_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(events) = self.operation_events.lock().unwrap().as_ref() {
            events.lock().unwrap().push("panel_stop");
        }
        self.stop_operation_ids
            .lock()
            .unwrap()
            .push(request.operation_id.clone());
        self.stop_failure_codes
            .lock()
            .unwrap()
            .push(request.failure_code.clone());
        self.stop_seen.notify_one();
        if self.hold_stop.load(Ordering::SeqCst) {
            self.release_stop.notified().await;
        }
        if let Some(error) = self.stop_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        if self.reject_stale_stop.load(Ordering::SeqCst)
            && access_token.access_token() == "stale-access"
        {
            return Err(CoreApiError::Unauthorized);
        }
        if self.stop_apply_then_fail_once.swap(false, Ordering::SeqCst) {
            *self.bootstrap_connection.lock().unwrap() = None;
            if self.applied_stop_replays_as_released.load(Ordering::SeqCst) {
                self.stop_as_released.store(true, Ordering::SeqCst);
            }
            return Err(CoreApiError::Retryable);
        }
        if let Some(error) = self.stop_error.lock().unwrap().clone() {
            return Err(error);
        }
        if self
            .stop_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_sub(1)
            })
            .is_ok()
        {
            return Err(CoreApiError::Retryable);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let last_start_mode = self
            .start_requests
            .lock()
            .unwrap()
            .last()
            .map(|start| start.tic_connection_mode);
        if let Some(connection) = self.stop_response_override.lock().unwrap().clone() {
            return Ok(ConnectionOperationResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "req-stop".into(),
                connection,
            });
        }
        let fixed_personal = !self.pinned_start.load(Ordering::SeqCst)
            && last_start_mode == Some(TicConnectionMode::Personal);
        let dynamic_handshake_failure = request.failure_code.as_deref()
            == Some("tunnel_handshake_timeout")
            && !self.pinned_start.load(Ordering::SeqCst)
            && !self.server_observed_handshake.load(Ordering::SeqCst)
            && last_start_mode == Some(TicConnectionMode::Dynamic);
        Ok(ConnectionOperationResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "req-stop".to_string(),
            connection: Connection {
                lease_id: request.lease_id.clone(),
                pinned: self.pinned_start.load(Ordering::SeqCst),
                status: if request.failure_code.as_deref() == Some("tunnel_data_plane_stalled") {
                    LeaseStatus::Failed
                } else if self.stop_as_released.load(Ordering::SeqCst) {
                    LeaseStatus::Released
                } else if self.stop_as_failed.load(Ordering::SeqCst) || dynamic_handshake_failure {
                    LeaseStatus::Failed
                } else if fixed_personal {
                    if request.failure_code.as_deref() == Some("tunnel_handshake_timeout") {
                        LeaseStatus::Failed
                    } else {
                        LeaseStatus::Released
                    }
                } else {
                    LeaseStatus::Warm
                },
                stopped_at: Some("2026-07-26T10:00:00Z".to_string()),
                ..connection(&request.lease_id)
            },
        })
    }

    async fn report_redundant_role(
        &self,
        _: &AccessSnapshot,
        request: &nelomai_contracts::RedundantRoleRequest,
    ) -> Result<nelomai_contracts::RedundantRoleResponse, CoreApiError> {
        self.desktop_role_calls.fetch_add(1, Ordering::SeqCst);
        if self.transport_resets.load(Ordering::SeqCst)
            < self
                .desktop_role_required_transport_resets
                .load(Ordering::SeqCst)
        {
            return Err(CoreApiError::Retryable);
        }
        if self.desktop_role_block.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let response = self
            .desktop_role_responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(CoreApiError::Retryable)?;
        assert_eq!(request.active_lease_id, response.local_active_lease_id);
        assert!(
            response.session.role_generation == request.expected_role_generation
                || response.session.role_generation == request.expected_role_generation + 1
        );
        Ok(response)
    }

    async fn acquire_redundant_standby(
        &self,
        _: &AccessSnapshot,
        request: &nelomai_contracts::RedundantStandbyAcquireRequest,
    ) -> Result<nelomai_contracts::RedundantStandbyAcquireResponse, CoreApiError> {
        self.desktop_acquire_requests
            .lock()
            .unwrap()
            .push(request.clone());
        if self.desktop_acquire_block.load(Ordering::SeqCst) {
            self.desktop_acquire_entered.notify_one();
            self.desktop_acquire_release.notified().await;
        }
        if let Some(error) = self.desktop_acquire_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        self.desktop_acquire_responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(CoreApiError::Retryable)
    }
    async fn commit_redundant_candidate(
        &self,
        _: &AccessSnapshot,
        request: &nelomai_contracts::RedundantCandidateCommitRequest,
    ) -> Result<nelomai_contracts::RedundantSessionResponse, CoreApiError> {
        let response = self
            .desktop_commit_responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(CoreApiError::Retryable)?;
        assert_eq!(
            response.session.membership_generation,
            request.expected_membership_generation + 1
        );
        Ok(response)
    }

    async fn stop_redundant_connection(
        &self,
        _access_token: &AccessSnapshot,
        request: &RedundantStopRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.redundant_stop_calls.fetch_add(1, Ordering::SeqCst);
        self.redundant_stop_requests
            .lock()
            .unwrap()
            .push(request.clone());
        self.stop_seen.notify_one();
        if self.hold_stop.load(Ordering::SeqCst) {
            self.release_stop.notified().await;
        }
        if let Some(response) = self.async_stop_responses.lock().unwrap().pop_front() {
            return serde_json::from_value(response).map_err(|_| CoreApiError::Retryable);
        }
        if let Some(result) = self.redundant_stop_responses.lock().unwrap().pop_front() {
            return result.map(|connection| ConnectionOperationResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "req-redundant-stop".to_string(),
                connection,
            });
        }
        if self.accept_async_stop.load(Ordering::SeqCst) && request.background_cleanup {
            let mut active = connection(&request.lease_id);
            active.session_id = Some(request.session_id.clone());
            return Ok(ConnectionOperationResponse {
                stop_acceptance: Some(nelomai_contracts::StopAcceptance {
                    operation_id: request.operation_id.clone(),
                    session_id: request.session_id.clone(),
                    lease_id: request.lease_id.clone(),
                    accepted: true,
                    cleanup_pending: true,
                }),
                api_version: ApiVersion::V1,
                request_id: "accepted-restored-stop".into(),
                connection: active,
            });
        }
        Ok(ConnectionOperationResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "req-redundant-stop".to_string(),
            connection: Connection {
                status: LeaseStatus::Released,
                stopped_at: Some("2026-09-01T10:00:00Z".to_string()),
                ..connection(&request.lease_id)
            },
        })
    }

    async fn pin_stray(
        &self,
        _access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.pin_calls.fetch_add(1, Ordering::SeqCst);
        if self.hold_pin.load(Ordering::SeqCst) {
            self.pin_entered.notify_one();
            self.pin_release.notified().await;
        }
        if self.pin_fails.load(Ordering::SeqCst) {
            return Err(CoreApiError::Rejected {
                code: "connection_not_pinnable".to_string(),
                message: "Подключение нельзя закрепить.".to_string(),
                retry_after_seconds: None,
            });
        }
        Ok(ConnectionOperationResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "req-pin".to_string(),
            connection: Connection {
                pinned: true,
                ..connection(&request.lease_id)
            },
        })
    }

    async fn unpin_stray(
        &self,
        _access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        self.unpin_calls.fetch_add(1, Ordering::SeqCst);
        if self.hold_pin.load(Ordering::SeqCst) {
            self.pin_entered.notify_one();
            self.pin_release.notified().await;
        }
        Ok(ConnectionOperationResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "req-unpin".to_string(),
            connection: Connection {
                status: LeaseStatus::Warm,
                stopped_at: Some("2026-07-26T10:00:00Z".to_string()),
                ..connection(&request.lease_id)
            },
        })
    }
}

fn auth() -> StoredAuth {
    let mut auth = StoredAuth::new_install();
    auth.access_token = Some("stale-access".to_string());
    auth.refresh_token = Some("refresh-secret".to_string());
    auth
}

fn token_response(access_token: &str, refresh_token: &str) -> TokenResponse {
    TokenResponse {
        api_version: ApiVersion::V1,
        request_id: "req-auth".to_string(),
        token_type: "bearer".to_string(),
        access_token: access_token.to_string(),
        access_expires_in: 900,
        refresh_token: refresh_token.to_string(),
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
    }
}

fn connection(lease_id: &str) -> Connection {
    Connection {
        lease_id: lease_id.to_string(),
        session_id: None,
        async_stop_v1: false,
        pool_id: None,
        layer: Layer::Stray,
        transport_protocol: Default::default(),
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        status: LeaseStatus::Issued,
        pinned: false,
        stopped_at: None,
    }
}

fn start_response(lease_id: &str) -> ConnectionStartResponse {
    ConnectionStartResponse {
        api_version: ApiVersion::V1,
        request_id: "req-start".to_string(),
        connection: connection(lease_id),
        configuration: "[Interface]\nPrivateKey = tunnel-secret\n".to_string(),
        health_probe: None,
        reused: false,
        redundancy: None,
    }
}

fn awg3_configuration(private_key: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {private_key}\nHeaderProtectionKey = test\nContentPaddingAddition = 0-32\n"
    )
}

fn bootstrap() -> Bootstrap {
    Bootstrap {
        api_version: ApiVersion::V1,
        request_id: "req-bootstrap".to_string(),
        access: Access {
            state: AccessState::Active,
            can_login: true,
            can_connect: true,
            expires_at: None,
        },
        device: Device {
            id: "device-1".to_string(),
            name: "Mac".to_string(),
            platform: Platform::Macos,
        },
        binding: None,
        connection: None,
        pinned_stray: None,
        defaults: BootstrapDefaults {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
        },
        update: UpdateState {
            current_version: Some("0.1.0".to_string()),
            minimum_version: None,
            update_available: false,
            required: false,
            release_notes: None,
        },
        capabilities: None,
    }
}

fn options() -> ConnectOptions {
    ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn desktop_reserve_refuses_an_old_helper_before_issuing_a_server_lease() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    let error = core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Tunnel(code) if code == "desktop_redundancy_unsupported"));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[derive(Default)]
struct DesktopPairTunnel {
    legacy: MemoryTunnel,
    commands: Mutex<Vec<String>>,
    pair: Mutex<Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>>,
    scopes: Mutex<Vec<nelomai_client_tunnel::redundancy::SessionScope>>,
    stage_store: Mutex<Option<Arc<PairRuntime>>>,
    fail_absence: AtomicBool,
    fail_pair_close: AtomicBool,
    defer_pair_close_once: AtomicBool,
    hold_primary_start: AtomicBool,
    primary_start_entered: Notify,
    release_primary_start: Notify,
    #[cfg(target_os = "macos")]
    fail_next_prepare_stop: AtomicBool,
    #[cfg(target_os = "macos")]
    hold_next_pair_mutation: AtomicBool,
    #[cfg(target_os = "macos")]
    pair_mutation_seen: Notify,
    #[cfg(target_os = "macos")]
    release_pair_mutation: Notify,
    #[cfg(target_os = "macos")]
    hold_next_pair_receipt: AtomicBool,
    fail_primary_after_install: AtomicBool,
    stopped_after_primary_failure: AtomicBool,
}
#[async_trait]
impl TunnelController for DesktopPairTunnel {
    async fn desktop_killswitch_supported(&self) -> Result<bool, TunnelError> {
        self.legacy.desktop_killswitch_supported().await
    }
    async fn desktop_killswitch(
        &self,
        action: KillSwitchAction,
    ) -> Result<KillSwitchState, TunnelError> {
        self.legacy.desktop_killswitch(action).await
    }
    async fn capabilities(&self) -> Result<nelomai_client_tunnel::TunnelCapabilities, TunnelError> {
        Ok(nelomai_client_tunnel::TunnelCapabilities {
            platform: nelomai_client_tunnel::TunnelPlatform::Windows,
            address_split_tunnel: true,
            ..Default::default()
        })
    }
    async fn physical_network_fingerprint(&self) -> Result<Option<String>, TunnelError> {
        self.commands.lock().unwrap().push("fingerprint".into());
        Err(TunnelError::Backend("redundant_actor_failed".into()))
    }
    async fn desktop_redundancy_absent(&self) -> Result<bool, TunnelError> {
        self.commands.lock().unwrap().push("absent".into());
        if self.fail_absence.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("status unavailable".into()));
        }
        Ok(self.pair.lock().unwrap().is_none()
            && *self.legacy.status.lock().unwrap() == TunnelStatus::Stopped)
    }
    async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    async fn desktop_redundancy_command_guarded(
        &self,
        command: nelomai_client_tunnel::redundancy::protocol::Command,
        mut guard: nelomai_client_tunnel::WakeDispatchGuard,
    ) -> Result<nelomai_client_tunnel::redundancy::protocol::Snapshot, TunnelError> {
        if self.hold_next_pair_mutation.swap(false, Ordering::SeqCst) {
            self.pair_mutation_seen.notify_one();
            if let Some(cancelled) = guard.take_cancellation() {
                tokio::select! {
                    _ = cancelled => return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into())),
                    _ = self.release_pair_mutation.notified() => {}
                }
            } else {
                self.release_pair_mutation.notified().await;
            }
        }
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        let receipt = self.desktop_redundancy_command(command).await?;
        if self.hold_next_pair_receipt.swap(false, Ordering::SeqCst) {
            self.pair_mutation_seen.notify_one();
            self.release_pair_mutation.notified().await;
        }
        Ok(receipt)
    }
    async fn desktop_redundancy_command(
        &self,
        command: nelomai_client_tunnel::redundancy::protocol::Command,
    ) -> Result<nelomai_client_tunnel::redundancy::protocol::Snapshot, TunnelError> {
        use nelomai_client_tunnel::redundancy::{
            protocol::{Command, Snapshot},
            session::SessionState,
        };
        self.scopes.lock().unwrap().push(command.scope().clone());
        if !matches!(&command, Command::Start { .. })
            && self
                .pair
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(|pair| pair.session.scope != *command.scope())
        {
            return Err(TunnelError::Backend("missing exact owner".into()));
        }
        match command {
            Command::Start {
                scope,
                primary,
                role_generation,
                membership_generation,
                warm_stop_v1,
                ..
            } => {
                self.commands.lock().unwrap().push("primary".into());
                *self.legacy.status.lock().unwrap() = TunnelStatus::Running;
                let mut state = SessionState::new(
                    scope.clone(),
                    primary.slot,
                    role_generation,
                    membership_generation,
                )
                .unwrap();
                state.primary_started(&scope).unwrap();
                *self.pair.lock().unwrap() = Some(Snapshot {
                    session: state.snapshot(),
                    current_leases: [Some(primary.lease_id.clone()), None],
                    standby_failed: false,
                    stalled: false,
                    leases: [Some(primary.lease_id), None],
                    primary_ready: false,
                    standby_ready: false,
                    cleanup_pending: false,
                    retirement_pending: false,
                    warm_stop_v1,
                });
                if self.hold_primary_start.load(Ordering::SeqCst) {
                    self.primary_start_entered.notify_one();
                    self.release_primary_start.notified().await;
                }
                if self.fail_primary_after_install.load(Ordering::SeqCst) {
                    if self.stopped_after_primary_failure.load(Ordering::SeqCst) {
                        *self.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
                    }
                    return Err(TunnelError::Backend("redundant_actor_failed".into()));
                }
            }
            Command::Status { scope } => {
                self.commands.lock().unwrap().push("status".into());
                let mut pair = self.pair.lock().unwrap();
                assert_eq!(pair.as_ref().unwrap().session.scope, scope);
                let pair = pair.as_mut().unwrap();
                pair.primary_ready = !pair.stalled
                    && pair.session.phase
                        == nelomai_client_tunnel::redundancy::session::SessionPhase::Running;
            }
            Command::PrepareRecoveryStop {
                scope,
                expected_revision,
                expected_network_epoch,
            } => {
                let mut guard = self.pair.lock().unwrap();
                let pair = guard.as_mut().unwrap();
                if pair.session.scope != scope
                    || pair.session.local_revision != expected_revision
                    || pair.session.network_epoch != expected_network_epoch
                    || !pair.stalled
                    || pair.primary_ready
                {
                    return Err(TunnelError::Backend("stale recovery".into()));
                }
                self.commands
                    .lock()
                    .unwrap()
                    .push("prepare_recovery_stop".into());
                if pair.session.phase
                    == nelomai_client_tunnel::redundancy::session::SessionPhase::Running
                {
                    pair.session.phase =
                        nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping;
                }
            }
            Command::PrepareStop { scope } => {
                #[cfg(target_os = "macos")]
                if self.fail_next_prepare_stop.swap(false, Ordering::SeqCst) {
                    return Err(TunnelError::Backend("dispatcher_busy".into()));
                }
                self.commands.lock().unwrap().push("prepare_stop".into());
                let mut pair = self.pair.lock().unwrap();
                let pair = pair.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                if pair.session.phase
                    != nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped
                {
                    pair.session.phase =
                        nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping;
                }
                pair.primary_ready = false;
                pair.standby_ready = false;
            }
            Command::Attach { scope, member, .. } => {
                self.commands.lock().unwrap().push("attach".into());
                let mut pair = self.pair.lock().unwrap();
                let pair = pair.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                let i = if member.slot == nelomai_client_tunnel::redundancy::Slot::A {
                    0
                } else {
                    1
                };
                pair.current_leases[i] = Some(member.lease_id.clone());
                pair.leases[i] = Some(member.lease_id);
                pair.session.installed[i] = true;
                pair.session.committed[i] = true;
                pair.session.local_revision += 1;
            }
            Command::StageCandidate { scope, member, .. } => {
                if let Some(store) = self.stage_store.lock().unwrap().as_ref() {
                    let stored = store.value.lock().unwrap();
                    let candidate = stored
                        .desktop_redundancy
                        .as_ref()
                        .unwrap()
                        .candidate
                        .as_ref()
                        .expect("candidate must be protected before native Stage");
                    assert_eq!(candidate.candidate_lease_id, member.lease_id);
                }
                self.commands.lock().unwrap().push("stage_candidate".into());
                let mut pair = self.pair.lock().unwrap();
                let pair = pair.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                let i = if member.slot == nelomai_client_tunnel::redundancy::Slot::A {
                    0
                } else {
                    1
                };
                pair.leases[i] = Some(member.lease_id);
                pair.session.installed[i] = true;
                pair.session.committed[i] = false;
                pair.session.local_revision += 1;
            }
            Command::RetireInactive {
                scope,
                slot,
                lease_id,
                ..
            } => {
                self.commands.lock().unwrap().push("retire".into());
                let mut guard = self.pair.lock().unwrap();
                let pair = guard.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                let i = if slot == nelomai_client_tunnel::redundancy::Slot::A {
                    0
                } else {
                    1
                };
                assert_ne!(pair.session.active, slot);
                assert_eq!(pair.current_leases[i].as_deref(), Some(lease_id.as_str()));
                pair.leases[i] = None;
                pair.session.installed[i] = false;
                pair.session.committed[i] = false;
                pair.session.local_revision += 1;
                pair.standby_failed = false;
                pair.standby_ready = false;
            }
            Command::CommitCandidate {
                scope,
                slot,
                session,
                ..
            } => {
                self.commands
                    .lock()
                    .unwrap()
                    .push("commit_candidate".into());
                let mut pair = self.pair.lock().unwrap();
                let pair = pair.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                let i = if slot == nelomai_client_tunnel::redundancy::Slot::A {
                    0
                } else {
                    1
                };
                pair.session.committed[i] = true;
                pair.session.membership_generation = session.membership_generation;
                pair.current_leases = [session.slot_a_lease_id, session.slot_b_lease_id];
                pair.session.local_revision += 1;
            }
            Command::RemoveStandby {
                scope,
                slot,
                lease_id,
                ..
            } => {
                self.commands
                    .lock()
                    .unwrap()
                    .push("remove_candidate".into());
                let mut guard = self.pair.lock().unwrap();
                let pair = guard.as_mut().unwrap();
                let i = if slot == nelomai_client_tunnel::redundancy::Slot::A {
                    0
                } else {
                    1
                };
                assert_eq!(pair.session.scope, scope);
                assert_ne!(pair.session.active, slot);
                assert!(!pair.session.committed[i]);
                assert_eq!(pair.leases[i].as_deref(), Some(lease_id.as_str()));
                pair.leases[i] = None;
                pair.session.installed[i] = false;
                pair.session.local_revision += 1;
                pair.standby_failed = false;
                pair.standby_ready = false;
            }
            Command::ConfirmRole {
                scope,
                expected_revision,
                expected_network_epoch,
                response,
            } => {
                let mut guard = self.pair.lock().unwrap();
                let pair = guard.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                assert_eq!(pair.session.local_revision, expected_revision);
                assert_eq!(pair.session.network_epoch, expected_network_epoch);
                pair.session.role_generation = response.session.role_generation;
                pair.session.role_confirmed = true;
                pair.session.local_revision += 1;
                self.commands.lock().unwrap().push("confirm_role".into());
            }
            Command::Stop { scope } => {
                self.commands.lock().unwrap().push("stop_pair".into());
                if self.defer_pair_close_once.swap(false, Ordering::SeqCst) {
                    let mut guard = self.pair.lock().unwrap();
                    let pair = guard.as_mut().unwrap();
                    assert_eq!(pair.session.scope, scope);
                    pair.session.phase =
                        nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping;
                    pair.cleanup_pending = true;
                    *self.legacy.status.lock().unwrap() = TunnelStatus::Stopping;
                    return Ok(pair.clone());
                }
                if self.fail_pair_close.load(Ordering::SeqCst) {
                    return Err(TunnelError::Backend("native cleanup pending".into()));
                }
                let mut pair = self.pair.lock().unwrap();
                let pair = pair.as_mut().unwrap();
                assert_eq!(pair.session.scope, scope);
                pair.session.phase =
                    nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped;
                pair.session.installed = [false; 2];
                pair.session.committed = [false; 2];
                pair.cleanup_pending = false;
                *self.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
            }
            _ => panic!("reserve must not block primary Start"),
        }
        Ok(self.pair.lock().unwrap().clone().unwrap())
    }
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        panic!("no singleton fallback")
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.legacy.stop().await
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        self.legacy.status().await
    }
}
struct PairRuntime {
    paths: nelomai_client_storage::RuntimePaths,
    value: Mutex<nelomai_client_storage::RuntimeStateV1>,
    reject_next_save: AtomicBool,
    lose_next_save_ack: AtomicBool,
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_failed_start_stop_retries_exact_cold_cleanup_without_legacy_stop() {
    for (reported_stopped, reconstruct, negotiated) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, false),
    ] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        api.async_stop_start.store(negotiated, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        tunnel
            .fail_primary_after_install
            .store(true, Ordering::SeqCst);
        tunnel
            .stopped_after_primary_failure
            .store(reported_stopped, Ordering::SeqCst);
        tunnel.fail_pair_close.store(true, Ordering::SeqCst);
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let logger = Arc::new(MemoryLogger::default());
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner.clone(),
            local.clone(),
            logger.clone(),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));
        let epoch = core.begin_start_attempt();
        let attempt = core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        );
        if negotiated && !reported_stopped {
            tunnel.hold_primary_start.store(true, Ordering::SeqCst);
            tunnel.defer_pair_close_once.store(true, Ordering::SeqCst);
            let (result, ()) = tokio::join!(attempt, async {
                tunnel.primary_start_entered.notified().await;
                assert!(core.signal_start_cancellation());
                tunnel.release_primary_start.notify_one();
            });
            assert!(matches!(result, Err(CoreError::StartCancelled)));
            let events = logger.0.lock().unwrap();
            assert!(events
                .iter()
                .any(|event| event.kind == "connection.stop_cleanup_pending"));
            assert!(!events.iter().any(|event| matches!(
                event.kind,
                "connection.cancelled_start_cleanup_failed" | "connection.local_start_failed"
            )));
        } else {
            assert!(attempt.await.is_err());
        }
        core.finish_start_attempt();
        assert_eq!(api.transport_resets.load(Ordering::SeqCst), 0);
        assert_eq!(
            tunnel.legacy.stops.load(Ordering::SeqCst),
            0,
            "failed desktop Start must close the persisted scope, not a freshly discovered owner"
        );
        assert_eq!(core.state().await.phase, Phase::Stopping);
        let stored = store.value.lock().unwrap().clone();
        let pending = stored
            .pending_compensation_stop
            .clone()
            .expect("native cleanup still pending");
        let scope = tunnel
            .pair
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session
            .scope
            .clone();
        assert!(stored.desktop_redundancy.as_ref().unwrap().stop.is_none());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);

        let core = if reconstruct {
            nelomai_client_core::ClientCore::new(
                api.clone(),
                store.clone(),
                owner,
                local,
                Arc::new(MemoryLogger::default()),
            )
            .with_retry_policy(RetryPolicy::new(Vec::new()))
        } else {
            core
        };

        // A retry while native cleanup fails keeps the exact durable request.
        assert!(core.stop_locally().await.is_err());
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        // Once cleanup becomes available, the same Stop must be accepted and
        // handed to the background worker, not rejected as a new WARM intent.
        tunnel.fail_pair_close.store(false, Ordering::SeqCst);
        for mismatch in ["lease", "session", "contract"] {
            let mut wrong = pending.clone();
            match mismatch {
                "lease" => wrong.lease_id = "foreign-lease".into(),
                "session" => wrong.redundant_session_id = Some("foreign-session".into()),
                _ => wrong.recovery_contract_version = None,
            }
            store.value.lock().unwrap().pending_compensation_stop = Some(wrong);
            let before = tunnel.commands.lock().unwrap().len();
            assert!(matches!(core.stop_locally().await, Err(CoreError::Storage)));
            assert_eq!(tunnel.commands.lock().unwrap().len(), before);
        }
        store.value.lock().unwrap().pending_compensation_stop = Some(pending.clone());
        // Discovery of a different native owner must not redirect this cleanup.
        tunnel
            .pair
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .session
            .scope
            .session_id = "foreign-session".into();
        assert!(core.stop_locally().await.is_err());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        tunnel.pair.lock().unwrap().as_mut().unwrap().session.scope = scope.clone();
        core.stop_locally().await.unwrap();
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        assert!(core.local_stop_pending_cleanup().await);
        api.redundant_stop_responses
            .lock()
            .unwrap()
            .push_back(Err(CoreApiError::Retryable));
        assert!(core.stop().await.is_err());
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        if negotiated {
            let mut active = connection(&pending.lease_id);
            active.session_id = pending.redundant_session_id.clone();
            api.async_stop_responses
                .lock()
                .unwrap()
                .push_back(serde_json::json!({
                    "api_version": "1", "request_id": "compensation-accepted", "connection": active,
                    "stop_acceptance": { "operation_id": pending.operation_id,
                        "session_id": pending.redundant_session_id, "lease_id": pending.lease_id,
                        "accepted": true, "cleanup_pending": true }
                }));
        }
        core.stop().await.unwrap();
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        if negotiated {
            assert!(core.state().await.connection.is_none());
            assert!(store.value.lock().unwrap().pending_start.is_none());
        }
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert!(tunnel.scopes.lock().unwrap().iter().all(|s| s == &scope));
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(requests
            .iter()
            .all(|r| r.operation_id == pending.operation_id
                && r.lease_id == pending.lease_id
                && r.session_id == scope.session_id
                && !r.retain_active_peer
                && r.background_cleanup == negotiated));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_local_stop_does_not_cancel_auth_needed_for_cleanup_replay() {
    for cold in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(DropSensitiveAuth {
            inner: Arc::new(support::TestOwner::new(
                api.clone(),
                Arc::new(MemoryStore::new(auth())),
                local.clone(),
            )),
            blocked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner.clone(),
            local,
            Arc::new(MemoryLogger::default()),
        );
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_mut()
            .unwrap()
            .session
            .warm_stop_v1 = true;
        tunnel.pair.lock().unwrap().as_mut().unwrap().warm_stop_v1 = true;
        owner.blocked.store(true, Ordering::SeqCst);
        let stop = async {
            if cold {
                let observed = {
                    let mut guard = tunnel.pair.lock().unwrap();
                    let pair = guard.as_mut().unwrap();
                    pair.stalled = true;
                    pair.primary_ready = false;
                    pair.session.local_revision += 1;
                    pair.clone()
                };
                assert!(core.prepare_desktop_recovery(&observed).await.unwrap());
            } else {
                core.stop_locally().await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(1), stop)
            .await
            .expect("local cleanup must not wait for auth");
        assert_eq!(
            tunnel.pair.lock().unwrap().as_ref().unwrap().session.phase,
            nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped
        );
        let pending = store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .clone()
            .unwrap();
        assert_eq!(pending.accept_warm, !cold);
        owner.blocked.store(false, Ordering::SeqCst);
        let stopped = core
            .stop()
            .await
            .expect("local Stop must preserve access for the exact durable cleanup replay");
        let ready = core.state().await;
        assert_eq!(ready.phase, Phase::Ready);
        assert_eq!(ready.connection.as_ref(), Some(&stopped));
        assert_eq!(stopped.lease_id, pending.lease_id);
        // A completed panel Stop no longer exposes the retired session member.
        assert!(stopped.session_id.is_none());
        assert!(matches!(
            stopped.status,
            LeaseStatus::Released | LeaseStatus::Warm
        ));
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(requests
            .iter()
            .all(|r| r.operation_id == pending.operation_id
                && r.lease_id == pending.lease_id
                && r.retain_active_peer != cold));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_total_loss_cleanup_is_cold_scoped_and_rejects_stale_observation() {
    for (fail_journal, lose_ack) in [(true, false), (false, false), (false, true)] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner,
            local,
            Arc::new(MemoryLogger::default()),
        );
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        let healthy = tunnel.pair.lock().unwrap().clone().unwrap();
        assert!(!core.prepare_desktop_recovery(&healthy).await.unwrap());
        {
            let mut guard = tunnel.pair.lock().unwrap();
            let native = guard.as_mut().unwrap();
            native.stalled = true;
            native.primary_ready = false;
            native.session.local_revision += 1;
        }
        let observed = tunnel.pair.lock().unwrap().clone().unwrap();
        let mut stale = observed.clone();
        stale.session.local_revision -= 1;
        assert!(core.prepare_desktop_recovery(&stale).await.is_err());
        assert_eq!(
            core.prepare_desktop_recovery_guarded(&observed, None, || false)
                .await
                .unwrap(),
            None
        );
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        if fail_journal {
            store.reject_next_save.store(true, Ordering::SeqCst);
            assert!(core.prepare_desktop_recovery(&observed).await.is_err());
            assert!(store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .is_none());
            assert_eq!(
                core.state().await.phase,
                Phase::Error,
                "an unjournaled automatic stop must not be stolen by the ordinary stop worker"
            );
            let stopped = tunnel.pair.lock().unwrap().clone().unwrap();
            assert_eq!(
                stopped.session.phase,
                nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped
            );
            assert!(core.prepare_desktop_recovery(&stopped).await.unwrap(),"retry must persist cold cleanup after freeze succeeded but its journal write failed");
        } else {
            store.lose_next_save_ack.store(lose_ack, Ordering::SeqCst);
            tunnel.fail_pair_close.store(true, Ordering::SeqCst);
            assert!(core.prepare_desktop_recovery(&observed).await.unwrap(),"durable cold cleanup may be retried by the existing worker before reconciliation permits Start");
        }
        let pending = store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .clone()
            .unwrap();
        assert!(!pending.accept_warm);
        assert_eq!(
            pending.redundant_session_id.as_deref(),
            Some(observed.session.scope.session_id.as_str())
        );
        let repeated = tunnel.pair.lock().unwrap().clone().unwrap();
        assert!(
            core.prepare_desktop_recovery(&repeated).await.unwrap(),
            "an exact already accepted cold cleanup remains accepted on retry"
        );
        let mut foreign = repeated.clone();
        foreign.session.scope.connection_generation += 1;
        assert!(core.prepare_desktop_recovery(&foreign).await.is_err());
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        assert_eq!(
            tunnel.pair.lock().unwrap().as_ref().unwrap().session.phase,
            if fail_journal {
                nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped
            } else {
                nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping
            }
        );
        assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
        tunnel.fail_pair_close.store(false, Ordering::SeqCst);
        core.stop().await.unwrap();
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        assert!(api
            .redundant_stop_requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| !r.retain_active_peer && r.operation_id == pending.operation_id));
    }
}
impl nelomai_client_storage::RuntimeStateStore for PairRuntime {
    fn paths(&self) -> &nelomai_client_storage::RuntimePaths {
        &self.paths
    }
    fn load(&self) -> Result<Option<nelomai_client_storage::RuntimeStateV1>, StorageError> {
        Ok(Some(self.value.lock().unwrap().clone()))
    }
    fn save(&self, value: &nelomai_client_storage::RuntimeStateV1) -> Result<(), StorageError> {
        if self.reject_next_save.swap(false, Ordering::SeqCst) {
            return Err(StorageError::RecoveryRequired("synthetic lost write"));
        }
        *self.value.lock().unwrap() = value.clone();
        if self.lose_next_save_ack.swap(false, Ordering::SeqCst) {
            return Err(StorageError::RecoveryRequired(
                "synthetic lost acknowledgement",
            ));
        }
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_primary_becomes_connected_without_waiting_for_or_starting_reserve() {
    for missing_reserve in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let auth_source = Arc::new(MemoryStore::new(auth()));
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            auth_source,
            local.clone(),
        ));
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let logger = Arc::new(MemoryLogger::default());
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner,
            local,
            logger.clone(),
        );
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();
        assert_eq!(core.state().await.phase, Phase::Connected);
        assert_eq!(
            api.transport_resets.load(Ordering::SeqCst),
            usize::from(cfg!(any(target_os = "linux", target_os = "macos")))
        );
        assert_eq!(
            tunnel.commands.lock().unwrap().as_slice(),
            ["primary", "status"]
        );
        *api.bootstrap_connection.lock().unwrap() = core.state().await.connection.clone();
        let starts_before = api.start_requests.lock().unwrap().len();
        core.bootstrap(1_700_000_001).await.unwrap();
        assert_eq!(
            api.start_requests.lock().unwrap().len(),
            starts_before,
            "bootstrap must not issue a legacy Start for a live desktop pair"
        );
        let issued_standby = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .session
            .standby
            .clone()
            .unwrap();
        if missing_reserve {
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .session
                .standby = None;
        }
        let state = store.value.lock().unwrap().clone();
        let pair = state.desktop_redundancy.as_ref().unwrap();
        assert_eq!(pair.session.standby.is_none(), missing_reserve);
        assert!(
            state.saved_connection.is_none(),
            "never offline-adopt the VIP configuration"
        );
        assert_eq!(
            api.start_requests.lock().unwrap()[0].reserve_enabled,
            Some(true)
        );
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // A retryable failure leaves the initial report pending for the
            // next coordinator tick, without authorizing reserve work.
            assert!(core
                .desktop_redundancy_tick(Vec::new())
                .await
                .unwrap()
                .is_none());
            assert_eq!(
                store.value.lock().unwrap().desktop_redundancy.as_ref(),
                Some(pair)
            );
            assert!(api.desktop_acquire_requests.lock().unwrap().is_empty());
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .installed,
                [true, false]
            );
            assert_eq!(api.desktop_role_calls.load(Ordering::SeqCst), 1);
            assert!(logger
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.kind == "desktop.redundancy.primary_report_failed"
                    && e.operation_id.as_deref() == Some(pair.session.session_id.as_str())
                    && e.code.as_deref() == Some("temporary_network_error")));

            // Readiness must be observed again before retrying the report.
            tunnel.pair.lock().unwrap().as_mut().unwrap().stalled = true;
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            assert_eq!(api.desktop_role_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                store.value.lock().unwrap().desktop_redundancy.as_ref(),
                Some(pair)
            );
            assert!(api.desktop_acquire_requests.lock().unwrap().is_empty());
            tunnel.pair.lock().unwrap().as_mut().unwrap().stalled = false;
        }
        api.desktop_role_responses.lock().unwrap().push_back(
            nelomai_contracts::RedundantRoleResponse {
                api_version: ApiVersion::V1,
                request_id: "primary-ready".into(),
                action: nelomai_contracts::RedundantRoleAction::Acknowledged,
                local_active_lease_id: pair.connection.lease_id.clone(),
                session: nelomai_contracts::RedundantSessionView {
                    session_id: pair.session.session_id.clone(),
                    state: nelomai_contracts::RedundantSessionState::Connected,
                    active_lease_id: Some(pair.connection.lease_id.clone()),
                    slot_a_lease_id: Some(pair.connection.lease_id.clone()),
                    slot_b_lease_id: pair
                        .session
                        .standby
                        .as_ref()
                        .map(|m| m.connection.lease_id.clone()),
                    standby_desired: true,
                    role_generation: pair.session.role_generation,
                    membership_generation: pair.session.membership_generation,
                    reason: None,
                },
            },
        );
        core.desktop_redundancy_tick(Vec::new()).await.unwrap();
        assert_eq!(
            api.transport_resets.load(Ordering::SeqCst),
            usize::from(cfg!(any(target_os = "linux", target_os = "macos"))),
            "primary reporting must reuse the transport reset after native readiness"
        );
        assert!(
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .primary_reported
        );
        assert!(!tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "attach"));
        if !missing_reserve {
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            assert_eq!(tunnel.commands.lock().unwrap().last().unwrap(), "attach");
            tunnel.pair.lock().unwrap().as_mut().unwrap().standby_failed = true;
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            assert_eq!(tunnel.commands.lock().unwrap().last().unwrap(), "retire");
            assert!(core.desktop_redundancy_tick(Vec::new()).await.is_err());
            let operation = store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .pending_acquire
                .clone()
                .unwrap();
            assert_eq!(
                operation.replace_lease_id.as_deref(),
                Some(issued_standby.connection.lease_id.as_str())
            );
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .installed,
                [true, false]
            );
            store.reject_next_save.store(true, Ordering::SeqCst);
            assert!(core.stop_locally().await.is_err());
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
            assert!(store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .stop
                .is_none());
            core.stop_locally().await.unwrap();
            assert!(
                !store
                    .value
                    .lock()
                    .unwrap()
                    .desktop_redundancy
                    .as_ref()
                    .unwrap()
                    .stop
                    .as_ref()
                    .unwrap()
                    .retain_active_peer
            );
            core.stop().await.unwrap();
            assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        } else {
            // Failed acquisition is durable and cannot stop A or change the operation.
            assert!(core.desktop_redundancy_tick(Vec::new()).await.is_err());
            let operation = store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .pending_acquire
                .clone()
                .unwrap();
            let native = tunnel.pair.lock().unwrap().clone().unwrap();
            let view = nelomai_contracts::RedundantSessionView {
                session_id: pair.session.session_id.clone(),
                state: nelomai_contracts::RedundantSessionState::Degraded,
                active_lease_id: Some(pair.connection.lease_id.clone()),
                slot_a_lease_id: native.leases[0].clone(),
                slot_b_lease_id: None,
                standby_desired: true,
                role_generation: pair.session.role_generation,
                membership_generation: pair.session.membership_generation,
                reason: None,
            };
            api.desktop_acquire_responses.lock().unwrap().push_back(
                nelomai_contracts::RedundantStandbyAcquireResponse {
                    api_version: ApiVersion::V1,
                    request_id: "acquire".into(),
                    session: view.clone(),
                    candidate_lease_id: issued_standby.connection.lease_id.clone(),
                    candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
                    connection: issued_standby.connection.clone(),
                    configuration: issued_standby.configuration.clone(),
                    health_probe: issued_standby.health_probe.clone(),
                    reused: false,
                },
            );
            *tunnel.stage_store.lock().unwrap() = Some(store.clone());
            let acquired = core
                .desktop_redundancy_tick(Vec::new())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                acquired.session.installed,
                [true, cfg!(target_os = "linux")]
            );
            assert_eq!(acquired.session.committed, [true, false]);
            assert_eq!(
                store
                    .value
                    .lock()
                    .unwrap()
                    .desktop_redundancy
                    .as_ref()
                    .unwrap()
                    .pending_acquire
                    .as_ref(),
                Some(&operation)
            );
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .installed,
                [true, cfg!(target_os = "linux")]
            );
            #[cfg(not(target_os = "linux"))]
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            assert_eq!(
                tunnel.commands.lock().unwrap().last().unwrap(),
                "stage_candidate"
            );
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .committed,
                [true, false]
            );
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            assert!(!tunnel
                .commands
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == "commit_candidate"));
            tunnel.pair.lock().unwrap().as_mut().unwrap().standby_ready = true;
            api.desktop_commit_responses.lock().unwrap().push_back(
                nelomai_contracts::RedundantSessionResponse {
                    api_version: ApiVersion::V1,
                    request_id: "commit".into(),
                    session: nelomai_contracts::RedundantSessionView {
                        slot_b_lease_id: Some(issued_standby.connection.lease_id),
                        membership_generation: view.membership_generation + 1,
                        state: nelomai_contracts::RedundantSessionState::Connected,
                        ..view
                    },
                },
            );
            store.reject_next_save.store(true, Ordering::SeqCst);
            assert!(matches!(
                core.desktop_redundancy_tick(Vec::new()).await,
                Err(CoreError::Storage)
            ));
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .committed,
                [true, true]
            );
            assert!(store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .candidate
                .is_some());
            core.desktop_redundancy_tick(Vec::new()).await.unwrap();
            let stored = store.value.lock().unwrap();
            let pair = stored.desktop_redundancy.as_ref().unwrap();
            assert!(pair.candidate.is_none() && pair.pending_acquire.is_none());
            assert!(pair.session.standby.is_some());
        }
    }
}

type PairCore =
    nelomai_client_core::ClientCore<MockApi, PairRuntime, DesktopPairTunnel, MemoryLogger>;
fn desktop_pair_fixture() -> (
    PairCore,
    Arc<MockApi>,
    Arc<PairRuntime>,
    Arc<DesktopPairTunnel>,
) {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(DesktopPairTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let access = support::snapshot("access");
    let paths = nelomai_client_storage::RuntimePaths::new(
        "/synthetic-no-filesystem-access",
        access.identity().slot,
        &access.identity().runtime_version,
    )
    .unwrap();
    let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
    value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
        auth_epoch: access.auth_epoch(),
        family: access.family().into(),
        identity: access.identity().clone(),
    });
    let store = Arc::new(PairRuntime {
        paths,
        value: Mutex::new(value),
        reject_next_save: AtomicBool::new(false),
        lose_next_save_ack: AtomicBool::new(false),
    });
    let core = PairCore::new(
        api.clone(),
        store.clone(),
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    (core, api, store, tunnel)
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn killswitch_enable_checks_pair_readiness_instead_of_singleton_metrics() {
    let (core, _, _, tunnel) = desktop_pair_fixture();
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_with_cancellation_epoch(
        options(),
        1_700_000_000,
        true,
        epoch,
    )
    .await
    .unwrap();
    core.finish_start_attempt();
    tunnel
        .legacy
        .killswitch_supported
        .store(true, Ordering::SeqCst);
    tunnel.pair.lock().unwrap().as_mut().unwrap().stalled = true;
    let enable = || core.apply_killswitch_preference(true, || Ok(()), || Ok(()));
    assert!(enable().await.is_err());
    assert!(!tunnel.legacy.killswitch_enforced.load(Ordering::SeqCst));
    tunnel.pair.lock().unwrap().as_mut().unwrap().stalled = false;
    // A scoped pair receipt already establishes readiness. An unrelated
    // unscoped Status call must not turn a healthy pair into a fallback Stop.
    tunnel.legacy.status_failures.store(1, Ordering::SeqCst);
    let commands = tunnel.commands.lock().unwrap().len();
    assert_eq!(enable().await.unwrap(), Some(KillSwitchState::Enforced));
    assert_eq!(tunnel.legacy.status_failures.load(Ordering::SeqCst), 1);
    assert_eq!(&tunnel.commands.lock().unwrap()[commands..], &["status"]);
}

#[tokio::test]
async fn killswitch_enable_preflight_records_native_failure_before_ui_mapping() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    );
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    for failure in ["service_timeout", "missing_killswitch_receipt", "private"] {
        *tunnel.killswitch_status_error.lock().unwrap() = Some(failure);
        // Ordinary status polling has its own deduplicated diagnostics.
        assert!(core.killswitch_status().await.is_err());
        assert!(matches!(
            core.killswitch_supported_for_enable().await,
            Err(CoreError::Tunnel(code)) if code == failure
        ));
    }
    *tunnel.killswitch_status_error.lock().unwrap() = None;
    assert!(core.killswitch_supported_for_enable().await.unwrap());
    assert!(!tunnel.killswitch_enforced.load(Ordering::SeqCst));
    let events = logger.0.lock().unwrap();
    let codes: Vec<_> = events
        .iter()
        .filter(|event| event.kind == "kill_switch.enable_status")
        .map(|event| event.code.as_deref().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            "service_timeout",
            "missing_killswitch_receipt",
            "unclassified_failure"
        ]
    );
}

#[tokio::test]
async fn killswitch_enable_diagnoses_pre_arm_failure_before_stop() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel
        .redundant_ownership_unavailable
        .store(true, Ordering::SeqCst);
    assert!(core
        .apply_killswitch_preference(true, || Ok(()), || Ok(()))
        .await
        .is_err());
    let events = logger.0.lock().unwrap();
    let event = events
        .iter()
        .find(|e| e.kind == "kill_switch.enable_owner")
        .unwrap();
    assert_eq!(event.code.as_deref(), Some("unclassified_failure"));
    assert!(!events.iter().any(|e| e.kind == "kill_switch.arm"));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn desktop_pair_status_and_local_stop_can_run_while_coordination_waits_for_auth() {
    let (initial, api, store, tunnel) = desktop_pair_fixture();
    let epoch = initial.begin_start_attempt();
    initial
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();

    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(HeldCleanupAuth {
        inner: Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        )),
        hold_refresh: false,
        entered: Notify::new(),
        release: Notify::new(),
        completed: AtomicUsize::new(0),
    });
    let core = PairCore::new(
        api,
        store.clone(),
        owner.clone(),
        local,
        Arc::new(MemoryLogger::default()),
    );
    let status_deadline = Duration::from_secs(2);
    let (tick, stopped) = tokio::join!(core.desktop_redundancy_tick(Vec::new()), async {
        tokio::time::timeout(status_deadline, owner.entered.notified())
            .await
            .expect("coordination reached the authorization wait");
        let snapshot = tokio::time::timeout(status_deadline, core.desktop_redundancy_status())
            .await
            .expect("local status must remain available during authorization")
            .unwrap()
            .unwrap();
        assert!(snapshot.primary_ready);
        tokio::time::timeout(status_deadline, core.stop_locally())
            .await
            .expect("local Stop must remain available during authorization")
            .unwrap();
        let stopped = store.value.lock().unwrap().desktop_redundancy.clone();
        owner.release.notify_one();
        stopped
    });
    assert!(tick.unwrap().is_none());
    assert!(stopped.as_ref().unwrap().stop.is_some());
    assert_eq!(store.value.lock().unwrap().desktop_redundancy, stopped);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[cfg(not(target_os = "android"))]
struct PendingRefreshAuth {
    inner: Arc<dyn nelomai_client_core::RuntimeAuthProvider>,
    pending: tokio::sync::Mutex<Option<AccessSnapshot>>,
    refresh_available: AtomicBool,
}

#[cfg(not(target_os = "android"))]
#[async_trait]
impl nelomai_client_core::RuntimeAuthProvider for PendingRefreshAuth {
    async fn state(&self) -> Result<nelomai_client_api::RuntimeAuthState, CoreError> {
        if self.pending.lock().await.is_some() {
            return Ok(nelomai_client_api::RuntimeAuthState::RecoveryRequired);
        }
        self.inner.state().await
    }

    async fn login(
        &self,
        request: nelomai_client_api::RuntimeLogin,
    ) -> Result<AccessSnapshot, CoreError> {
        self.inner.login(request).await
    }

    async fn logout(&self) -> Result<(), CoreError> {
        self.inner.logout().await
    }

    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        let mut pending = self.pending.lock().await;
        if let Some(stale) = stale {
            *pending = Some(stale.clone());
        }
        let Some(stale) = pending.as_ref() else {
            return self.inner.access(None).await;
        };
        if !self.refresh_available.load(Ordering::SeqCst) {
            return Err(CoreError::AuthRefreshPending);
        }
        let refreshed = self.inner.access(Some(stale)).await?;
        *pending = None;
        Ok(refreshed)
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn desktop_local_stop_remains_pending_until_authorization_and_server_cleanup_recover() {
    let (_, api, store, tunnel) = desktop_pair_fixture();
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(PendingRefreshAuth {
        inner: Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        )),
        pending: tokio::sync::Mutex::new(None),
        refresh_available: AtomicBool::new(false),
    });
    let logger = Arc::new(MemoryLogger::default());
    let core = PairCore::new(
        api.clone(),
        store.clone(),
        owner.clone(),
        local,
        logger.clone(),
    );
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_with_cancellation_epoch(
        options(),
        1_700_000_000,
        true,
        epoch,
    )
    .await
    .unwrap();
    core.finish_start_attempt();

    core.stop_locally().await.unwrap();
    let pending = store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .clone()
        .unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(core.local_stop_pending_cleanup().await);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);

    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Unauthorized));
    assert!(matches!(
        core.retry_pending_stop_cleanup().await,
        Err(CoreError::AuthRefreshPending)
    ));
    assert!(owner.pending.lock().await.is_some());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(core.local_stop_pending_cleanup().await);
    assert_eq!(
        store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .as_ref(),
        Some(&pending)
    );

    // A stopped projection must still depend on positive native status.
    *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Failed;
    assert!(!core.local_stop_pending_cleanup().await);
    *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
    let auth_scope = store.value.lock().unwrap().auth_scope.take();
    assert!(!core.local_stop_pending_cleanup().await);
    store.value.lock().unwrap().auth_scope = auth_scope;

    assert!(matches!(
        core.retry_pending_stop_cleanup().await,
        Err(CoreError::AuthRefreshPending)
    ));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    assert!(core.local_stop_pending_cleanup().await);

    owner.refresh_available.store(true, Ordering::SeqCst);
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(!core.local_stop_pending_cleanup().await);
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    let requests = api.redundant_stop_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert_eq!(requests[0].lease_id, pending.lease_id);
    assert_eq!(
        Some(&requests[0].session_id),
        pending.redundant_session_id.as_ref()
    );
    let events = logger.0.lock().unwrap();
    assert!(events
        .iter()
        .any(|event| event.kind == "connection.stop_cleanup_pending"
            && event.operation_id.as_deref() == Some(&pending.operation_id)));
    assert!(!events
        .iter()
        .any(|event| event.kind == "connection.stop_failed"));
}

#[tokio::test]
async fn desktop_pair_physical_poll_skips_legacy_fingerprint_and_reconnect() {
    use nelomai_client_storage::{
        MemorySplitTunnelStore, SplitTunnelStore, StoredSplitTunnelState,
    };
    let (_, api, store, tunnel) = desktop_pair_fixture();
    let split_store = Arc::new(MemorySplitTunnelStore::default());
    let policy = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/valid/split-tunnel-policy.json"
    ))
    .unwrap();
    split_store
        .save(&StoredSplitTunnelState {
            cached_policy: Some(policy),
            ..Default::default()
        })
        .unwrap();
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let core = PairCore::with_split_tunnel_store(
        api.clone(),
        store.clone(),
        split_store,
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_with_cancellation_epoch(
        options(),
        1_700_000_000,
        true,
        epoch,
    )
    .await
    .unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);
    let pair = store.value.lock().unwrap().desktop_redundancy.clone();
    assert!(pair.is_some());
    assert!(
        !tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|call| call == "fingerprint"),
        "desktop pair Start must not query the legacy fingerprint"
    );
    tunnel.commands.lock().unwrap().clear();
    let starts = api.start_calls.load(Ordering::SeqCst);
    for now in [1_700_000_030, 1_700_000_060] {
        assert_eq!(
            core.poll_physical_network_guarded(now, || true)
                .await
                .unwrap(),
            nelomai_client_core::PhysicalNetworkPollOutcome::Skipped
        );
    }
    assert!(tunnel.commands.lock().unwrap().is_empty());
    assert_eq!(tunnel.legacy.starts.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), starts);
    assert_eq!(store.value.lock().unwrap().desktop_redundancy, pair);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test]
async fn physical_poll_propagates_unreadable_runtime_before_legacy_discovery() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(ToggleLoadStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    store.fail_load.store(true, Ordering::SeqCst);
    assert!(matches!(
        core.poll_physical_network(1_700_000_030).await,
        Err(CoreError::Storage)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

async fn missing_desktop_reserve() -> (
    PairCore,
    Arc<MockApi>,
    Arc<PairRuntime>,
    Arc<DesktopPairTunnel>,
    nelomai_contracts::RedundancyMember,
) {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_with_cancellation_epoch(
        options(),
        1_700_000_000,
        true,
        epoch,
    )
    .await
    .unwrap();
    let member = {
        let mut value = store.value.lock().unwrap();
        let pair = value.desktop_redundancy.as_mut().unwrap();
        pair.primary_reported = true;
        pair.session.standby.take().unwrap()
    };
    (core, api, store, tunnel, member)
}

#[tokio::test(start_paused = true)]
async fn desktop_promotion_reports_role_through_a_fresh_linux_or_macos_transport() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    core.finish_start_attempt();
    {
        let mut stored = store.value.lock().unwrap();
        stored.desktop_redundancy.as_mut().unwrap().session.standby = Some(member.clone());
        let mut guard = tunnel.pair.lock().unwrap();
        let native = guard.as_mut().unwrap();
        native.leases[1] = Some(member.connection.lease_id.clone());
        native.current_leases[1] = Some(member.connection.lease_id.clone());
        native.session.installed = [true; 2];
        native.session.committed = [true; 2];
        native.session.active = nelomai_client_tunnel::redundancy::Slot::B;
        native.session.role_confirmed = false;
        native.session.local_revision += 1;
        native.session.network_epoch += 1;
    }
    let mut response = canonical_pair_role(&tunnel);
    response.action = nelomai_contracts::RedundantRoleAction::Accepted;
    response.session.role_generation += 1;
    let generation = response.session.role_generation;
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(response);
    let resets_before = api.transport_resets.load(Ordering::SeqCst);
    api.desktop_role_required_transport_resets.store(
        resets_before + usize::from(cfg!(any(target_os = "linux", target_os = "macos"))),
        Ordering::SeqCst,
    );
    let confirmed = core
        .desktop_redundancy_tick(Vec::new())
        .await
        .expect("first promoted role request must use the new route's transport")
        .unwrap();
    assert!(confirmed.session.role_confirmed);
    assert_eq!(confirmed.session.role_generation, generation);
    assert_eq!(api.desktop_role_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.transport_resets.load(Ordering::SeqCst),
        resets_before + usize::from(cfg!(any(target_os = "linux", target_os = "macos")))
    );
    assert_eq!(
        store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .session
            .role_generation,
        generation
    );
}

#[tokio::test(start_paused = true)]
async fn desktop_cold_recovery_uses_the_negotiated_async_cleanup() {
    for (primary_reported, async_stop_v1) in [(true, true), (true, false), (false, true)] {
        let (core, api, store, tunnel, _) = missing_desktop_reserve().await;
        core.finish_start_attempt();
        {
            let mut saved = store.value.lock().unwrap();
            let pair = saved.desktop_redundancy.as_mut().unwrap();
            pair.primary_reported = primary_reported;
            pair.session.async_stop_v1 = async_stop_v1;
            pair.session.warm_stop_v1 = true;
        }
        let observed = {
            let mut guard = tunnel.pair.lock().unwrap();
            let native = guard.as_mut().unwrap();
            native.stalled = true;
            native.primary_ready = false;
            native.warm_stop_v1 = true;
            native.clone()
        };
        assert!(core.prepare_desktop_recovery(&observed).await.unwrap());
        let frozen = store.value.lock().unwrap().clone();
        let stop = frozen
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .stop
            .as_ref()
            .unwrap();
        let expected_async = async_stop_v1;
        assert_eq!(stop.background_cleanup, expected_async);
        assert!(!stop.retain_active_peer);
        assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
        if expected_async {
            let mut active = connection(&stop.active_lease_id);
            active.session_id = Some(
                frozen
                    .desktop_redundancy
                    .as_ref()
                    .unwrap()
                    .session
                    .session_id
                    .clone(),
            );
            let accepted = serde_json::json!({
                "api_version": "1", "request_id": "cold-accepted", "connection": active,
                "stop_acceptance": { "operation_id": stop.operation_id,
                    "session_id": active.session_id, "lease_id": stop.active_lease_id,
                    "accepted": true, "cleanup_pending": true }
            });
            tunnel.fail_pair_close.store(true, Ordering::SeqCst);
            assert!(core.stop().await.is_err());
            assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
            assert_eq!(*store.value.lock().unwrap(), frozen);
            tunnel.fail_pair_close.store(false, Ordering::SeqCst);
            api.async_stop_responses.lock().unwrap().push_back(accepted);
        }
        // A later capability/role observation cannot rewrite this frozen request.
        {
            let mut saved = store.value.lock().unwrap();
            let pair = saved.desktop_redundancy.as_mut().unwrap();
            pair.primary_reported = true;
            pair.session.async_stop_v1 = true;
        }
        core.stop().await.unwrap();
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].background_cleanup, expected_async);
        assert!(!requests[0].retain_active_peer);
        assert_eq!(requests[0].operation_id, stop.operation_id);
        assert_eq!(requests[0].lease_id, stop.active_lease_id);
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_start_cancelled_during_configuration_save_retires_the_issued_pair() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    store.value.lock().unwrap().saved_connection = Some(cached_stray_connection(
        "earlier-warm-lease",
        StoredConnectionKind::DynamicWarm,
    ));
    let awake = AtomicBool::new(true);
    let allowed = || {
        let state = store.value.lock().unwrap();
        if state.pending_start.is_some()
            && state.saved_connection.is_none()
            && awake.swap(false, Ordering::SeqCst)
        {
            assert!(core.signal_start_cancellation());
        }
        awake.load(Ordering::SeqCst)
    };
    let epoch = core.begin_start_attempt();
    let outcome = core
        .desktop_connection_intent_attempt_guarded(options(), 1_700_000_000, true, epoch, &allowed)
        .await;
    core.finish_start_attempt();
    assert!(matches!(outcome, Err(CoreError::StartCancelled)));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "primary"));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    assert!(store.value.lock().unwrap().pending_start.is_none());
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn automatic_primary_pair_rechecks_wake_in_native_queue_and_replays_the_start() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    for (stamp, accepted) in [(100, false), (101, false), (102, true)] {
        let ready = Arc::new(AtomicBool::new(true));
        let admitted = ready.clone();
        let wake = nelomai_client_core::MacosStartWake::new(Some(stamp), move || {
            admitted.load(Ordering::SeqCst)
        });
        tunnel
            .hold_next_pair_mutation
            .store(!accepted, Ordering::SeqCst);
        tunnel
            .hold_next_pair_receipt
            .store(accepted, Ordering::SeqCst);
        let epoch = core.begin_start_attempt();
        let (result, ()) = tokio::join!(
            core.desktop_connection_intent_attempt_guarded(
                options(),
                1_700_000_000 + stamp,
                true,
                epoch,
                &wake
            ),
            async {
                tokio::time::timeout(Duration::from_secs(2), tunnel.pair_mutation_seen.notified())
                    .await
                    .unwrap();
                assert!(store.value.lock().unwrap().desktop_redundancy.is_some());
                ready.store(false, Ordering::SeqCst);
                tunnel.release_pair_mutation.notify_one();
            }
        );
        core.finish_start_attempt();
        if accepted {
            assert!(result.is_ok(), "{result:?}");
            assert!(store.value.lock().unwrap().desktop_redundancy.is_some());
        } else {
            assert!(matches!(result, Err(CoreError::RecoveryDeferred)));
            assert!(tunnel.pair.lock().unwrap().is_none());
            assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
            assert!(store.value.lock().unwrap().pending_start.is_some());
        }
    }
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .filter(|cmd| *cmd == "primary")
            .count(),
        1
    );
    let operations = api.operation_ids.lock().unwrap();
    assert_eq!(operations.len(), 3);
    assert!(operations.iter().all(|id| id == &operations[0]));
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn automatic_primary_singleton_rechecks_wake_in_native_queue_and_replays_the_start() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    for (stamp, accepted) in [(100, false), (101, false), (102, true)] {
        let ready = Arc::new(AtomicBool::new(true));
        let admitted = ready.clone();
        let wake = nelomai_client_core::MacosStartWake::new(Some(stamp), move || {
            admitted.load(Ordering::SeqCst)
        });
        let held = Arc::new(HeldStallStart::default());
        held.accepted_before_reply.store(accepted, Ordering::SeqCst);
        *tunnel.hold_next_stall_start.lock().unwrap() = Some(held.clone());
        *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(stamp);
        let epoch = core.begin_start_attempt();
        let (result, ()) = tokio::join!(
            core.desktop_connection_intent_attempt_guarded(
                options(),
                1_700_000_000 + stamp,
                false,
                epoch,
                &wake
            ),
            async {
                tokio::time::timeout(Duration::from_secs(2), held.entered.notified())
                    .await
                    .unwrap();
                assert_eq!(
                    store
                        .load()
                        .unwrap()
                        .unwrap()
                        .pending_start
                        .unwrap()
                        .native_start_attempted,
                    Some(true)
                );
                ready.store(false, Ordering::SeqCst);
                held.release.notify_one();
            }
        );
        core.finish_start_attempt();
        if accepted {
            assert!(result.is_ok(), "{result:?}");
            assert!(store.load().unwrap().unwrap().pending_start.is_none());
        } else {
            assert!(matches!(result, Err(CoreError::RecoveryDeferred)));
            assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
            assert_eq!(
                store
                    .load()
                    .unwrap()
                    .unwrap()
                    .pending_start
                    .unwrap()
                    .native_start_attempted,
                Some(false)
            );
        }
    }
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    let operations = api.operation_ids.lock().unwrap();
    assert_eq!(operations.len(), 3);
    assert!(operations.iter().all(|id| id == &operations[0]));
}

#[tokio::test(start_paused = true)]
async fn desktop_primary_waits_for_wake_if_power_changes_during_pair_save() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    let awake = AtomicBool::new(true);
    let allowed = || {
        if store.value.lock().unwrap().desktop_redundancy.is_some() {
            awake.store(false, Ordering::SeqCst);
        }
        awake.load(Ordering::SeqCst)
    };
    let epoch = core.begin_start_attempt();
    let deferred = core
        .desktop_connection_intent_attempt_guarded(options(), 1_700_000_000, true, epoch, &allowed)
        .await;
    core.finish_start_attempt();
    assert!(matches!(deferred, Err(CoreError::RecoveryDeferred)));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "primary"));
    assert!(store.value.lock().unwrap().desktop_redundancy.is_none());

    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_guarded(options(), 1_700_000_001, true, epoch, &|| true)
        .await
        .unwrap();
    core.finish_start_attempt();
    assert!(tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "primary"));
    let operations = api.operation_ids.lock().unwrap();
    assert_eq!(operations.len(), 2);
    assert_eq!(operations[0], operations[1]);
}

#[tokio::test(start_paused = true)]
async fn desktop_primary_invalid_endpoint_is_rejected_before_native_start_and_compensated() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    *api.desktop_endpoint_override.lock().unwrap() = Some("invalid/name:20004".into());
    let epoch = core.begin_start_attempt();
    assert!(core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .is_err());
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "primary"));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
}

#[tokio::test(start_paused = true)]
async fn desktop_initial_reserve_invalid_endpoint_never_reaches_native_or_stops_primary() {
    let (core, _, store, tunnel, mut member) = missing_desktop_reserve().await;
    member.configuration = member
        .configuration
        .replace("192.0.2.4:20004", "invalid/name:20004");
    store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_mut()
        .unwrap()
        .session
        .standby = Some(member);
    let result = core.desktop_redundancy_tick(Vec::new()).await;
    assert!(matches!(result, Err(CoreError::Tunnel(code)) if code == "endpoint_invalid"));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "attach" || c == "stop"));
    assert_eq!(*tunnel.legacy.status.lock().unwrap(), TunnelStatus::Running);
}

#[tokio::test(start_paused = true)]
async fn desktop_replacement_invalid_endpoint_preserves_candidate_for_cleanup_without_staging() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member
                .configuration
                .replace("192.0.2.4:20004", "invalid/name:20004"),
            health_probe: member.health_probe,
            reused: false,
        },
    );
    let acquired = core.desktop_redundancy_tick(reserve_probe("fresh")).await;
    #[cfg(target_os = "linux")]
    let result = acquired;
    #[cfg(not(target_os = "linux"))]
    let result = {
        acquired.unwrap();
        core.desktop_redundancy_tick(Vec::new()).await
    };
    assert!(matches!(result, Err(CoreError::Tunnel(code)) if code == "endpoint_invalid"));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "stage_candidate" || c == "stop"));
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_some());
    assert_eq!(*tunnel.legacy.status.lock().unwrap(), TunnelStatus::Running);

    // Expiry can also reconcile a reservation that never installed a native B.
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(canonical_pair_role(&tunnel));
    tokio::time::advance(Duration::from_secs(300)).await;
    assert!(matches!(
        core.desktop_redundancy_tick(Vec::new()).await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_none());
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|command| command == "remove_candidate"));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
}
fn canonical_pair_role(tunnel: &DesktopPairTunnel) -> nelomai_contracts::RedundantRoleResponse {
    let guard = tunnel.pair.lock().unwrap();
    let s = guard.as_ref().unwrap();
    let active = if s.session.active == nelomai_client_tunnel::redundancy::Slot::A {
        0
    } else {
        1
    };
    nelomai_contracts::RedundantRoleResponse {
        api_version: ApiVersion::V1,
        request_id: "canonical".into(),
        action: nelomai_contracts::RedundantRoleAction::Acknowledged,
        local_active_lease_id: s.leases[active].clone().unwrap(),
        session: nelomai_contracts::RedundantSessionView {
            session_id: s.session.scope.session_id.clone(),
            state: nelomai_contracts::RedundantSessionState::Degraded,
            active_lease_id: s.leases[active].clone(),
            slot_a_lease_id: s.current_leases[0].clone(),
            slot_b_lease_id: s.current_leases[1].clone(),
            standby_desired: true,
            role_generation: s.session.role_generation,
            membership_generation: s.session.membership_generation,
            reason: None,
        },
    }
}
fn reserve_probe(id: &str) -> Vec<ProbeResult> {
    vec![ProbeResult {
        candidate_id: id.into(),
        latency_ms: Some(10.0),
        failure_code: None,
        measured_at: "2026-09-27T00:00:00Z".into(),
    }]
}
fn queue_test_candidate(
    api: &MockApi,
    tunnel: &DesktopPairTunnel,
    member: nelomai_contracts::RedundancyMember,
) {
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        },
    );
}
async fn stage_test_candidate(
    core: &PairCore,
    api: &MockApi,
    tunnel: &DesktopPairTunnel,
    member: nelomai_contracts::RedundancyMember,
) {
    queue_test_candidate(api, tunnel, member);
    core.desktop_redundancy_tick(reserve_probe("fresh"))
        .await
        .unwrap();
    core.desktop_redundancy_tick(Vec::new()).await.unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn desktop_pair_native_queue_rechecks_member_admission() {
    for (attach, expire) in [(true, false), (false, false), (false, true)] {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        if attach {
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .session
                .standby = Some(member);
        } else {
            queue_test_candidate(&api, &tunnel, member);
            core.desktop_redundancy_tick(reserve_probe("at-allocation"))
                .await
                .unwrap();
        }
        tokio::time::advance(Duration::from_secs(299)).await;
        tunnel.hold_next_pair_mutation.store(true, Ordering::SeqCst);
        let ready = Arc::new(AtomicBool::new(true));
        let admission = ready.clone();
        let allowed = move || admission.load(Ordering::SeqCst);
        let (result, ()) = tokio::join!(
            core.desktop_redundancy_tick_guarded(Vec::new(), Some(10), allowed),
            async {
                tokio::time::timeout(
                    Duration::from_millis(500),
                    tunnel.pair_mutation_seen.notified(),
                )
                .await
                .unwrap();
                if expire {
                    tokio::time::advance(Duration::from_secs(1)).await;
                } else {
                    ready.store(false, Ordering::SeqCst);
                }
                tunnel.release_pair_mutation.notify_one();
            }
        );
        assert_eq!(
            tunnel
                .pair
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .session
                .installed,
            [true, false]
        );
        assert!(result.unwrap().is_none());
        if expire {
            api.desktop_role_responses
                .lock()
                .unwrap()
                .push_back(canonical_pair_role(&tunnel));
            assert!(matches!(
                core.desktop_redundancy_tick(Vec::new()).await,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
            assert!(store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .candidate
                .is_none());
        } else {
            let resumed = core
                .desktop_redundancy_tick(Vec::new())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resumed.session.installed, [true, true]);
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn inferred_pair_stop_waits_for_an_admitted_wake_if_helper_disappears() {
    for sleep_during_absence_check in [false, true] {
        let (core, api, store, tunnel, _) = missing_desktop_reserve().await;
        *tunnel.pair.lock().unwrap() = None;
        *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
        assert_eq!(core.state().await.phase, Phase::Stopping);
        tunnel.commands.lock().unwrap().clear();
        let native = tunnel.clone();
        let allowed = move || {
            sleep_during_absence_check
                && !native
                    .commands
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|command| command == "absent")
        };
        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(Some(10), allowed)
                .await,
            Err(CoreError::RecoveryDeferred)
        ));
        assert_eq!(
            api.redundant_stop_calls.load(Ordering::SeqCst),
            0,
            "inferred Stop contacted the panel in a closed wake"
        );
        assert!(store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .stop
            .is_none());
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert!(core
            .retry_pending_stop_cleanup_guarded(Some(11), || true)
            .await
            .unwrap()
            .is_some());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn inferred_absent_pair_stop_remains_deferred_when_wake_changes_during_journal_save() {
    for action in [
        "replay_after_restart",
        "manual_local",
        "manual_direct",
        "manual_same_session_projection",
    ] {
        let (core, api, store, tunnel, _) = missing_desktop_reserve().await;
        core.finish_start_attempt();
        let original_pair = tunnel.pair.lock().unwrap().take().unwrap();
        *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
        assert_eq!(core.state().await.phase, Phase::Stopping);
        tunnel.commands.lock().unwrap().clear();
        tunnel.scopes.lock().unwrap().clear();
        let wake_store = store.clone();
        let allowed = move || {
            wake_store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .is_none()
        };

        let deferred = core
            .retry_pending_stop_cleanup_guarded(Some(10), allowed)
            .await;
        assert!(
            matches!(deferred, Err(CoreError::RecoveryDeferred)),
            "{deferred:?}"
        );
        let pending = store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .clone()
            .expect("the exact inferred Stop must survive the wake change");
        assert!(pending.inferred_release);
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.scopes.lock().unwrap().len(), 1); // PrepareStop only.

        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(Some(10), || false)
                .await,
            Err(CoreError::RecoveryDeferred)
        ));
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        *tunnel.pair.lock().unwrap() = Some(original_pair);
        *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Running;
        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(Some(11), || true)
                .await,
            Err(CoreError::RecoveryDeferred)
        ));
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        *tunnel.pair.lock().unwrap() = None;
        *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
        match action {
            "replay_after_restart" => {
                let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
                let owner = Arc::new(support::TestOwner::new(
                    api.clone(),
                    Arc::new(MemoryStore::new(auth())),
                    local.clone(),
                ));
                let restarted = PairCore::new(
                    api.clone(),
                    store.clone(),
                    owner,
                    local,
                    Arc::new(MemoryLogger::default()),
                );
                assert!(matches!(
                    restarted
                        .retry_pending_stop_cleanup_guarded(Some(10), || false)
                        .await,
                    Err(CoreError::RecoveryDeferred)
                ));
                restarted
                    .retry_pending_stop_cleanup_guarded(Some(11), || true)
                    .await
                    .unwrap()
                    .unwrap();
            }
            "manual_local" => {
                core.stop_locally().await.unwrap();
                assert!(
                    !store
                        .value
                        .lock()
                        .unwrap()
                        .pending_compensation_stop
                        .as_ref()
                        .unwrap()
                        .inferred_release
                );
                core.retry_pending_stop_cleanup_guarded(Some(11), || false)
                    .await
                    .unwrap()
                    .unwrap();
            }
            "manual_direct" => {
                core.stop().await.unwrap();
            }
            "manual_same_session_projection" => {
                let mut active = connection("other-member-of-the-same-pair");
                active.session_id = pending.redundant_session_id.clone();
                *api.bootstrap_connection.lock().unwrap() = Some(active);
                core.bootstrap(1_700_000_001).await.unwrap();
                core.stop_locally().await.unwrap();
                core.retry_pending_stop_cleanup_guarded(Some(11), || false)
                    .await
                    .unwrap()
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].operation_id, pending.operation_id);
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn inferred_pair_stop_defers_a_live_helper_until_native_admission() {
    let (core, api, store, tunnel, _) = missing_desktop_reserve().await;
    core.finish_start_attempt();
    *api.bootstrap_connection.lock().unwrap() = core.state().await.connection.clone();
    *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopping;
    core.bootstrap(1_700_000_001).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_none());

    tunnel.commands.lock().unwrap().clear();
    assert!(matches!(
        core.retry_pending_stop_cleanup_guarded(Some(10), || false)
            .await,
        Err(CoreError::RecoveryDeferred)
    ));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|cmd| cmd == "prepare_stop" || cmd == "stop_pair"));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);

    tunnel.hold_next_pair_mutation.store(true, Ordering::SeqCst);
    let ready = Arc::new(AtomicBool::new(true));
    let admission = ready.clone();
    let allowed = move || admission.load(Ordering::SeqCst);
    let (deferred, ()) = tokio::join!(
        core.retry_pending_stop_cleanup_guarded(Some(10), allowed),
        async {
            tokio::time::timeout(Duration::from_secs(2), tunnel.pair_mutation_seen.notified())
                .await
                .unwrap();
            ready.store(false, Ordering::SeqCst);
            tunnel.release_pair_mutation.notify_one();
        }
    );
    assert!(matches!(deferred, Err(CoreError::RecoveryDeferred)));
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|cmd| cmd == "prepare_stop" || cmd == "stop_pair"));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_none());

    // An inconclusive preparation cannot grant authority for an unguarded
    // Close, including when the helper's proof of absence is unavailable.
    for unavailable in [false, true] {
        tunnel.fail_next_prepare_stop.store(true, Ordering::SeqCst);
        tunnel.fail_absence.store(unavailable, Ordering::SeqCst);
        assert!(core
            .retry_pending_stop_cleanup_guarded(Some(11), || true)
            .await
            .is_err());
        assert!(!tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|cmd| cmd == "stop_pair"));
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    }
    tunnel.fail_absence.store(false, Ordering::SeqCst);
    ready.store(true, Ordering::SeqCst);
    let admission = ready.clone();
    tunnel.hold_next_pair_receipt.store(true, Ordering::SeqCst);
    let (accepted, ()) = tokio::join!(
        core.retry_pending_stop_cleanup_guarded(Some(11), move || admission.load(Ordering::SeqCst)),
        async {
            tokio::time::timeout(Duration::from_secs(2), tunnel.pair_mutation_seen.notified())
                .await
                .unwrap();
            ready.store(false, Ordering::SeqCst);
            tunnel.release_pair_mutation.notify_one();
        }
    );
    assert!(accepted.unwrap().is_some());
    assert!(tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|cmd| cmd == "stop_pair"));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn desktop_pair_native_queue_rechecks_freeze_before_starting_cold_cleanup() {
    let (core, _, store, tunnel, _) = missing_desktop_reserve().await;
    let observed = {
        let mut pair = tunnel.pair.lock().unwrap();
        let snapshot = pair.as_mut().unwrap();
        snapshot.stalled = true;
        snapshot.primary_ready = false;
        snapshot.session.local_revision += 1;
        snapshot.clone()
    };
    let ready = Arc::new(AtomicBool::new(true));
    let admission = ready.clone();
    tunnel.hold_next_pair_mutation.store(true, Ordering::SeqCst);
    let (result, ()) = tokio::join!(
        core.prepare_desktop_recovery_guarded(&observed, Some(10), move || admission
            .load(Ordering::SeqCst)),
        async {
            tokio::time::timeout(Duration::from_secs(2), tunnel.pair_mutation_seen.notified())
                .await
                .unwrap();
            ready.store(false, Ordering::SeqCst);
            tunnel.release_pair_mutation.notify_one();
        }
    );
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert!(result.unwrap().is_none());
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    // A manual cancellation releases a queued Freeze, even when the IPC
    // writer will not resume until later.
    tunnel.hold_next_pair_mutation.store(true, Ordering::SeqCst);
    let (cancelled, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(2),
            core.prepare_desktop_recovery_guarded(&observed, Some(11), || true)
        ),
        async {
            tunnel.pair_mutation_seen.notified().await;
            core.signal_start_cancellation();
        }
    );
    assert!(cancelled.unwrap().unwrap().is_none());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);

    // Once accepted, a new wake or cancellation cannot discard the cold
    // journal even if the receipt reaches Core after that boundary.
    tunnel.hold_next_pair_receipt.store(true, Ordering::SeqCst);
    let (accepted, ()) = tokio::join!(
        core.prepare_desktop_recovery_guarded(&observed, Some(12), || true),
        async {
            tunnel.pair_mutation_seen.notified().await;
            core.signal_start_cancellation();
            tunnel.release_pair_mutation.notify_one();
        }
    );
    assert_eq!(accepted.unwrap(), Some(true));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_some());
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn desktop_restarted_runtime_reconciles_candidate_and_preserves_operation_for_replay() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    queue_test_candidate(&api, &tunnel, member.clone());
    core.desktop_redundancy_tick(reserve_probe("at-allocation"))
        .await
        .unwrap();
    let candidate = store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .clone()
        .unwrap();
    let operation = api
        .desktop_acquire_requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .operation_id
        .clone();
    drop(core);
    tokio::time::advance(Duration::from_secs(301)).await;

    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let restarted = PairCore::new(
        api.clone(),
        store.clone(),
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(canonical_pair_role(&tunnel));
    let result = restarted.desktop_redundancy_tick(Vec::new()).await;
    assert_eq!(
        tunnel
            .pair
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session
            .installed,
        [true, false]
    );
    assert!(matches!(
        result,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_none());
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            reused: true,
            ..candidate
        },
    );
    assert!(matches!(
        restarted
            .desktop_redundancy_tick(reserve_probe("replay"))
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert_eq!(
        api.desktop_acquire_requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .operation_id,
        operation
    );
    api.desktop_acquire_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "operation_id_conflict".into(),
            message: "consumed".into(),
            retry_after_seconds: None,
        });
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(canonical_pair_role(&tunnel));
    assert!(matches!(
        restarted
            .desktop_redundancy_tick(reserve_probe("consumed"))
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    stage_test_candidate(&restarted, &api, &tunnel, member).await;
    assert_ne!(
        api.desktop_acquire_requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .operation_id,
        operation
    );
    assert_eq!(
        tunnel
            .pair
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session
            .installed,
        [true, true]
    );
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_standby_stage_waits_if_wake_begins_during_authorization() {
    let (initial, api, store, tunnel, member) = missing_desktop_reserve().await;
    initial.finish_start_attempt();
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate-before-sleep".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        },
    );

    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(HeldCleanupAuth {
        inner: Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        )),
        hold_refresh: false,
        entered: Notify::new(),
        release: Notify::new(),
        completed: AtomicUsize::new(0),
    });
    let core = PairCore::new(
        api,
        store.clone(),
        owner.clone(),
        local,
        Arc::new(MemoryLogger::default()),
    );
    owner.release.notify_one();
    core.desktop_redundancy_tick(reserve_probe("before-sleep"))
        .await
        .unwrap();
    owner.entered.notified().await;
    let ready = Arc::new(AtomicBool::new(true));
    let admission = ready.clone();
    let allowed = move || admission.load(Ordering::SeqCst);
    let (deferred, ()) = tokio::join!(
        core.desktop_redundancy_tick_guarded(Vec::new(), Some(10), allowed.clone()),
        async {
            owner.entered.notified().await;
            ready.store(false, Ordering::SeqCst);
            owner.release.notify_one();
        }
    );
    assert!(deferred.unwrap().is_none());
    let snapshot = core.desktop_redundancy_status().await.unwrap().unwrap();
    assert_eq!(snapshot.session.installed, [true, false]);
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_some());

    ready.store(true, Ordering::SeqCst);
    owner.release.notify_one();
    let staged = core
        .desktop_redundancy_tick_guarded(Vec::new(), Some(10), allowed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(staged.session.installed, [true, true]);
    ready.store(false, Ordering::SeqCst);
    core.stop_locally().await.unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_late_standby_replay_does_not_restart_the_lease_window() {
    for reused in [true, false] {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        let response = nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        };
        api.desktop_acquire_responses
            .lock()
            .unwrap()
            .push_back(response.clone());
        api.desktop_acquire_block.store(true, Ordering::SeqCst);
        let ready = Arc::new(AtomicBool::new(true));
        let admission = ready.clone();
        let allowed = move || admission.load(Ordering::SeqCst);
        let (deferred, ()) = tokio::join!(
            core.desktop_redundancy_tick_guarded(reserve_probe("before-sleep"), Some(10), allowed),
            async {
                api.desktop_acquire_entered.notified().await;
                ready.store(false, Ordering::SeqCst);
                tokio::time::advance(Duration::from_secs(301)).await;
                api.desktop_acquire_release.notify_one();
            }
        );
        assert!(deferred.unwrap().is_none());
        api.desktop_acquire_block.store(false, Ordering::SeqCst);
        api.desktop_acquire_responses
            .lock()
            .unwrap()
            .push_back(nelomai_contracts::RedundantStandbyAcquireResponse { reused, ..response });
        let result = core
            .desktop_redundancy_tick(reserve_probe("after-wake"))
            .await;
        let has_candidate = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .candidate
            .is_some();
        if reused {
            assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
            assert!(!has_candidate);
            assert_eq!(
                tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .installed,
                [true, false]
            );
        } else {
            result.unwrap();
            assert!(has_candidate);
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_acquired_candidate_save_failure_never_submits_native_stage_and_retry_keeps_owner()
{
    for lost_ack in [false, true] {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        assert!(core.desktop_redundancy_tick(Vec::new()).await.is_err());
        let operation = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .pending_acquire
            .clone()
            .unwrap();
        let response = nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        };
        api.desktop_acquire_responses
            .lock()
            .unwrap()
            .push_back(response.clone());
        *tunnel.stage_store.lock().unwrap() = Some(store.clone());
        if lost_ack {
            store.lose_next_save_ack.store(true, Ordering::SeqCst);
        } else {
            store.reject_next_save.store(true, Ordering::SeqCst);
        }
        assert!(matches!(
            core.desktop_redundancy_tick(Vec::new()).await,
            Err(CoreError::Storage)
        ));
        assert_eq!(
            tunnel
                .pair
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .session
                .installed,
            [true, false]
        );
        assert!(!tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "stage_candidate"));
        let saved = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .clone()
            .unwrap();
        assert_eq!(saved.pending_acquire.as_ref(), Some(&operation));
        assert_eq!(saved.candidate.is_some(), lost_ack);
        if !lost_ack {
            api.desktop_acquire_responses
                .lock()
                .unwrap()
                .push_back(response);
        }
        let staged = core
            .desktop_redundancy_tick(Vec::new())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(staged.session.installed, [true, true]);
        assert_eq!(staged.session.committed, [true, false]);
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .pending_acquire
                .as_ref(),
            Some(&operation)
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_delayed_acquire_after_stop_cannot_save_or_stage_candidate() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    let core = Arc::new(core);
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: member.connection.lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        },
    );
    api.desktop_acquire_block.store(true, Ordering::SeqCst);
    let acquired = {
        let core = core.clone();
        tokio::spawn(async move { core.desktop_redundancy_tick(Vec::new()).await })
    };
    api.desktop_acquire_entered.notified().await;
    core.stop_locally().await.unwrap();
    api.desktop_acquire_release.notify_one();
    assert!(acquired.await.unwrap().unwrap().is_none());
    {
        let stored = store.value.lock().unwrap();
        let pair = stored.desktop_redundancy.as_ref().unwrap();
        assert!(pair.stop.is_some());
        assert!(pair.candidate.is_none());
    }
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "stage_candidate"));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_delayed_acquire_keeps_candidate_unstaged_until_primary_is_ready_again() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    let core = Arc::new(core);
    let lease_id = member.connection.lease_id.clone();
    api.desktop_acquire_responses.lock().unwrap().push_back(
        nelomai_contracts::RedundantStandbyAcquireResponse {
            api_version: ApiVersion::V1,
            request_id: "candidate".into(),
            session: canonical_pair_role(&tunnel).session,
            candidate_lease_id: lease_id.clone(),
            candidate_slot: nelomai_contracts::RedundancyMemberSlot::B,
            connection: member.connection,
            configuration: member.configuration,
            health_probe: member.health_probe,
            reused: false,
        },
    );
    *tunnel.stage_store.lock().unwrap() = Some(store.clone());
    api.desktop_acquire_block.store(true, Ordering::SeqCst);
    let acquired = {
        let core = core.clone();
        tokio::spawn(async move { core.desktop_redundancy_tick(Vec::new()).await })
    };
    api.desktop_acquire_entered.notified().await;
    let operation = store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .pending_acquire
        .clone()
        .unwrap();
    {
        let mut native = tunnel.pair.lock().unwrap();
        let native = native.as_mut().unwrap();
        native.stalled = true;
        native.primary_ready = false;
    }
    api.desktop_acquire_release.notify_one();
    acquired.await.unwrap().unwrap();
    {
        let stored = store.value.lock().unwrap();
        let pair = stored.desktop_redundancy.as_ref().unwrap();
        assert_eq!(
            pair.candidate.as_ref().unwrap().candidate_lease_id,
            lease_id
        );
        assert_eq!(pair.pending_acquire.as_ref(), Some(&operation));
    }
    {
        let native = tunnel.pair.lock().unwrap();
        let native = native.as_ref().unwrap();
        assert!(!native.primary_ready);
        assert_eq!(native.session.installed, [true, false]);
        assert_eq!(native.leases[1], None);
    }
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "stage_candidate"));
    tunnel.pair.lock().unwrap().as_mut().unwrap().stalled = false;
    let staged = core
        .desktop_redundancy_tick(Vec::new())
        .await
        .unwrap()
        .unwrap();
    assert!(staged.primary_ready);
    assert_eq!(staged.session.installed, [true, true]);
    assert_eq!(staged.session.committed, [true, false]);
    assert_eq!(staged.leases[1].as_deref(), Some(lease_id.as_str()));
    assert_eq!(
        store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .pending_acquire
            .as_ref(),
        Some(&operation)
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_acquire_retry_refreshes_probes_without_changing_operation_identity() {
    let (core, api, store, _, _) = missing_desktop_reserve().await;
    assert!(core
        .desktop_redundancy_tick(reserve_probe("expired"))
        .await
        .is_err());
    let original = store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .pending_acquire
        .clone()
        .unwrap();
    assert!(core
        .desktop_redundancy_tick(reserve_probe("fresh"))
        .await
        .is_err());
    let calls = api.desktop_acquire_requests.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].operation_id, original.operation_id);
    assert_eq!(calls[1].probes, reserve_probe("fresh"));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_warming_candidate_is_reconciled_after_its_lease_window() {
    for panel_committed in [false, true] {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        stage_test_candidate(&core, &api, &tunnel, member).await;
        {
            let mut helper = tunnel.pair.lock().unwrap();
            let snapshot = helper.as_mut().unwrap();
            snapshot.standby_failed = false;
            snapshot.standby_ready = false;
        }
        tokio::time::advance(Duration::from_secs(299)).await;
        core.desktop_redundancy_tick(Vec::new()).await.unwrap();
        let candidate = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .candidate
            .clone()
            .expect("the warming member still owns its lease before the deadline");

        let mut role = canonical_pair_role(&tunnel);
        if panel_committed {
            role.session.slot_b_lease_id =
                tunnel.pair.lock().unwrap().as_ref().unwrap().leases[1].clone();
            role.session.membership_generation += 1;
        }
        api.desktop_role_responses.lock().unwrap().push_back(role);
        tokio::time::advance(Duration::from_secs(1)).await;
        let result = core.desktop_redundancy_tick(Vec::new()).await;
        if panel_committed {
            assert!(result.unwrap().is_some());
        } else {
            assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
        }

        {
            let stored = store.value.lock().unwrap();
            let pair = stored.desktop_redundancy.as_ref().unwrap();
            assert!(pair.candidate.is_none());
            assert_eq!(pair.pending_acquire.is_none(), panel_committed);
        }
        {
            let helper = tunnel.pair.lock().unwrap();
            let snapshot = helper.as_ref().unwrap();
            assert!(snapshot.primary_ready);
            assert_eq!(
                snapshot.session.active,
                nelomai_client_tunnel::redundancy::Slot::A
            );
            assert_eq!(snapshot.session.committed, [true, panel_committed]);
            assert_eq!(snapshot.session.installed, [true, panel_committed]);
        }
        if panel_committed {
            continue;
        }

        // The panel can replay the allocation while its expiry sweep is still
        // pending. The client keeps the original operation and leaves B absent.
        api.desktop_acquire_responses.lock().unwrap().push_back(
            nelomai_contracts::RedundantStandbyAcquireResponse {
                reused: true,
                ..candidate
            },
        );
        assert!(matches!(
            core.desktop_redundancy_tick(reserve_probe("late-replay"))
                .await,
            Err(CoreError::Api(CoreApiError::Retryable))
        ));
        {
            let stored = store.value.lock().unwrap();
            let pair = stored.desktop_redundancy.as_ref().unwrap();
            assert!(pair.candidate.is_none());
            assert!(pair.pending_acquire.is_some());
        }
        assert_eq!(
            tunnel
                .pair
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .session
                .installed,
            [true, false]
        );
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_failed_candidate_is_removed_without_stopping_primary_and_consumed_id_is_reconciled(
) {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    stage_test_candidate(&core, &api, &tunnel, member).await;
    tunnel.pair.lock().unwrap().as_mut().unwrap().standby_failed = true;
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(canonical_pair_role(&tunnel));
    let _ = core.desktop_redundancy_tick(Vec::new()).await;
    assert!(tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "remove_candidate"));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_none());
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .pending_acquire
        .is_some());
    api.desktop_acquire_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "operation_id_conflict".into(),
            message: "consumed".into(),
            retry_after_seconds: None,
        });
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(canonical_pair_role(&tunnel));
    let _ = core.desktop_redundancy_tick(reserve_probe("fresh")).await;
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .pending_acquire
        .is_none());
    let consumed_id = api
        .desktop_acquire_requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .operation_id
        .clone();
    api.desktop_acquire_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    assert!(core
        .desktop_redundancy_tick(reserve_probe("new-round"))
        .await
        .is_err());
    let next_id = store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .pending_acquire
        .as_ref()
        .unwrap()
        .operation_id
        .clone();
    assert_ne!(next_id, consumed_id);
    assert_eq!(
        api.desktop_acquire_requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .operation_id,
        next_id
    );
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_failed_candidate_with_lost_commit_receipt_is_retired_as_current_not_forgotten() {
    let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
    stage_test_candidate(&core, &api, &tunnel, member).await;
    tunnel.pair.lock().unwrap().as_mut().unwrap().standby_failed = true;
    let mut response = canonical_pair_role(&tunnel);
    response.session.slot_b_lease_id =
        tunnel.pair.lock().unwrap().as_ref().unwrap().leases[1].clone();
    response.session.membership_generation += 1;
    api.desktop_role_responses
        .lock()
        .unwrap()
        .push_back(response);
    core.desktop_redundancy_tick(Vec::new()).await.unwrap();
    assert!(
        tunnel
            .pair
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session
            .committed[1]
    );
    assert!(store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_ref()
        .unwrap()
        .candidate
        .is_none());
    core.desktop_redundancy_tick(Vec::new()).await.unwrap();
    assert_eq!(tunnel.commands.lock().unwrap().last().unwrap(), "retire");
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn queued_candidate_cleanup_keeps_membership_until_a_fresh_wake() {
    for panel_committed in [false, true] {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        stage_test_candidate(&core, &api, &tunnel, member).await;
        tunnel.pair.lock().unwrap().as_mut().unwrap().standby_failed = true;
        let before = tunnel.pair.lock().unwrap().clone().unwrap();
        let candidate = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .candidate
            .clone();
        let mut role = canonical_pair_role(&tunnel);
        if panel_committed {
            role.session.slot_b_lease_id = before.leases[1].clone();
            role.session.membership_generation += 1;
        }
        api.desktop_role_responses
            .lock()
            .unwrap()
            .extend([role.clone(), role]);
        tunnel.hold_next_pair_mutation.store(true, Ordering::SeqCst);
        let ready = Arc::new(AtomicBool::new(true));
        let admission = ready.clone();
        let (tick, ()) = tokio::join!(
            core.desktop_redundancy_tick_guarded(Vec::new(), Some(10), move || admission
                .load(Ordering::SeqCst)),
            async {
                tokio::time::timeout(Duration::from_secs(1), tunnel.pair_mutation_seen.notified())
                    .await
                    .unwrap();
                ready.store(false, Ordering::SeqCst);
                tunnel.release_pair_mutation.notify_one();
            }
        );
        assert!(tick.unwrap().is_none());
        assert_eq!(tunnel.pair.lock().unwrap().as_ref(), Some(&before));
        assert_eq!(
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .candidate,
            candidate
        );
        let retried = core.desktop_redundancy_tick(Vec::new()).await;
        if panel_committed {
            assert!(retried.unwrap().unwrap().session.committed[1]);
        } else {
            assert!(matches!(
                retried,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
            assert!(
                !tunnel
                    .pair
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session
                    .installed[1]
            );
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_candidate_cleanup_rejects_foreign_canonical_state_without_native_effects() {
    for wrong in 0..4 {
        let (core, api, store, tunnel, member) = missing_desktop_reserve().await;
        stage_test_candidate(&core, &api, &tunnel, member).await;
        tunnel.pair.lock().unwrap().as_mut().unwrap().standby_failed = true;
        let before = store.value.lock().unwrap().clone();
        let mut response = canonical_pair_role(&tunnel);
        match wrong {
            0 => response.session.session_id = "cccccccc-0000-4000-8000-000000000003".into(),
            1 => response.session.membership_generation += 1,
            2 => response.session.standby_desired = false,
            _ => {
                response.session.slot_b_lease_id =
                    Some("cccccccc-0000-4000-8000-000000000003".into())
            }
        }
        api.desktop_role_responses
            .lock()
            .unwrap()
            .push_back(response);
        assert!(core.desktop_redundancy_tick(Vec::new()).await.is_err());
        assert!(!tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "remove_candidate" || c == "commit_candidate" || c == "stop_pair"));
        assert_eq!(*store.value.lock().unwrap(), before);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_stop_freezes_last_active_and_replays_the_same_warm_intent() {
    for (direct_stop, async_stop_v1) in [(false, false), (true, false), (false, true), (true, true)]
    {
        for role_confirmed in [true, false] {
            let api = Arc::new(MockApi::new(0));
            api.redundant_start.store(true, Ordering::SeqCst);
            let tunnel = Arc::new(DesktopPairTunnel::default());
            let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
            let owner = Arc::new(support::TestOwner::new(
                api.clone(),
                Arc::new(MemoryStore::new(auth())),
                local.clone(),
            ));
            let access = support::snapshot("access");
            let paths = nelomai_client_storage::RuntimePaths::new(
                "/synthetic-no-filesystem-access",
                access.identity().slot,
                &access.identity().runtime_version,
            )
            .unwrap();
            let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
            value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
                auth_epoch: access.auth_epoch(),
                family: access.family().into(),
                identity: access.identity().clone(),
            });
            let store = Arc::new(PairRuntime {
                paths,
                value: Mutex::new(value),
                reject_next_save: AtomicBool::new(false),
                lose_next_save_ack: AtomicBool::new(false),
            });
            let core = nelomai_client_core::ClientCore::new(
                api.clone(),
                store.clone(),
                owner,
                local,
                Arc::new(MemoryLogger::default()),
            );
            let epoch = core.begin_start_attempt();
            core.desktop_connection_intent_attempt_with_cancellation_epoch(
                options(),
                1_700_000_000,
                true,
                epoch,
            )
            .await
            .unwrap();
            core.finish_start_attempt();
            let last_active = {
                let mut stored = store.value.lock().unwrap();
                let pair = stored.desktop_redundancy.as_mut().unwrap();
                pair.session.warm_stop_v1 = true;
                pair.session.async_stop_v1 = async_stop_v1;
                pair.primary_reported = true;
                let id = pair
                    .session
                    .standby
                    .as_ref()
                    .unwrap()
                    .connection
                    .lease_id
                    .clone();
                let mut native = tunnel.pair.lock().unwrap();
                let native = native.as_mut().unwrap();
                native.warm_stop_v1 = true;
                native.leases[1] = Some(id.clone());
                native.current_leases[1] = Some(id.clone());
                native.session.installed = [true; 2];
                native.session.committed = [true; 2];
                native.session.active = nelomai_client_tunnel::redundancy::Slot::B;
                native.session.role_confirmed = role_confirmed;
                if !role_confirmed {
                    api.desktop_role_responses.lock().unwrap().push_back(
                        nelomai_contracts::RedundantRoleResponse {
                            api_version: ApiVersion::V1,
                            request_id: "role".into(),
                            action: nelomai_contracts::RedundantRoleAction::Accepted,
                            local_active_lease_id: id.clone(),
                            session: nelomai_contracts::RedundantSessionView {
                                session_id: pair.session.session_id.clone(),
                                state: nelomai_contracts::RedundantSessionState::Connected,
                                active_lease_id: Some(id.clone()),
                                slot_a_lease_id: native.leases[0].clone(),
                                slot_b_lease_id: native.leases[1].clone(),
                                standby_desired: true,
                                role_generation: pair.session.role_generation + 1,
                                membership_generation: pair.session.membership_generation,
                                reason: None,
                            },
                        },
                    );
                }
                id
            };
            api.redundant_stop_responses
                .lock()
                .unwrap()
                .push_back(Err(CoreApiError::Retryable));
            api.desktop_role_block
                .store(!role_confirmed, Ordering::SeqCst);
            let background = core.desktop_redundancy_tick(Vec::new());
            tokio::pin!(background);
            if !role_confirmed {
                assert!(
                    tokio::time::timeout(Duration::from_millis(1), &mut background)
                        .await
                        .is_err()
                );
            }
            if direct_stop {
                api.desktop_role_block.store(false, Ordering::SeqCst);
                api.redundant_stop_responses.lock().unwrap().push_back(Err(
                    CoreApiError::Rejected {
                        code: "connection_retryable".into(),
                        message: "cleanup pending".into(),
                        retry_after_seconds: Some(10),
                    },
                ));
                assert!(core.stop().await.is_err());
            } else {
                tokio::time::timeout(Duration::from_millis(10), core.stop_locally())
                    .await
                    .unwrap()
                    .unwrap();
            }
            api.desktop_role_block.store(false, Ordering::SeqCst);
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
            assert!(tunnel
                .commands
                .lock()
                .unwrap()
                .windows(2)
                .any(|w| w == ["prepare_stop", "stop_pair"]));
            let frozen = store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .clone()
                .unwrap()
                .stop
                .unwrap();
            assert_eq!(frozen.active_lease_id, last_active);
            assert!(frozen.retain_active_peer);
            assert_eq!(
                frozen.background_cleanup,
                async_stop_v1
                    && cfg!(any(
                        target_os = "windows",
                        target_os = "linux",
                        target_os = "macos"
                    ))
            );
            assert_eq!(core.state().await.connection.unwrap().lease_id, last_active);
            assert!(core.local_stop_pending_cleanup().await);
            core.stop().await.unwrap();
            let requests = api.redundant_stop_requests.lock().unwrap();
            assert!(requests.len() >= 2);
            assert!(requests.iter().all(|r| r.retain_active_peer
                && r.background_cleanup == frozen.background_cleanup
                && r.lease_id == last_active
                && r.operation_id == frozen.operation_id));
            assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_helper_restart_absence_seals_cold_stop_and_replays_exact_session() {
    for (reconstruct, primary_reported, async_stop_v1) in [
        (false, true, true),
        (true, true, true),
        (false, true, false),
        (false, false, true),
    ] {
        let expected_async = async_stop_v1;
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner.clone(),
            local.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        let original = {
            let mut stored = store.value.lock().unwrap();
            let pair = stored.desktop_redundancy.as_mut().unwrap();
            pair.session.async_stop_v1 = async_stop_v1;
            pair.primary_reported = primary_reported;
            pair.clone()
        };
        let original_native = tunnel.pair.lock().unwrap().clone().unwrap();
        let scope = original_native.session.scope.clone();
        // Helper restart already cleaned native resources and retains no owner.
        *tunnel.pair.lock().unwrap() = None;
        *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Stopped;
        tunnel.scopes.lock().unwrap().clear();
        if reconstruct {
            store.reject_next_save.store(true, Ordering::SeqCst);
            assert!(matches!(core.stop_locally().await, Err(CoreError::Storage)));
            assert!(store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .stop
                .is_none());
            assert!(
                api.redundant_stop_requests.lock().unwrap().is_empty(),
                "server Stop requires sealed intent"
            );
            assert_eq!(
                tunnel.scopes.lock().unwrap().as_slice(),
                [scope.clone(), scope.clone()]
            );
            tunnel.scopes.lock().unwrap().clear();
        }
        api.redundant_stop_responses
            .lock()
            .unwrap()
            .push_back(Err(CoreApiError::Retryable));
        core.stop_locally().await.unwrap();
        let cold = store
            .value
            .lock()
            .unwrap()
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .stop
            .clone()
            .unwrap();
        assert_eq!(cold.background_cleanup, expected_async);
        assert_eq!(cold.active_lease_id, original.connection.lease_id);
        assert_eq!(
            cold.committed_leases,
            [
                Some(original.connection.lease_id.clone()),
                original
                    .session
                    .standby
                    .as_ref()
                    .map(|m| m.connection.lease_id.clone())
            ]
        );
        assert_eq!(cold.role_generation, original.session.role_generation);
        assert_eq!(
            cold.membership_generation,
            original.session.membership_generation
        );
        assert!(
            !cold.retain_active_peer && !cold.role_confirmed,
            "absence cannot infer a native last-active role"
        );
        assert_eq!(
            tunnel.scopes.lock().unwrap().as_slice(),
            [scope.clone(), scope.clone()]
        );
        // Local Stop does not race an auth request; only the durable worker
        // contacts the panel after native cleanup/absence is confirmed.
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        if expected_async {
            let mut active = connection(&cold.active_lease_id);
            active.session_id = Some(original.session.session_id.clone());
            api.async_stop_responses
                .lock()
                .unwrap()
                .push_back(serde_json::json!({
                    "api_version": "1", "request_id": "absent-cold-accepted", "connection": active,
                    "stop_acceptance": { "operation_id": cold.operation_id,
                        "session_id": original.session.session_id, "lease_id": cold.active_lease_id,
                        "accepted": true, "cleanup_pending": true }
                }));
        }
        if reconstruct {
            let replay_local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
            let replay_owner = Arc::new(support::TestOwner::new(
                api.clone(),
                Arc::new(MemoryStore::new(auth())),
                replay_local.clone(),
            ));
            let replay = nelomai_client_core::ClientCore::new(
                api.clone(),
                store.clone(),
                replay_owner,
                replay_local,
                Arc::new(MemoryLogger::default()),
            );
            assert!(replay.state().await.connection.is_none());
            // Even a sealed cold replay must fail closed on an unknown status.
            tunnel.fail_absence.store(true, Ordering::SeqCst);
            assert!(replay.stop().await.is_err());
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
            assert!(store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .is_some());
            tunnel.fail_absence.store(false, Ordering::SeqCst);
            let mut foreign = original_native;
            foreign.session.scope.connection_generation += 1;
            *tunnel.pair.lock().unwrap() = Some(foreign.clone());
            assert!(replay.stop().await.is_err());
            assert_eq!(tunnel.pair.lock().unwrap().as_ref(), Some(&foreign));
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
            *tunnel.pair.lock().unwrap() = None;
            replay.stop().await.unwrap();
        } else {
            core.stop().await.unwrap();
        }
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.desktop_role_calls.load(Ordering::SeqCst), 0);
        assert!(tunnel.scopes.lock().unwrap().iter().all(|s| s == &scope));
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert!(requests.len() >= if expected_async { 1 } else { 2 });
        assert!(requests.iter().all(|r| !r.retain_active_peer
            && r.background_cleanup == expected_async
            && r.lease_id == original.connection.lease_id
            && r.session_id == original.session.session_id
            && r.operation_id == cold.operation_id));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn desktop_helper_restart_unknown_or_foreign_status_cannot_authorize_stop() {
    for fault in 0..4 {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(DesktopPairTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let access = support::snapshot("access");
        let paths = nelomai_client_storage::RuntimePaths::new(
            "/synthetic-no-filesystem-access",
            access.identity().slot,
            &access.identity().runtime_version,
        )
        .unwrap();
        let mut value = nelomai_client_storage::RuntimeStateV1::empty(&paths, false);
        value.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: access.identity().clone(),
        });
        let store = Arc::new(PairRuntime {
            paths,
            value: Mutex::new(value),
            reject_next_save: AtomicBool::new(false),
            lose_next_save_ack: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            store.clone(),
            owner,
            local,
            Arc::new(MemoryLogger::default()),
        );
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        let scope = tunnel
            .pair
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session
            .scope
            .clone();
        let original = store.value.lock().unwrap().desktop_redundancy.clone();
        if fault == 1 {
            tunnel
                .pair
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .session
                .scope
                .connection_generation += 1;
        } else {
            *tunnel.pair.lock().unwrap() = None;
        }
        *tunnel.legacy.status.lock().unwrap() = match fault {
            2 => TunnelStatus::Starting,
            3 => TunnelStatus::Running,
            _ => TunnelStatus::Stopped,
        };
        tunnel.fail_absence.store(fault == 0, Ordering::SeqCst);
        let native = tunnel.pair.lock().unwrap().clone();
        tunnel.scopes.lock().unwrap().clear();
        assert!(core.stop_locally().await.is_err());
        assert_eq!(tunnel.pair.lock().unwrap().as_ref(), native.as_ref());
        assert_eq!(store.value.lock().unwrap().desktop_redundancy, original);
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
        assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
        assert!(tunnel.scopes.lock().unwrap().iter().all(|s| s == &scope));
    }
}

#[tokio::test]
async fn android_start_bootstrap_uses_common_only_on_an_unchanged_route() {
    for case in ["unchanged", "handoff", "cancel", "unknown"] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(MemoryStore::new(auth()));
        let local = nelomai_client_core::CoreLocalStop::new(Arc::new(MemoryTunnel::default()));
        let owner = Arc::new(DropSensitiveAuth {
            inner: Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                local.clone(),
            )),
            blocked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store)),
            owner.clone(),
            local,
            Arc::new(MemoryLogger::default()),
        )
        .with_start_network_changes(changes)
        .with_android_start_route(availability, move || {
            std::num::NonZeroU64::new(u64::from(case != "unknown"))
        });
        if case == "unchanged" {
            api.bootstrap_fails.store(true, Ordering::SeqCst);
        }
        let epoch = core.begin_start_attempt();
        let (result, _) = tokio::join!(biased; core.bootstrap_for_android_start(1_700_000_000,epoch), async {
            if case=="handoff" { handoff.send_replace(()); }
            if case=="cancel" { core.signal_start_cancellation(); }
        });
        assert!(!owner.closed.load(Ordering::SeqCst));
        if case == "cancel" {
            assert!(matches!(result, Err(CoreError::StartCancelled)));
        } else {
            assert_eq!(
                result.unwrap().request_id,
                if case == "unchanged" {
                    "from-common"
                } else {
                    "req-bootstrap"
                }
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn android_probe_refresh_waits_for_a_usable_route_without_spending_another_post() {
    for case in [
        "available",
        "changed",
        "cancel",
        "timeout",
        "rejected",
        "rejected_after_handoff",
        "rejected_after_gap",
    ] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (usable, availability) = tokio::sync::watch::channel(());
        let route = Arc::new(AtomicU64::new(1));
        let current = route.clone();
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_start_network_changes(changes)
        .with_android_start_route(availability, move || {
            std::num::NonZeroU64::new(current.load(Ordering::SeqCst))
        });
        let epoch = core.begin_start_attempt();
        let mut initial = options();
        initial.probes = reserve_probe("initial");
        let measured_route = core.measured_start_route();
        let initial_gap = case == "rejected_after_gap";
        let repeated = initial_gap || case == "rejected_after_handoff";
        let rejected = case == "rejected" || repeated;
        let reads = AtomicUsize::new(0);
        if initial_gap {
            route.store(0, Ordering::SeqCst);
        }
        if repeated {
            handoff.send_replace(());
        }
        if rejected {
            api.hold_start.store(true, Ordering::SeqCst);
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "probe_targets_unreachable".into(),
                    message: "rejected".into(),
                    retry_after_seconds: None,
                });
        } else {
            route.store(0, Ordering::SeqCst);
        }
        let begun = tokio::time::Instant::now();
        let measure = || async {
            assert_eq!(route.load(Ordering::SeqCst), 2, "{case}");
            assert_eq!(
                api.start_calls.load(Ordering::SeqCst),
                usize::from(rejected)
            );
            Ok((reserve_probe("fresh"), None))
        };
        let (result, ()) = tokio::join!(
            core.start_recovery_v2_with_probe_retry(
                initial,
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    measured_route,
                    valid_until: None,
                    before_dispatch: Box::new(|| Box::pin(async {
                        if !repeated {
                            return measure().await;
                        }
                        if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                            handoff.send_replace(());
                            return Err(CoreApiError::Retryable.into());
                        }
                        Ok((reserve_probe("before"), None))
                    })),
                    after_rejection: Box::pin(measure()),
                }),
            ),
            async {
                if initial_gap {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    assert_eq!(reads.load(Ordering::SeqCst), 0);
                    route.store(1, Ordering::SeqCst);
                    usable.send_replace(());
                }
                if rejected {
                    api.start_seen.notified().await;
                    if repeated {
                        assert_eq!(reads.load(Ordering::SeqCst), 2);
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    route.store(0, Ordering::SeqCst);
                    api.hold_start.store(false, Ordering::SeqCst);
                    api.release_start.notify_one();
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(
                    store
                        .load()
                        .unwrap()
                        .unwrap()
                        .pending_start
                        .is_some_and(|p| p.refresh_probes_on_retry),
                    "{case}"
                );
                // Noise must not reset the deadline or consume either probe batch.
                usable.send_replace(());
                tokio::time::sleep(Duration::from_millis(100)).await;
                match case {
                    "cancel" => {
                        core.signal_start_cancellation();
                    }
                    "timeout" => {}
                    _ => {
                        route.store(2, Ordering::SeqCst);
                        if case == "available" {
                            usable.send_replace(());
                        } else {
                            handoff.send_replace(());
                        }
                    }
                }
            },
        );
        core.finish_start_attempt();
        let sent = api.start_requests.lock().unwrap();
        match case {
            "cancel" | "timeout" => {
                if case == "cancel" {
                    assert!(matches!(result, Err(CoreError::StartCancelled)));
                    assert!(begun.elapsed() < Duration::from_secs(if repeated { 4 } else { 1 }));
                } else {
                    assert!(matches!(
                        result,
                        Err(CoreError::Api(CoreApiError::Retryable))
                    ));
                    assert!((2500..2550).contains(&begun.elapsed().as_millis()));
                }
                assert!(sent.is_empty());
                assert!(store.load().unwrap().unwrap().pending_start.is_none());
            }
            _ => {
                result.unwrap();
                assert!(begun.elapsed() < Duration::from_secs(if repeated { 4 } else { 1 }));
                assert_eq!(sent.len(), 1 + usize::from(rejected));
                assert_eq!(sent.last().unwrap().probes, reserve_probe("fresh"));
                if rejected {
                    assert_ne!(sent[0].operation_id, sent[1].operation_id);
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn android_probe_expiry_and_handoff_share_one_refresh_before_the_first_post() {
    for case in [
        "fresh",
        "boundary",
        "late",
        "unknown",
        "handoff",
        "repeat_expired",
        "unchanged_error",
        "handoff_before_deadline",
        "handoff_at_deadline",
    ] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_start_network_changes(changes)
        .with_android_start_route(availability, move || {
            std::num::NonZeroU64::new(u64::from(case != "unknown"))
        });
        let epoch = core.begin_start_attempt();
        let mut initial = options();
        initial.probes = reserve_probe("initial");
        let measured_route = core.measured_start_route();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        // Preflight can finish just before, at, or after the last valid instant.
        tokio::time::advance(match case {
            "fresh" => Duration::from_secs(1) - Duration::from_nanos(1),
            "late" => Duration::from_secs(2),
            _ => Duration::from_secs(1),
        })
        .await;
        if case == "handoff" {
            handoff.send_replace(());
        }
        let reads = AtomicUsize::new(0);
        let result = core
            .start_recovery_v2_with_probe_retry(
                initial,
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    measured_route,
                    valid_until: Some(deadline),
                    before_dispatch: Box::new(|| {
                        Box::pin(async {
                            assert_ne!(case, "fresh");
                            let n = reads.fetch_add(1, Ordering::SeqCst);
                            if case == "unchanged_error" {
                                return Err(CoreApiError::Retryable.into());
                            }
                            if n == 0 && case.starts_with("handoff_") {
                                let delay = Duration::from_millis(2500)
                                    - Duration::from_nanos(u64::from(
                                        case == "handoff_before_deadline",
                                    ));
                                tokio::time::advance(delay).await;
                                handoff.send_replace(());
                                return Err(CoreApiError::Retryable.into());
                            }
                            assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
                            let now = tokio::time::Instant::now();
                            let until = if case == "repeat_expired" {
                                now
                            } else {
                                now + Duration::from_secs(1)
                            };
                            Ok((reserve_probe("new"), Some(until)))
                        })
                    }),
                    after_rejection: Box::pin(async { panic!("no panel rejection") }),
                }),
            )
            .await;
        core.finish_start_attempt();
        let sent = api.start_requests.lock().unwrap();
        let expected_reads = match case {
            "fresh" => 0,
            "handoff_before_deadline" => 2,
            _ => 1,
        };
        assert_eq!(reads.load(Ordering::SeqCst), expected_reads, "{case}");
        if matches!(
            case,
            "repeat_expired" | "unchanged_error" | "handoff_at_deadline"
        ) {
            assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
            assert!(sent.is_empty());
        } else {
            result.unwrap();
            assert_eq!(sent.len(), 1, "{case}");
            assert_eq!(
                sent[0].probes,
                reserve_probe(if case == "fresh" { "initial" } else { "new" }),
                "{case}"
            );
        }
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn android_measurement_rejection_retries_once_and_preserves_the_panel_error() {
    for (code, expired_again) in [
        ("probe_results_required", false),
        ("invalid_probe_results", false),
        ("invalid_candidate", false),
        ("invalid_probe_result", false),
        ("duplicate_candidate", false),
        ("candidate_unavailable", false),
        ("candidate_expired", false),
        ("stale_probe_result", false),
        ("stale_probe_result", true),
    ] {
        let api = Arc::new(MockApi::new(0));
        let rejection = CoreApiError::from(nelomai_client_api::ClientApiError::Api {
            status: if code == "candidate_unavailable" {
                reqwest::StatusCode::CONFLICT
            } else {
                reqwest::StatusCode::UNPROCESSABLE_ENTITY
            },
            request_id: "expired".into(),
            code: code.into(),
            message: "Результат устарел".into(),
            retry_after_seconds: None,
        });
        api.start_errors
            .lock()
            .unwrap()
            .extend([rejection.clone(), rejection.clone()]);
        let store = Arc::new(MemoryStore::new(auth()));
        let log = Arc::new(MemoryLogger::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            log.clone(),
        );
        let epoch = core.begin_start_attempt();
        let result = core
            .start_recovery_v2_with_probe_retry(
                options(),
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    measured_route: None,
                    valid_until: Some(tokio::time::Instant::now()),
                    before_dispatch: Box::new(|| {
                        Box::pin(async { Ok((reserve_probe("first"), None)) })
                    }),
                    after_rejection: Box::pin(async {
                        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
                        Ok((
                            reserve_probe("second"),
                            expired_again.then(tokio::time::Instant::now),
                        ))
                    }),
                }),
            )
            .await;
        core.finish_start_attempt();
        assert!(matches!(result, Err(CoreError::Api(error)) if error == rejection));
        let sent = api.start_requests.lock().unwrap();
        assert_eq!(sent.len(), if expired_again { 1 } else { 2 });
        assert_eq!(sent[0].probes, reserve_probe("first"));
        if !expired_again {
            assert_ne!(sent[0].operation_id, sent[1].operation_id);
            assert_eq!(sent[1].probes, reserve_probe("second"));
            assert!(log
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|event| event.kind == "connection.start_operation_replaced"
                    && event.code.as_deref() == Some(code)
                    && event.operation_id.as_deref() == Some(sent[1].operation_id.as_str())));
        }
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn android_probe_rejection_replaces_only_a_settled_start_and_replays_after_restart() {
    for code in [
        "probe_targets_unreachable",
        "connection_no_longer_active",
        "invalid_probe_results",
        "candidate_unavailable",
    ] {
        assert_android_start_replacement_after_handoff(code).await;
    }
}

async fn assert_android_start_replacement_after_handoff(code: &str) {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    api.start_errors.lock().unwrap().extend([
        CoreApiError::Rejected {
            code: code.into(),
            message: "rejected".into(),
            retry_after_seconds: Some(2),
        },
        CoreApiError::Retryable,
    ]);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let (handoff, _) = tokio::sync::watch::channel(());
    let (_usable, availability) = tokio::sync::watch::channel(());
    let make_core = || {
        support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        // Each handoff consumes one ordinary retry, even across a new UUID.
        .with_retry_policy(RetryPolicy::new(vec![0, 0]))
        .with_start_network_changes(handoff.subscribe())
        .with_android_start_route(availability.clone(), || std::num::NonZeroU64::new(1))
    };
    let core = make_core();
    let epoch = core.begin_start_attempt();
    let begun = tokio::time::Instant::now();
    let mut initial = options();
    initial.probes = reserve_probe("old");
    initial.probes[0].latency_ms = None;
    initial.probes[0].failure_code = Some(nelomai_contracts::ProbeFailureCode::Timeout);
    let (result, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(3),
            core.start_recovery_v2_with_probe_retry(
                initial,
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    valid_until: None,
                    measured_route: core.measured_start_route(),
                    before_dispatch: Box::new(|| Box::pin(async {
                        panic!("sent requests must be replayed unchanged")
                    })),
                    after_rejection: Box::pin(async {
                        let sent = api.start_requests.lock().unwrap();
                        assert_eq!(sent.len(), 2);
                        assert_eq!(sent[0], sent[1], "the lost first reply needs exact replay");
                        assert!(begun.elapsed() >= Duration::from_secs(2));
                        api.hold_start.store(true, Ordering::SeqCst);
                        Ok((reserve_probe("fresh"), None))
                    })
                }),
            ),
        ),
        async {
            api.start_seen.notified().await;
            api.hold_start.store(false, Ordering::SeqCst);
            handoff.send_replace(());
            tokio::time::timeout(Duration::from_secs(3), async {
                while api.start_calls.load(Ordering::SeqCst) < 3 {
                    api.start_seen.notified().await;
                }
            })
            .await
            .expect("replacement was never sent");
            api.hold_start.store(false, Ordering::SeqCst);
            handoff.send_replace(());
        }
    );
    core.finish_start_attempt();
    assert!(matches!(
        result.expect("the replacement waited for its retired route"),
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    let replacement = {
        let sent = api.start_requests.lock().unwrap();
        assert_eq!(sent.len(), 4);
        assert_eq!(
            sent[2], sent[3],
            "handoff must replay the new UUID and probes"
        );
        assert_ne!(sent[1].operation_id, sent[2].operation_id);
        assert_eq!(sent[1].request_fingerprint, sent[2].request_fingerprint);
        assert_eq!(sent[2].probes, reserve_probe("fresh"));
        sent[2].clone()
    };
    let pending = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(!pending.refresh_probes_on_retry);
    assert_eq!(pending.operation_id, replacement.operation_id);
    assert_eq!(pending.probes, replacement.probes);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    drop(core);
    let resumed = make_core();
    let epoch = resumed.begin_start_attempt();
    let stale = resumed.measured_start_route().unwrap();
    handoff.send_replace(());
    resumed
        .start_recovery_v2_with_probe_retry(
            options(),
            1_700_000_010,
            true,
            epoch,
            Some(StartProbeRetries {
                valid_until: Some(begun),
                measured_route: Some(stale),
                before_dispatch: Box::new(|| {
                    Box::pin(async { panic!("durable replay must keep its probes") })
                }),
                after_rejection: Box::pin(async { panic!("successful replay") }),
            }),
        )
        .await
        .unwrap();
    resumed.finish_start_attempt();
    assert_eq!(api.start_requests.lock().unwrap()[4], replacement);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn restart_during_android_probe_retry_never_replays_an_unsent_or_rejected_start() {
    for reserve in [false, true] {
        check_interrupted_android_probe_retry(reserve).await;
    }
}

async fn check_interrupted_android_probe_retry(reserve: bool) {
    for stage in ["handoff", "second_handoff", "retry_after", "remeasure"] {
        let before_dispatch = matches!(stage, "handoff" | "second_handoff");
        let reads = AtomicUsize::new(0);
        let during_retry_after = stage == "retry_after";
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        if !before_dispatch {
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "probe_targets_unreachable".into(),
                    message: "rejected".into(),
                    retry_after_seconds: Some(2),
                });
        }
        let (handoff, _) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let store = Arc::new(MemoryStore::new(auth()));
        let make_core = || {
            support::core(
                api.clone(),
                store.clone(),
                Arc::new(MemoryTunnel::default()),
                Arc::new(MemoryLogger::default()),
            )
            .with_start_network_changes(handoff.subscribe())
            .with_android_start_route(availability.clone(), || std::num::NonZeroU64::new(1))
        };
        let core = make_core();
        let epoch = core.begin_start_attempt();
        let measuring = Notify::new();
        let mut initial = options();
        initial.probes = reserve_probe("old");
        let measured_route = core.measured_start_route();
        if before_dispatch {
            handoff.send_replace(());
        }
        // Drop the in-flight Start and the whole client without a Stop.
        tokio::select! {
            biased;
            _ = core.start_recovery_v2_with_probe_retry(
                initial,
                1_700_000_000,
                reserve,
                epoch,
                Some(StartProbeRetries {
                    valid_until: None,
                    measured_route,
                    before_dispatch: Box::new(|| Box::pin(async {
                        assert!(before_dispatch);
                        let first=reads.fetch_add(1,Ordering::SeqCst)==0;
                        if first && stage=="second_handoff" {
                            handoff.send_replace(());
                            return Err(CoreApiError::Retryable.into());
                        }
                        measuring.notify_one();
                        std::future::pending().await
                    })),
                    after_rejection: Box::pin(async {
                        assert!(!before_dispatch && !during_retry_after);
                        measuring.notify_one();
                        std::future::pending().await
                    }),
                }),
            ) => panic!("Start completed before interruption"),
            _ = api.start_seen.notified(), if during_retry_after => {},
            _ = measuring.notified(), if !during_retry_after => {},
            _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("retry did not begin"),
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            usize::from(before_dispatch) + usize::from(stage == "second_handoff")
        );
        drop(core);
        let interrupted = store.load().unwrap().unwrap().pending_start.unwrap();
        assert_eq!(interrupted.reserve_enabled, Some(reserve));
        assert!(interrupted.refresh_probes_on_retry, "{stage}");
        let prior_sends = usize::from(!before_dispatch);
        assert_eq!(
            api.start_calls.load(Ordering::SeqCst),
            prior_sends,
            "{stage}"
        );

        let next = make_core();
        let epoch = next.begin_start_attempt();
        let mut fresh = options();
        fresh.probes = reserve_probe("fresh");
        next.start_recovery_v2_with_probe_retry(
            fresh,
            1_700_000_010,
            reserve,
            epoch,
            Some(StartProbeRetries {
                valid_until: None,
                measured_route: next.measured_start_route(),
                before_dispatch: Box::new(|| Box::pin(async { panic!("no handoff") })),
                after_rejection: Box::pin(async { panic!("new operation should succeed") }),
            }),
        )
        .await
        .unwrap();
        next.finish_start_attempt();
        let sent = api.start_requests.lock().unwrap();
        assert_eq!(sent.len(), prior_sends + 1);
        if !before_dispatch {
            assert_eq!(sent[0].operation_id, interrupted.operation_id);
        }
        assert_eq!(sent[prior_sends].reserve_enabled, Some(reserve));
        assert_ne!(sent[prior_sends].operation_id, interrupted.operation_id);
        assert_eq!(sent[prior_sends].probes, reserve_probe("fresh"));
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn failed_transport_reset_after_probe_rejection_retires_the_rejected_start() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "probe_targets_unreachable".into(),
            message: "rejected".into(),
            retry_after_seconds: Some(2),
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let (handoff, changes) = tokio::sync::watch::channel(());
    let (_usable, availability) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(changes)
    .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
    let epoch = core.begin_start_attempt();
    let mut initial = options();
    initial.probes = reserve_probe("rejected");
    let (result, ()) = tokio::join!(
        core.start_recovery_v2_with_probe_retry(
            initial,
            1_700_000_000,
            true,
            epoch,
            Some(StartProbeRetries {
                valid_until: None,
                measured_route: core.measured_start_route(),
                before_dispatch: Box::new(|| Box::pin(async { panic!("unchanged route") })),
                after_rejection: Box::pin(async { panic!("no usable transport") }),
            }),
        ),
        async {
            api.start_seen.notified().await;
            // A handoff during the panel's Retry-After forces a reset before probing.
            api.fail_transport_reset.store(true, Ordering::SeqCst);
            handoff.send_replace(());
        }
    );
    core.finish_start_attempt();
    assert!(matches!(
        result,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    api.fail_transport_reset.store(false, Ordering::SeqCst);
    let mut next = options();
    next.probes = reserve_probe("next");
    core.start_recovery_v2(next, 1_700_000_010, true)
        .await
        .unwrap();
    let sent = api.start_requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0].operation_id, sent[1].operation_id);
    assert_eq!(sent[1].probes, reserve_probe("next"));
}

#[tokio::test(start_paused = true)]
async fn failed_transport_reset_retires_only_the_known_unsent_measurement() {
    for initially_known in [true, false] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(MemoryStore::new(auth()));
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_start_network_changes(changes)
        .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        let epoch = core.begin_start_attempt();
        let measured_route = initially_known.then(|| core.measured_start_route().unwrap());
        handoff.send_replace(());
        api.fail_transport_reset.store(true, Ordering::SeqCst);
        let result = core
            .start_recovery_v2_with_probe_retry(
                options(),
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    valid_until: None,
                    measured_route,
                    before_dispatch: Box::new(|| Box::pin(async { panic!("no usable transport") })),
                    after_rejection: Box::pin(async { panic!("no POST") }),
                }),
            )
            .await;
        core.finish_start_attempt();
        assert!(matches!(
            result,
            Err(CoreError::Api(CoreApiError::Retryable))
        ));
        assert!(api.start_requests.lock().unwrap().is_empty());
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn android_probe_retry_is_bounded_and_never_overwrites_a_cancel() {
    struct MoveAfterReplacement(Option<tokio::sync::watch::Sender<()>>);
    impl CoreLogger for MoveAfterReplacement {
        fn record(&self, event: CoreLogEvent) {
            if event.kind == "connection.start_operation_replaced" {
                if let Some(handoff) = &self.0 {
                    handoff.send_replace(());
                }
            }
        }
    }
    for (cancel, moved_again, after_write) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let api = Arc::new(MockApi::new(0));
        let rejection = CoreApiError::Rejected {
            code: "probe_targets_unreachable".into(),
            message: "Повторяем подключение".into(),
            retry_after_seconds: None,
        };
        api.start_errors
            .lock()
            .unwrap()
            .extend([rejection.clone(), rejection]);
        let store = Arc::new(MemoryStore::new(auth()));
        let (handoff, changes) = tokio::sync::watch::channel(());
        let (_usable, availability) = tokio::sync::watch::channel(());
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MoveAfterReplacement(after_write.then(|| handoff.clone()))),
        )
        .with_start_network_changes(changes)
        .with_android_start_route(availability, || std::num::NonZeroU64::new(1));
        let epoch = core.begin_start_attempt();
        let result = core
            .start_recovery_v2_with_probe_retry(
                options(),
                1_700_000_000,
                true,
                epoch,
                Some(StartProbeRetries {
                    valid_until: None,
                    measured_route: core.measured_start_route(),
                    before_dispatch: Box::new(|| Box::pin(async { panic!("unchanged route") })),
                    after_rejection: Box::pin(async {
                        if cancel {
                            let mut state = store.load().unwrap().unwrap();
                            state.pending_start.as_mut().unwrap().cancel_operation_id =
                                Some("cancel".into());
                            store.save(&state).unwrap();
                        }
                        if moved_again {
                            handoff.send_replace(());
                        }
                        Ok((reserve_probe("fresh"), None))
                    }),
                }),
            )
            .await;
        core.finish_start_attempt();
        let error = result.unwrap_err();
        let sent = api.start_requests.lock().unwrap();
        let pending = store.load().unwrap().unwrap().pending_start;
        if cancel {
            assert_eq!(sent.len(), 1);
            let pending = pending.unwrap();
            assert_eq!(pending.operation_id, sent[0].operation_id);
            assert_eq!(pending.cancel_operation_id.as_deref(), Some("cancel"));
        } else if moved_again || after_write {
            assert_eq!(sent.len(), 1);
            assert!(pending.is_none());
        } else {
            assert_eq!(sent.len(), 2);
            assert_ne!(sent[0].operation_id, sent[1].operation_id);
            assert!(pending.is_none());
            assert!(
                matches!(error, CoreError::Api(CoreApiError::Rejected { code, message, .. })
                if code == "probe_targets_unreachable" && !message.contains("Повторяем подключение"))
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_replays_in_flight_start_on_the_new_network() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    let (result, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(1),
            core.start_recovery_v2(options(), 1_700_000_000, true),
        ),
        async {
            api.start_seen.notified().await;
            let request = api.start_requests.lock().unwrap()[0].clone();
            let journal = store.load().unwrap().unwrap().pending_start.unwrap();
            assert_eq!(request.operation_id, journal.operation_id);
            api.hold_start.store(false, Ordering::SeqCst);
            // The first HTTP request never gets a reply, even after Wi-Fi is ready.
            network_change.send_replace(());
        },
    );
    result
        .expect("Start still waits for the response on the retired network")
        .expect("the replacement route should complete the same Start");

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_replays_on_handoff_after_ordinary_retries_are_exhausted() {
    let delays = RetryPolicy::default().delays_millis();
    let api = Arc::new(MockApi::new(delays.len()));
    api.redundant_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    let (result, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(5),
            core.start_recovery_v2(options(), 1_700_000_000, true),
        ),
        async {
            for _ in &delays {
                api.start_seen.notified().await;
            }
            api.hold_start.store(true, Ordering::SeqCst);
            api.start_seen.notified().await;
            assert_eq!(api.start_calls.load(Ordering::SeqCst), delays.len() + 1);
            api.hold_start.store(false, Ordering::SeqCst);
            network_change.send_replace(());
        },
    );
    result
        .expect("the last ordinary request waited for the retired transport")
        .unwrap();

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), delays.len() + 2);
    assert!(requests.iter().all(|request| request == &requests[0]));
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_replays_when_the_last_request_fails_at_the_handoff() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()))
    .with_start_network_changes(network_changes);

    let (result, ()) = tokio::join!(
        core.start_recovery_v2(options(), 1_700_000_000, true),
        async {
            api.start_seen.notified().await;
            api.hold_start.store(false, Ordering::SeqCst);
            api.release_start.notify_one();
            network_change.send_replace(());
        }
    );
    result.unwrap();
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn foreground_start_binding_replays_transport_failure_at_the_handoff() {
    let api = Arc::new(MockApi::new(0));
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);
    let epoch = core.begin_start_attempt();
    let mut observer = core.start_network_change_observer();
    let requests = AtomicUsize::new(0);
    let mut replayed = false;
    let retry_at = Mutex::new(None);
    let result = core
        .await_start_binding(epoch, &mut observer, &mut replayed, &retry_at, || async {
            if requests.fetch_add(1, Ordering::SeqCst) == 0 {
                network_change.send_replace(());
                Err(CoreApiError::Retryable)
            } else {
                Err::<(), _>(CoreApiError::Unauthorized)
            }
        })
        .await;
    assert_eq!(result.unwrap(), Err(CoreApiError::Unauthorized));
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);

    // The application normally refreshes its credentials here. A new
    // validated route must still be observed before that authorized resend.
    network_change.send_replace(());
    let result = core
        .await_start_binding(epoch, &mut observer, &mut replayed, &retry_at, || async {
            assert_eq!(api.transport_resets.load(Ordering::SeqCst), 2);
            network_change.send_replace(());
            requests.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(CoreApiError::Retryable)
        })
        .await;
    assert_eq!(result.unwrap(), Err(CoreApiError::Retryable));
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    core.finish_start_attempt();
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_handoff_interrupts_only_transport_backoff() {
    let api = Arc::new(MockApi::new(1));
    api.redundant_start.store(true, Ordering::SeqCst);
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(vec![1_000]))
    .with_start_network_changes(network_changes);

    let (result, ()) = tokio::join!(
        core.start_recovery_v2(options(), 1_700_000_000, true),
        async {
            api.start_seen.notified().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            network_change.send_replace(());
            tokio::time::timeout(Duration::from_millis(100), api.start_seen.notified())
                .await
                .expect("validated network did not interrupt the transport retry delay");
        },
    );
    result.unwrap();
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_accelerates_only_once_across_multiple_handoffs() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    let (result, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(5),
            core.start_recovery_v2(options(), 1_700_000_000, true),
        ),
        async {
            api.start_seen.notified().await;
            network_change.send_replace(());
            api.start_seen.notified().await;
            network_change.send_replace(());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);

            // The second route change must refresh a subsequent ordinary
            // attempt while preserving the explicit wait from the panel.
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "operation_in_progress".into(),
                    message: "Start is still being applied".into(),
                    retry_after_seconds: Some(2),
                });
            let retry_after = tokio::time::Instant::now();
            api.hold_start.store(false, Ordering::SeqCst);
            api.release_start.notify_one();
            api.start_seen.notified().await;
            assert!(retry_after.elapsed() >= Duration::from_secs(2));
        },
    );
    result.unwrap().unwrap();
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|request| request == &requests[0]));
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_uses_a_fresh_transport_if_the_network_changed_before_dispatch() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    // The existing pool may contain sockets from bootstrap or probing.
    // This signal arrives before the first POST has been dispatched.
    network_change.send_replace(());
    let (result, ()) = tokio::join!(
        core.start_recovery_v2(options(), 1_700_000_000, true),
        async {
            api.start_seen.notified().await;
            assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
        }
    );
    result.unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn recovery_v2_rechecks_stop_after_refreshing_transport_before_dispatch() {
    #[derive(Default)]
    struct ResetLogger(Mutex<Option<Box<dyn FnOnce() + Send>>>);

    impl CoreLogger for ResetLogger {
        fn record(&self, event: CoreLogEvent) {
            if event.kind == "connection.start_network_transport_reset" {
                if let Some(cancel) = self.0.lock().unwrap().take() {
                    cancel();
                }
            }
        }
    }

    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let logger = Arc::new(ResetLogger::default());
    let core = Arc::new(
        support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            logger.clone(),
        )
        .with_start_network_changes(network_changes),
    );
    let pending = Arc::downgrade(&core);
    *logger.0.lock().unwrap() = Some(Box::new(move || {
        assert!(pending.upgrade().unwrap().signal_start_cancellation());
    }));

    network_change.send_replace(());
    let result = core.start_recovery_v2(options(), 1_700_000_000, true).await;
    assert!(matches!(result, Err(CoreError::StartCancelled)));
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_stop_cancels_the_start_whose_reply_was_lost_during_handoff() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Cancelled));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    let (start, stop) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            core.start_recovery_v2(options(), 1_700_000_000, true),
            async {
                api.start_seen.notified().await;
                core.stop().await
            }
        )
    })
    .await
    .expect("Stop must release the blocked Start before the network comes back");
    network_change.send_replace(());
    assert!(matches!(start, Err(CoreError::StartCancelled)));
    assert!(matches!(stop, Err(CoreError::SavedConnectionUnavailable)));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    let reconciliations = api.reconcile_requests.lock().unwrap();
    assert_eq!(reconciliations.len(), 1);
    assert_eq!(
        reconciliations[0].operation_id,
        api.start_requests.lock().unwrap()[0].operation_id
    );
    assert!(reconciliations[0].cancel_if_absent);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_handoff_keeps_the_panels_retry_after_delay() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "operation_in_progress".into(),
            message: "Start is still being applied".into(),
            retry_after_seconds: Some(2),
        });
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);
    let begun = tokio::time::Instant::now();

    let (result, ()) = tokio::join!(
        core.start_recovery_v2(options(), 1_700_000_000, true),
        async {
            api.start_seen.notified().await;
            api.hold_start.store(false, Ordering::SeqCst);
            api.release_start.notify_one();
            network_change.send_replace(());
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        }
    );
    result.unwrap();
    assert!(begun.elapsed() >= Duration::from_secs(2));
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn recovery_v2_android_stop_persists_cancellation_of_an_unconfirmed_start() {
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses.lock().unwrap().extend([
        cleanup_reconciliation(OperationState::Compensating),
        cleanup_reconciliation(OperationState::Cancelled),
    ]);
    let mut stored = auth();
    let pending = StoredPendingStart {
        issued_lease_id: None,
        native_start_attempted: None,
        cancel_operation_id: None,
        ..pending_redundant_cleanup()
    };
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let (_network_change, network_changes) = tokio::sync::watch::channel(());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    // A worker wake alone cannot retire a resumable Start.
    assert!(core.complete_pending_stop().await.is_err());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        Some(pending.clone())
    );

    assert!(core.stop().await.is_err());
    let durable = store.load().unwrap().unwrap().pending_start.unwrap();
    assert_eq!(durable.operation_id, pending.operation_id);
    assert!(durable.cancel_operation_id.is_some());

    let reopened = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(reopened
        .retry_pending_stop_cleanup()
        .await
        .unwrap()
        .is_none());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert!(requests[0].cancel_if_absent);
}

#[tokio::test]
async fn local_protection_stop_seals_a_start_left_by_a_terminated_runtime() {
    let pending = StoredPendingStart {
        cancel_operation_id: None,
        issued_lease_id: None,
        native_start_attempted: None,
        ..pending_redundant_cleanup()
    };
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let (_network_change, network_changes) = tokio::sync::watch::channel(());
    let core = nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        owner,
        local.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    // Reconstructed journal, no Start future to persist cancellation on exit.
    assert!(core.stop_local_protection_for_user(&local).await.unwrap());
    let sealed = store.load().unwrap().unwrap().pending_start.unwrap();
    assert_eq!(sealed.operation_id, pending.operation_id);
    assert!(sealed.cancel_operation_id.is_some());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    drop(core);

    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Cancelled));
    let reopened = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    assert!(reopened
        .retry_pending_stop_cleanup()
        .await
        .unwrap()
        .is_none());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    let reconciliations = api.reconcile_requests.lock().unwrap();
    assert_eq!(reconciliations.len(), 1);
    assert_eq!(reconciliations[0].operation_id, pending.operation_id);
    assert!(reconciliations[0].cancel_if_absent);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn recovery_v2_local_protection_stop_retires_lost_start_reply_in_background() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let auth_owner = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let (network_change, network_changes) = tokio::sync::watch::channel(());
    let core = nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        auth_owner,
        local.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_start_network_changes(network_changes);

    let (start, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            core.start_recovery_v2(options(), 1_700_000_000, true),
            async {
                api.start_seen.notified().await;
                local.stop_local_for_user().await.unwrap();
                local.stop_local_for_user().await.unwrap();
                assert!(api.reconcile_requests.lock().unwrap().is_empty());
                network_change.send_replace(());
            }
        )
    })
    .await
    .unwrap();
    assert!(matches!(start, Err(CoreError::StartCancelled)));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);

    let durable = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(durable.cancel_operation_id.is_some());
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Cancelled));
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, durable.operation_id);
    assert!(requests[0].cancel_if_absent);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_v2_passes_both_configs_without_persisting_them() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start_recovery_v2(options(), 1_700_000_000, true)
        .await
        .unwrap();

    let request = api.start_requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(request.recovery_contract_version, Some(2));
    assert_eq!(request.redundancy_contract_version, Some(1));
    assert_eq!(request.reserve_enabled, Some(true));
    let metadata = tunnel
        .quick_connection
        .lock()
        .unwrap()
        .clone()
        .expect("Android redundancy requires connection metadata even without quick reconnect");
    assert_eq!(metadata.lease_id, "20000000-0000-4000-8000-000000000002");
    assert_eq!(metadata.layer, options().layer);
    assert_eq!(metadata.tic_connection_mode, options().tic_connection_mode);
    assert_eq!(metadata.route_mode, options().route_mode);
    assert_eq!(metadata.egress_mode, options().egress_mode);
    assert_eq!(metadata.allow_alternate, options().allow_alternate);
    assert_eq!(
        *tunnel.quick_reconnect.lock().unwrap(),
        QuickReconnect::Disabled
    );
    assert_eq!(
        request.request_fingerprint.as_deref(),
        Some("03bf9fabd0f53c63b5ae673eeb6d8230126aa89ec3cc998ea419d74c1cf0c2d3")
    );
    assert_eq!(
        tunnel.redundant_session_id.lock().unwrap().as_deref(),
        Some("20000000-0000-4000-8000-000000000001")
    );
    assert!(tunnel
        .standby_configuration
        .lock()
        .unwrap()
        .as_deref()
        .is_some_and(|value| value.contains("standby-delivered-only-to-core")));
    let stored = store.load().unwrap().unwrap();
    assert!(stored.saved_connection.is_none());
    let serialized = serde_json::to_string(&stored).unwrap();
    assert!(!serialized.contains("primary-delivered-only-to-core"));
    assert!(!serialized.contains("standby-delivered-only-to-core"));
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_v2_uses_a_fresh_operation_instead_of_a_cached_lease_id() {
    let store = Arc::new(MemoryStore::new(auth()));
    let first_api = Arc::new(MockApi::new(0));
    let first = support::core(
        first_api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    first.start(options(), 1_700_000_000).await.unwrap();
    let cached_lease_id = store
        .load()
        .unwrap()
        .unwrap()
        .saved_connection
        .unwrap()
        .lease_id;

    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store,
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start_recovery_v2(options(), 1_700_000_001, true)
        .await
        .unwrap();

    let requests = api.start_requests.lock().unwrap();
    assert_ne!(requests[0].operation_id, cached_lease_id);
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_v2_local_failure_uses_only_the_redundant_stop_contract() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    assert!(core
        .start_recovery_v2(options(), 1_700_000_000, true)
        .await
        .is_err());

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    let stops = api.redundant_stop_requests.lock().unwrap();
    assert_eq!(stops[0].session_id, "20000000-0000-4000-8000-000000000001");
    assert_eq!(stops[0].lease_id, "20000000-0000-4000-8000-000000000002");
    assert!(!stops[0].background_cleanup);
    assert!(!stops[0].retain_active_peer);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

async fn failed_start_preserves_native_replacement(status: TunnelStatus, failure_code: &str) {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    *tunnel.start_failure_code.lock().unwrap() = Some(failure_code.into());
    *tunnel.start_failure_status.lock().unwrap() = Some(status);
    tunnel
        .take_native_ownership_on_start_failure
        .store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .start_recovery_v2(options(), 1_700_000_000, true)
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Tunnel(code) if code == failure_code));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(*tunnel.status.lock().unwrap(), status);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert!(!core.has_pending_stop_cleanup().unwrap());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_survives_failed_native_stop_and_releases_on_retry_without_panel() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.set_killswitch_preference(true);
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Enforced)
    );
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    assert!(matches!(
        core.stop_locally().await,
        Err(CoreError::Tunnel(_))
    ));
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Enforced)
    );

    core.stop_locally().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
    assert!(core.killswitch_requested());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_start_uses_committed_preference_while_disable_is_unpublished() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(api, store, tunnel, Arc::new(MemoryLogger::default()));
    core.set_killswitch_preference(true);

    assert_eq!(
        core.apply_killswitch_preference(false, || Ok(()), || Ok(()))
            .await
            .unwrap(),
        Some(KillSwitchState::Off)
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Enforced)
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_start_requires_native_support_until_explicit_disable() {
    for offline in [false, true] {
        let mut stored = auth();
        stored.saved_connection = Some(StoredConnection {
            lease_id: "11111111-1111-4111-8111-111111111111".into(),
            pool_id: None,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probe_url: Some("https://5a.example.test/probe".into()),
            kind: StoredConnectionKind::DynamicWarm,
            configuration: "[Interface]\nPrivateKey = offline-secret\n".into(),
            valid_until_unix: Some(1_700_000_100),
        });
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(stored)),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let start = || async {
            if offline {
                core.start_saved_stray_offline(1_700_000_000)
                    .await
                    .map(|_| ())
            } else {
                core.start(options(), 1_700_000_000).await.map(|_| ())
            }
        };
        core.set_killswitch_preference(true);

        assert!(matches!(
            start().await,
            Err(CoreError::Tunnel(code)) if code == "desktop_killswitch_unavailable"
        ));
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
        assert!(core.killswitch_requested());

        assert_eq!(
            core.apply_killswitch_preference(
                false,
                || Ok(()),
                || {
                    core.set_killswitch_preference(false);
                    Ok(())
                }
            )
            .await
            .unwrap(),
            Some(KillSwitchState::Off)
        );
        assert!(!core.killswitch_requested());
        start().await.unwrap();
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn killswitch_start_admits_only_a_recognized_legacy_guard_for_repair() {
    for offline in [false, true] {
        for (code, recognized, lose_arm_reply) in [
            ("desktop_killswitch_unconfirmed", false, false),
            ("legacy_linux_oif_policy_unconfirmed", true, false),
            ("legacy_linux_oif_policy_unconfirmed", true, true),
            ("legacy_linux_lan_policy_unconfirmed", true, false),
            ("legacy_linux_lan_policy_unconfirmed", true, true),
        ] {
            let mut stored = auth();
            stored.saved_connection = Some(StoredConnection {
                lease_id: "11111111-1111-4111-8111-111111111111".into(),
                pool_id: None,
                layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::Standalone,
                egress_mode: EgressMode::Ipv4,
                probe_url: Some("https://5a.example.test/probe".into()),
                kind: StoredConnectionKind::DynamicWarm,
                configuration: "[Interface]\nPrivateKey = offline-secret\n".into(),
                valid_until_unix: Some(1_700_000_100),
            });
            let tunnel = Arc::new(MemoryTunnel::default());
            tunnel.killswitch_supported.store(true, Ordering::SeqCst);
            tunnel.metrics_supported.store(true, Ordering::SeqCst);
            tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
            tunnel
                .lose_killswitch_arm_reply
                .store(lose_arm_reply, Ordering::SeqCst);
            *tunnel.killswitch_status_error.lock().unwrap() = Some(code);
            let core = support::core(
                Arc::new(MockApi::new(0)),
                Arc::new(MemoryStore::new(stored)),
                tunnel.clone(),
                Arc::new(MemoryLogger::default()),
            );
            core.set_killswitch_preference(true);
            assert!(matches!(
                core.killswitch_status().await,
                Err(CoreError::Tunnel(_))
            ));

            let start = if offline {
                core.start_saved_stray_offline(1_700_000_000)
                    .await
                    .map(|_| ())
            } else {
                core.start(options(), 1_700_000_000).await.map(|_| ())
            };
            if recognized {
                if lose_arm_reply {
                    assert!(
                        matches!(start, Err(CoreError::Tunnel(code)) if code == "desktop_killswitch_unconfirmed")
                    );
                    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
                } else {
                    start.unwrap();
                }
                assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
                assert_eq!(
                    core.killswitch_status().await.unwrap(),
                    Some(KillSwitchState::Enforced)
                );
            } else {
                assert!(matches!(start, Err(CoreError::Tunnel(actual)) if actual == code));
                assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_stopped_release_checks_revision_and_waits_for_receipt() {
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.killswitch_enforced.store(true, Ordering::SeqCst);
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.set_killswitch_preference(true);

    let error = core
        .release_stopped_killswitch(|| Err(CoreError::StartCancelled), || panic!("cancelled"))
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::StartCancelled));
    assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));

    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let error = core
        .release_stopped_killswitch(|| Ok(()), || panic!("transport still running"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, CoreError::Tunnel(code) if code == "desktop_killswitch_stop_unconfirmed")
    );
    assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));

    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    tunnel
        .lose_killswitch_release_reply
        .store(true, Ordering::SeqCst);
    let error = core
        .release_stopped_killswitch(|| Ok(()), || panic!("release receipt was lost"))
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Tunnel(code) if code == "lost_release_reply"));
    assert!(core.killswitch_requested());

    core.release_stopped_killswitch(
        || Ok(()),
        || {
            core.set_killswitch_preference(false);
            Ok(())
        },
    )
    .await
    .unwrap();
    assert!(!core.killswitch_requested());
    assert!(!tunnel.killswitch_enforced.load(Ordering::SeqCst));
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_start_waits_for_disable_publication() {
    use std::{future::Future, task::Context};

    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(api, store, tunnel, Arc::new(MemoryLogger::default()));
    core.set_killswitch_preference(true);

    let mut start = Box::pin(core.start(options(), 1_700_000_000));
    core.apply_killswitch_preference(
        false,
        || Ok(()),
        || {
            let context = &mut Context::from_waker(futures::task::noop_waker_ref());
            assert!(
                start.as_mut().poll(context).is_pending(),
                "Start preempted the preference commit"
            );
            core.set_killswitch_preference(false);
            Ok(())
        },
    )
    .await
    .unwrap();
    start.await.unwrap();
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_disable_failure_restores_native_protection_before_returning() {
    for lose_release_reply in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.killswitch_supported.store(true, Ordering::SeqCst);
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.healthy_killswitch_path.store(true, Ordering::SeqCst);
        let core = support::core(
            api,
            store,
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.set_killswitch_preference(true);
        core.start(options(), 1_700_000_000).await.unwrap();
        assert_eq!(
            core.killswitch_status().await.unwrap(),
            Some(KillSwitchState::Enforced)
        );

        tunnel
            .lose_killswitch_release_reply
            .store(lose_release_reply, Ordering::SeqCst);
        let result = core
            .apply_killswitch_preference(
                false,
                || Ok(()),
                || {
                    assert!(
                        !lose_release_reply,
                        "Release must precede preference commit"
                    );
                    Err(CoreError::Storage)
                },
            )
            .await;
        if lose_release_reply {
            assert!(matches!(result, Err(CoreError::Tunnel(code)) if code == "lost_release_reply"));
        } else {
            assert!(matches!(result, Err(CoreError::Storage)));
        }
        assert!(core.killswitch_requested());
        assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
        assert_eq!(
            core.killswitch_status().await.unwrap(),
            Some(KillSwitchState::Enforced)
        );

        core.apply_killswitch_preference(
            false,
            || Ok(()),
            || {
                core.set_killswitch_preference(false);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(!core.killswitch_requested());
        assert_eq!(
            core.killswitch_status().await.unwrap(),
            Some(KillSwitchState::Off)
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_disable_identifies_a_failed_restore_only_when_protection_was_lost() {
    for (lost_reply, release_failed, expected) in [
        (true, false, "desktop_killswitch_restore_unconfirmed"),
        (false, false, "desktop_killswitch_restore_unconfirmed"),
        (false, true, "desktop_killswitch_unconfirmed"),
    ] {
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.killswitch_supported.store(true, Ordering::SeqCst);
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.healthy_killswitch_path.store(true, Ordering::SeqCst);
        let core = support::core(
            Arc::new(MockApi::new(0)),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.set_killswitch_preference(true);
        core.start(options(), 1_700_000_000).await.unwrap();

        tunnel.fail_killswitch_arm.store(true, Ordering::SeqCst);
        tunnel
            .lose_killswitch_release_reply
            .store(lost_reply, Ordering::SeqCst);
        tunnel
            .fail_killswitch_release
            .store(release_failed, Ordering::SeqCst);
        let result = core
            .apply_killswitch_preference(
                false,
                || Ok(()),
                || {
                    assert!(!lost_reply && !release_failed);
                    Err(CoreError::Storage)
                },
            )
            .await;

        assert!(matches!(result, Err(CoreError::Tunnel(code)) if code == expected));
        assert!(core.killswitch_requested());
        assert_eq!(
            tunnel.killswitch_enforced.load(Ordering::SeqCst),
            release_failed
        );
        assert_eq!(
            tunnel.fail_killswitch_arm.load(Ordering::SeqCst),
            release_failed,
            "an already-enforced policy does not need restoration"
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_disable_visible_after_storage_failure_keeps_the_native_guard_off() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.healthy_killswitch_path.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.set_killswitch_preference(true);
    core.start(options(), 1_700_000_000).await.unwrap();
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Enforced)
    );

    let result = core
        .apply_killswitch_preference(
            false,
            || Ok(()),
            || {
                core.set_killswitch_preference(false);
                Err(CoreError::Tunnel(
                    "killswitch_preference_not_durable".into(),
                ))
            },
        )
        .await;

    assert!(
        matches!(result, Err(CoreError::Tunnel(code)) if code == "killswitch_preference_not_durable")
    );
    assert!(!core.killswitch_requested());
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_cancelled_disable_preserves_guard_if_the_overtaking_stop_fails() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.healthy_killswitch_path.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.set_killswitch_preference(true);
    core.start(options(), 1_700_000_000).await.unwrap();

    tunnel
        .lose_killswitch_release_reply
        .store(true, Ordering::SeqCst);
    assert!(matches!(
        core.apply_killswitch_preference(
            false,
            || Err(CoreError::StartCancelled),
            || panic!("a stale disable must not commit"),
        )
        .await,
        Err(CoreError::StartCancelled)
    ));
    assert!(tunnel
        .lose_killswitch_release_reply
        .swap(false, Ordering::SeqCst));

    let outcome = core
        .apply_killswitch_preference(
            false,
            || Ok(()),
            || {
                // The final preference fence sees Stop after native Release.
                core.signal_start_cancellation();
                Err(CoreError::StartCancelled)
            },
        )
        .await;
    assert!(matches!(outcome, Err(CoreError::StartCancelled)));
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    assert!(matches!(
        core.stop_locally().await,
        Err(CoreError::Tunnel(_))
    ));
    assert!(core.killswitch_requested());
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Enforced)
    );
    core.stop_locally().await.unwrap();
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn killswitch_failed_release_replays_after_restart() {
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    tunnel.fail_killswitch_release.store(true, Ordering::SeqCst);
    let api = Arc::new(MockApi::new(0));
    let build = || {
        support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()))
    };
    let core = build();
    core.set_killswitch_preference(true);
    assert!(core.start(options(), 1_700_000_000).await.is_err());
    assert!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap()
            .restore_killswitch_off
    );
    assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));
    drop(core);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    assert!(build()
        .reconcile_pending_operation_for_retry()
        .await
        .is_err());
    assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));
    let resumed = build();
    resumed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();
    assert!(!tunnel.killswitch_enforced.load(Ordering::SeqCst));
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn killswitch_offline_cleanup_failure_leaves_retryable_stop() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "[Interface]\nPrivateKey = offline-secret\n".to_string(),
        valid_until_unix: Some(1_700_000_100),
    });
    for fail_stop in [true, false] {
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.killswitch_supported.store(true, Ordering::SeqCst);
        tunnel.fail_next_starts.store(1, Ordering::SeqCst);
        tunnel
            .fail_next_stops
            .store(usize::from(fail_stop), Ordering::SeqCst);
        tunnel
            .fail_killswitch_release
            .store(!fail_stop, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(stored.clone()));
        let api = Arc::new(MockApi::new(0));
        let build = || {
            support::core(
                api.clone(),
                store.clone(),
                tunnel.clone(),
                Arc::new(MemoryLogger::default()),
            )
        };
        let core = build();
        core.set_killswitch_preference(true);
        assert!(core.start_saved_stray_offline(1_700_000_000).await.is_err());
        assert_eq!(core.state().await.phase, Phase::Stopping);
        assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));
        assert!(core.has_pending_stop_cleanup().unwrap());
        drop(core);
        let resumed = build();
        resumed.retry_pending_stop_cleanup().await.unwrap();
        assert!(!resumed.has_pending_stop_cleanup().unwrap());
        assert!(!tunnel.killswitch_enforced.load(Ordering::SeqCst));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn killswitch_pre_route_guard_restores_previous_state_on_cancel_or_failure() {
    for retained in [false, true] {
        for cancel in [true, false] {
            let tunnel = Arc::new(MemoryTunnel::default());
            tunnel.killswitch_supported.store(true, Ordering::SeqCst);
            tunnel.killswitch_enforced.store(retained, Ordering::SeqCst);
            tunnel.block_start.store(true, Ordering::SeqCst);
            tunnel
                .fail_next_starts
                .store(usize::from(!cancel), Ordering::SeqCst);
            let core = Arc::new(
                support::core(
                    Arc::new(MockApi::new(0)),
                    Arc::new(MemoryStore::new(auth())),
                    tunnel.clone(),
                    Arc::new(MemoryLogger::default()),
                )
                .with_retry_policy(RetryPolicy::new(Vec::new())),
            );
            core.set_killswitch_preference(true);
            let epoch = core.begin_start_attempt();
            let running = core.clone();
            let attempt = tokio::spawn(async move {
                running
                    .start_with_cancellation_epoch(options(), 1_700_000_000, epoch)
                    .await
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while tunnel.starts.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(tunnel.killswitch_enforced.load(Ordering::SeqCst));
            if cancel {
                assert!(core.signal_start_cancellation());
            }
            tunnel.start_release.notify_one();
            let error = attempt.await.unwrap().unwrap_err();
            assert_eq!(matches!(error, CoreError::StartCancelled), cancel);
            core.finish_start_attempt();
            assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
            assert_eq!(tunnel.killswitch_enforced.load(Ordering::SeqCst), retained);
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn killswitch_rolls_back_first_arm_when_the_native_receipt_is_lost() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel
        .lose_killswitch_arm_reply
        .store(true, Ordering::SeqCst);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(api, store, tunnel.clone(), logger.clone());
    core.set_killswitch_preference(true);
    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Tunnel(code)) if code == "desktop_killswitch_unconfirmed"
    ));
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        core.killswitch_status().await.unwrap(),
        Some(KillSwitchState::Off)
    );
    assert_ne!(core.state().await.phase, Phase::Connected);
    let events = logger.0.lock().unwrap();
    let mut protection = events
        .iter()
        .filter(|event| event.kind.starts_with("kill_switch."));
    let start = protection.next().unwrap();
    let arm = protection.next().unwrap();
    let release = protection.next().unwrap();
    assert_eq!(
        (start.kind, start.code.as_deref()),
        ("kill_switch.start_check", Some("off"))
    );
    assert_eq!(
        (arm.kind, arm.code.as_deref()),
        ("kill_switch.arm", Some("desktop_killswitch_unconfirmed"))
    );
    assert_eq!(
        (release.kind, release.code.as_deref()),
        ("kill_switch.release", Some("off"))
    );
    assert!(protection.next().is_none());
}

#[tokio::test]
async fn cancelled_start_cannot_compensate_a_prepared_native_restart() {
    failed_start_preserves_native_replacement(TunnelStatus::Stopping, "tunnel_start_cancelled")
        .await;
}

#[tokio::test]
async fn cancelled_start_cannot_compensate_a_promoted_native_restart() {
    failed_start_preserves_native_replacement(TunnelStatus::Running, "tunnel_start_cancelled")
        .await;
}

#[tokio::test]
async fn cancelled_start_cannot_create_a_second_cleanup_owner_after_native_close() {
    failed_start_preserves_native_replacement(TunnelStatus::Stopped, "tunnel_start_cancelled")
        .await;
}

#[tokio::test]
async fn native_start_timeout_handoff_preserves_the_original_error() {
    failed_start_preserves_native_replacement(TunnelStatus::Stopping, "tunnel_start_timeout").await;
    failed_start_preserves_native_replacement(TunnelStatus::Stopping, "tunnel_handshake_timeout")
        .await;
}

#[tokio::test]
async fn cancelled_start_compensation_is_fenced_when_owner_changes_after_the_read() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    *tunnel.start_failure_code.lock().unwrap() = Some("tunnel_start_cancelled".into());
    *tunnel.start_failure_status.lock().unwrap() = Some(TunnelStatus::Stopping);
    tunnel
        .hold_status_after_start_failure
        .store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let task = tokio::spawn({
        let core = core.clone();
        async move { core.start_recovery_v2(options(), 1_700_000_000, true).await }
    });
    tokio::time::timeout(Duration::from_secs(5), tunnel.status_entered.notified())
        .await
        .unwrap();
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    tunnel.status_release.notify_one();
    assert!(tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert!(
        core.has_pending_stop_cleanup().unwrap(),
        "Already persisted exact cleanup must remain retryable"
    );
}

#[tokio::test]
async fn cancelled_start_stopped_reply_cannot_bypass_a_new_native_owner() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    *tunnel.start_failure_code.lock().unwrap() = Some("tunnel_start_cancelled".into());
    tunnel
        .hold_status_after_start_failure
        .store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let task = tokio::spawn({
        let core = core.clone();
        async move { core.start_recovery_v2(options(), 1_700_000_000, true).await }
    });
    tokio::time::timeout(Duration::from_secs(5), tunnel.status_entered.notified())
        .await
        .unwrap();
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    tunnel.status_release.notify_one();
    let error = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, CoreError::Tunnel(code) if code == "tunnel_start_cancelled"));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert!(core.has_pending_stop_cleanup().unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_entry_exactly_replays_a_pending_recovery_v2_start() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "pending-v2-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: Some(2),
        redundancy_contract_version: Some(1),
        reserve_enabled: Some(true),
        request_fingerprint: Some(
            "03bf9fabd0f53c63b5ae673eeb6d8230126aa89ec3cc998ea419d74c1cf0c2d3".to_string(),
        ),
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, "pending-v2-operation");
    assert_eq!(requests[0].recovery_contract_version, Some(2));
    assert_eq!(requests[0].redundancy_contract_version, Some(1));
    assert_eq!(requests[0].reserve_enabled, Some(true));
    assert_eq!(
        requests[0].request_fingerprint.as_deref(),
        Some("03bf9fabd0f53c63b5ae673eeb6d8230126aa89ec3cc998ea419d74c1cf0c2d3")
    );
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn start_diagnostics_identify_the_egress_mode_and_selected_pool() {
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        logger.clone(),
    );

    core.start(
        ConnectOptions {
            layer: Layer::Tic,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::ViaTak,
            egress_mode: EgressMode::PreferIpv6,
            probes: Vec::new(),
            allow_alternate: true,
        },
        1_700_000_000,
    )
    .await
    .unwrap();

    let events = logger.0.lock().unwrap();
    assert!(events.iter().any(|event| {
        event.kind == "connection.egress_selected" && event.code.as_deref() == Some("prefer_ipv6")
    }));
    assert!(events.iter().any(|event| {
        event.kind == "connection.pool_selected" && event.code.as_deref() == Some("pool-test")
    }));
}

#[tokio::test(flavor = "current_thread")]
async fn start_rejects_a_silent_ipv6_to_ipv4_server_downgrade() {
    let api = Arc::new(MockApi::new(0));
    api.mismatched_egress.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .start(
            ConnectOptions {
                layer: Layer::Tic,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::ViaTak,
                egress_mode: EgressMode::PreferIpv6,
                probes: Vec::new(),
                allow_alternate: true,
            },
            1_700_000_000,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "invalid_client_api_response"
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn local_dns_servers_are_forwarded_to_the_tunnel() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let dns_servers = vec![
        "9.9.9.9".parse().unwrap(),
        "149.112.112.112".parse().unwrap(),
    ];
    core.set_dns_servers(dns_servers.clone());

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(
        tunnel.options.lock().unwrap().as_ref().unwrap().dns_servers,
        dns_servers
    );
}

#[tokio::test(flavor = "current_thread")]
async fn dot_metadata_reaches_start_and_downgrade_clears_it_without_restarting_active_tunnel() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let metadata = nelomai_contracts::Dns46DotCapability {
        ready: true,
        hostname: "dns.nelomai.ru".into(),
        endpoint_ipv4s: vec!["93.184.216.34".into()],
    };
    let mut response = bootstrap();
    response.capabilities = Some(nelomai_contracts::ConnectionIntentCapability {
        revision: 1,
        expires_at: "2099-01-01T00:00:00Z".into(),
        connection_intent_recovery_v1: true,
        dns46_dot: Some(metadata.clone()),
    });
    *api.bootstrap_reply.lock().unwrap() = Some(response.clone());
    core.bootstrap(1_700_000_000).await.unwrap();
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    assert_eq!(
        tunnel.options.lock().unwrap().as_ref().unwrap().dns46_dot,
        Some(metadata)
    );
    *api.bootstrap_connection.lock().unwrap() = Some(connection);
    *api.bootstrap_reply.lock().unwrap() = None;
    core.bootstrap(1_700_000_001).await.unwrap();
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    core.stop().await.unwrap();
    *api.bootstrap_connection.lock().unwrap() = None;
    core.start(options(), 1_700_000_002).await.unwrap();
    assert!(tunnel
        .options
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .dns46_dot
        .is_none());
    core.stop().await.unwrap();
    response.capabilities.as_mut().unwrap().revision = 0;
    *api.bootstrap_reply.lock().unwrap() = Some(response);
    core.bootstrap(1_700_000_003).await.unwrap();
    core.start(options(), 1_700_000_003).await.unwrap();
    assert!(tunnel
        .options
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .dns46_dot
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn stale_bootstrap_cannot_restore_withdrawn_dot_readiness() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let mut response = bootstrap();
    response.capabilities = Some(nelomai_contracts::ConnectionIntentCapability {
        revision: 2,
        expires_at: "2099-01-01T00:00:00Z".into(),
        connection_intent_recovery_v1: true,
        dns46_dot: Some(nelomai_contracts::Dns46DotCapability {
            ready: true,
            hostname: "dns.nelomai.ru".into(),
            endpoint_ipv4s: vec!["93.184.216.34".into()],
        }),
    });
    for kind in ["older", "equal", "legacy"] {
        let mut withdrawn = response.clone();
        withdrawn.capabilities.as_mut().unwrap().revision = 3;
        withdrawn.capabilities.as_mut().unwrap().dns46_dot = None;
        *api.bootstrap_reply.lock().unwrap() = Some(withdrawn);
        core.bootstrap(1_700_000_000).await.unwrap();
        if kind == "legacy" {
            *api.bootstrap_reply.lock().unwrap() = Some(bootstrap());
            core.bootstrap(1_700_000_001).await.unwrap();
        }
        let mut late = response.clone();
        if kind == "equal" {
            late.capabilities.as_mut().unwrap().revision = 3;
        }
        *api.bootstrap_reply.lock().unwrap() = Some(late);
        core.bootstrap(1_700_000_002).await.unwrap();
        core.start(options(), 1_700_000_003).await.unwrap();
        assert!(
            tunnel
                .options
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .dns46_dot
                .is_none(),
            "{kind}"
        );
        core.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn transient_metrics_error_does_not_trigger_awg3_rebind() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metric_failures.store(1, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn persistent_metrics_error_cannot_confirm_a_running_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metric_failures.store(100, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_metrics_failed"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_failure_codes.lock().unwrap().as_slice(), &[None]);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fatal_metrics_error_is_not_reported_as_a_connected_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metric_failures.store(100, Ordering::SeqCst);
    tunnel
        .fail_tunnel_on_metrics_error
        .store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_metrics_failed"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn metrics_failure_after_a_no_handshake_sample_cannot_confirm_the_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel
        .metric_successes_before_failures
        .store(1, Ordering::SeqCst);
    tunnel.metric_failures.store(100, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_metrics_failed"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn hung_metrics_call_is_bounded_and_cannot_confirm_the_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_delay_millis.store(30_000, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let started = tokio::time::Instant::now();

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(started.elapsed() < Duration::from_secs(16));
    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_metrics_timeout"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[cfg(target_os = "macos")]
fn restartable_handshake_wake(stamp: Arc<AtomicU64>) -> nelomai_client_core::MacosStartWake {
    let initial = stamp.clone();
    nelomai_client_core::MacosStartWake::new(Some(10), move || initial.load(Ordering::SeqCst) == 10)
        .with_handshake_wake(move || {
            let current = stamp.load(Ordering::SeqCst);
            let stamp = stamp.clone();
            (current != 0).then(|| {
                nelomai_client_core::MacosStartWake::new(Some(current as i64), move || {
                    stamp.load(Ordering::SeqCst) == current
                })
            })
        })
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn accepted_initial_awg3_start_defers_queued_rebind_and_remains_cancellable() {
    for (cancel, handshake_on_wake) in [(false, false), (false, true), (true, false)] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.rebind_supported.store(true, Ordering::SeqCst);
        tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
        tunnel.hold_next_native_rebind.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let stamp = Arc::new(AtomicU64::new(10));
        let start = {
            let core = core.clone();
            let wake = restartable_handshake_wake(stamp.clone());
            tokio::spawn(async move {
                let epoch = core.begin_start_attempt();
                let result = core
                    .desktop_connection_intent_attempt_guarded(
                        options(),
                        1_700_000_000,
                        false,
                        epoch,
                        &wake,
                    )
                    .await;
                core.finish_start_attempt();
                result
            })
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            tunnel.native_rebind_entered.notified(),
        )
        .await
        .unwrap();
        assert_eq!(core.state().await.phase, Phase::Connecting);
        stamp.store(0, Ordering::SeqCst);
        tunnel.rebind_release.notify_one();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(core.state().await.phase, Phase::Connecting);
        assert!(store.load().unwrap().unwrap().pending_start.is_some());
        if cancel {
            let _ = tokio::time::timeout(Duration::from_secs(2), core.stop_locally())
                .await
                .unwrap();
            assert!(matches!(
                start.await.unwrap(),
                Err(CoreError::StartCancelled)
            ));
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
            assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
        } else {
            tunnel
                .handshake_before_rebind
                .store(handshake_on_wake, Ordering::SeqCst);
            stamp.store(11, Ordering::SeqCst);
            tokio::time::timeout(Duration::from_secs(15), start)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(core.state().await.phase, Phase::Connected);
            assert_eq!(
                tunnel.rebinds.load(Ordering::SeqCst),
                usize::from(!handshake_on_wake)
            );
            if !handshake_on_wake {
                assert_eq!(
                    tunnel
                        .rebind_guard
                        .lock()
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .wake()
                        .unwrap()
                        .wake_stamp(),
                    Some(11)
                );
            }
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        }
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn accepted_initial_awg3_start_waits_for_a_fresh_wake_after_a_late_dispatch_receipt() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let held = Arc::new(HeldStallStart::default());
    held.accepted_before_reply.store(true, Ordering::SeqCst);
    *tunnel.hold_next_stall_start.lock().unwrap() = Some(held.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let stamp = Arc::new(AtomicU64::new(10));
    let start = {
        let core = core.clone();
        let wake = restartable_handshake_wake(stamp.clone());
        tokio::spawn(async move {
            let epoch = core.begin_start_attempt();
            let result = core
                .start_with_cancellation_epoch_guarded(options(), 1_700_000_000, epoch, &wake)
                .await;
            core.finish_start_attempt();
            result
        })
    };
    held.entered.notified().await;
    stamp.store(0, Ordering::SeqCst);
    held.release.notify_one();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(core.state().await.phase, Phase::Connecting);
    assert!(store.load().unwrap().unwrap().pending_start.is_some());
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    stamp.store(11, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(15), start)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_start_rebinds_once_and_recovers_the_handshake() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_accepts_a_handshake_after_the_first_protocol_retransmission() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_delay_millis.store(6_000, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_accepts_a_post_rebind_handshake_after_a_protocol_retransmission() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_delay_millis.store(6_000, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn zero_handshake_timestamp_cannot_confirm_an_awg3_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel
        .zero_handshake_before_rebind
        .store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn zero_handshake_timestamp_after_rebind_still_fails_the_awg3_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel
        .zero_handshake_after_rebind
        .store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_successful_metrics_poll_still_reaches_handshake_recovery() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_delay_millis.store(50, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn healthy_metrics_after_rebind_replace_the_initial_metrics_error() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metric_failures.store(10, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_start_stops_and_releases_the_lease_when_handshake_never_appears() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[Some("tunnel_handshake_timeout".to_string())]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn handshake_timeout_requires_a_durable_compensation_identity_before_panel_stop() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(RejectCompensationJournalOnceStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(error, CoreError::Storage));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_some());
    assert!(stored.pending_compensation_stop.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn personal_handshake_timeout_accepts_panel_failed_and_clears_compensation() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let personal = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };

    let error = core
        .start(personal.clone(), 1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.saved_connection.is_none());
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[Some("tunnel_handshake_timeout".to_string())]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Failed
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn pinned_handshake_timeout_accepts_panel_warm_and_clears_compensation() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    api.pinned_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();
    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));

    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored
        .pinned_connection
        .as_ref()
        .and_then(|connection| connection.valid_until_unix)
        .is_some());
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dynamic_handshake_timeout_accepts_panel_warm_after_server_observed_handshake() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    api.server_observed_handshake.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.saved_connection.is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dynamic_handshake_timeout_replays_transient_stop_with_exact_marker_and_clears_on_failed() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Tunnel(code)) if code == "tunnel_handshake_timeout"
    ));
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("transient stop must retain the handshake compensation marker");
    assert!(core.local_stop_pending_cleanup().await);
    assert!(pending.accept_warm);
    assert_eq!(
        serde_json::to_value(&pending).unwrap()["failure_code"],
        "tunnel_handshake_timeout"
    );
    assert_eq!(
        pending.lease_id,
        core.state().await.connection.unwrap().lease_id
    );

    *api.stop_error.lock().unwrap() = None;
    api.stop_as_failed.store(true, Ordering::SeqCst);
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[
            Some("tunnel_handshake_timeout".to_string()),
            Some("tunnel_handshake_timeout".to_string())
        ]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.saved_connection.is_none());
    assert_eq!(reconstructed.state().await.phase, Phase::Ready);
    assert_eq!(
        reconstructed.state().await.connection.unwrap().status,
        LeaseStatus::Failed
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dynamic_handshake_timeout_replays_applied_lost_stop_with_exact_failure_code() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
    api.applied_stop_replays_as_released
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Tunnel(code)) if code == "tunnel_handshake_timeout"
    ));
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("lost applied stop must retain the handshake compensation marker");
    assert_eq!(
        pending.lease_id,
        core.state().await.connection.unwrap().lease_id
    );

    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[
            Some("tunnel_handshake_timeout".to_string()),
            Some("tunnel_handshake_timeout".to_string())
        ]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.saved_connection.is_none());
    assert_eq!(reconstructed.state().await.phase, Phase::Ready);
    assert_eq!(
        reconstructed.state().await.connection.unwrap().status,
        LeaseStatus::Released
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn handshake_timeout_surfaces_dynamic_cache_reconciliation_failure() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let store = Arc::new(RejectDynamicCacheRemovalStore::new(auth()));
    let core = support::core(api, store.clone(), tunnel, logger.clone());

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(error, CoreError::Storage));
    assert!(store.load().unwrap().unwrap().saved_connection.is_some());
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.start_compensation_storage_failed"));
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_000).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn pinned_awg3_handshake_timeout_blocks_offline_cache_until_online_reissue() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    api.pinned_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    let stored = store.load().unwrap().unwrap();
    let pinned = stored.pinned_connection.unwrap();
    let retry_not_before = pinned.valid_until_unix.unwrap();
    assert!(retry_not_before > 1_700_000_000);
    assert!(matches!(
        core.start_saved_stray_offline(retry_not_before - 1).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert!(matches!(
        core.start_saved_stray_offline(retry_not_before).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert!(matches!(
        core.start(options(), retry_not_before).await,
        Err(CoreError::Tunnel(code)) if code == "tunnel_handshake_timeout"
    ));
    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_eq!(operation_ids[0], operation_ids[1]);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_rebind_has_a_bounded_window() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_delay_millis.store(10_000, Ordering::SeqCst);
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let started = tokio::time::Instant::now();

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "udp_rebind_timeout"
    ));
    assert!(started.elapsed() < Duration::from_secs(12));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_rebind_still_gets_a_separate_post_rebind_handshake_window() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.metrics_delay_millis.store(200, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_delay_millis.store(2_900, Ordering::SeqCst);
    tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.handshake_recovered"));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn awg3_rebind_backend_error_is_preserved_for_service_recovery() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_failures.store(1, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_rebind_failed"
    ));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn online_awg3_cleanup_failure_is_returned_and_remains_stoppable() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(api.clone(), store.clone(), tunnel.clone(), logger.clone());

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_stop_failed"
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert!(api.stop_failure_codes.lock().unwrap().is_empty());
    let stored = store.load().unwrap().unwrap();
    assert!(stored.saved_connection.is_some());
    assert!(stored.pending_start.is_some());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    let pending = stored
        .pending_compensation_stop
        .expect("handshake cleanup failure must retain the exact panel compensation");
    assert_eq!(
        serde_json::to_value(&pending).unwrap()["failure_code"],
        "tunnel_handshake_timeout"
    );
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.handshake_cleanup_failed"));

    core.stop().await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id]
    );
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[Some("tunnel_handshake_timeout".to_string())]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_is_single_flight_and_rotates_tokens_once() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));

    let stale = support::snapshot("stale-access");
    let (first, second) = tokio::join!(
        core.refresh_access_token(&stale),
        core.refresh_access_token(&stale)
    );
    assert_eq!(first.unwrap().access_token(), "fresh-access");
    assert_eq!(second.unwrap().access_token(), "fresh-access");
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.refresh_token.as_deref(), Some("fresh-refresh"));
}

#[tokio::test(flavor = "current_thread")]
async fn sign_out_cannot_be_undone_by_an_in_flight_token_refresh() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));

    let refresh_core = core.clone();
    let refresh = tokio::spawn(async move {
        refresh_core
            .refresh_access_token(&support::snapshot("stale-access"))
            .await
    });
    while api.refresh_calls.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    core.sign_out().await.unwrap();
    assert!(matches!(
        refresh.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));

    let stored = store.load().unwrap().unwrap();
    assert!(stored.access_token.is_none());
    assert!(stored.refresh_token.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_a_delayed_actual_core_bootstrap_callback() {
    let api = Arc::new(MockApi::new(0));
    api.hold_bootstrap.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let bootstrap_core = core.clone();
    let pending = tokio::spawn(async move { bootstrap_core.bootstrap(1_700_000_000).await });
    api.bootstrap_entered.notified().await;
    core.sign_out().await.unwrap();
    let after_logout = store.load().unwrap();
    api.release_bootstrap.notify_one();
    assert!(matches!(
        pending.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert_eq!(store.load().unwrap(), after_logout);
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_refreshes_an_expired_access_token_without_signing_out() {
    let api = Arc::new(MockApi::new(0));
    api.reject_stale_bootstrap.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let response = core.bootstrap(1_700_000_000).await.unwrap();

    assert_eq!(response.request_id, "req-bootstrap");
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.load().unwrap().unwrap().access_token.as_deref(),
        Some("fresh-access")
    );
    assert_ne!(core.state().await.phase, Phase::SignedOut);
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_without_refresh_preserves_a_stale_session_for_external_recovery() {
    let api = Arc::new(MockApi::new(0));
    let running = connection("22222222-2222-4222-8222-222222222222");
    *api.bootstrap_connection.lock().unwrap() = Some(running.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    let before = core.state().await;
    assert_eq!(before.phase, Phase::Connected);
    api.reject_stale_bootstrap.store(true, Ordering::SeqCst);

    for _ in 0..2 {
        let error = core
            .bootstrap_without_refresh(1_700_000_001)
            .await
            .unwrap_err();
        assert!(matches!(error, CoreError::Api(CoreApiError::Unauthorized)));
        // This is an external-recovery preflight, not an authoritative logout.
        // A concurrent UI poll must keep Stop available until recovery settles.
        assert_eq!(core.state().await, before);
    }
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 0);
    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.access_token.as_deref(), Some("stale-access"));
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-secret"));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);

    // The existing ordinary fallback can still refresh and restore the same VPN.
    core.bootstrap(1_700_000_002).await.unwrap();
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(core.state().await.connection, Some(running));
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_without_refresh_preserves_authoritative_non_auth_failures() {
    for (error, expected) in [
        (CoreApiError::AccessExpired, Phase::AccessExpired),
        (
            CoreApiError::Rejected {
                code: "request_rejected".into(),
                message: "Rejected".into(),
                retry_after_seconds: None,
            },
            Phase::Error,
        ),
        (CoreApiError::Retryable, Phase::ServerUnavailable),
    ] {
        let api = Arc::new(MockApi::new(0));
        api.bootstrap_binding_without_connection
            .store(true, Ordering::SeqCst);
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        assert_eq!(core.state().await.phase, Phase::Ready);
        *api.bootstrap_error.lock().unwrap() = Some(error);
        assert!(core.bootstrap_without_refresh(1_700_000_001).await.is_err());
        assert_eq!(core.state().await.phase, expected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_final_unauthorized_after_refresh_still_signs_out() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    *api.bootstrap_error.lock().unwrap() = Some(CoreApiError::Unauthorized);
    assert!(matches!(
        core.bootstrap_without_refresh(1_700_000_001).await,
        Err(CoreError::Api(CoreApiError::Unauthorized))
    ));
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(matches!(
        core.bootstrap(1_700_000_002).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::SignedOut);
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_without_refresh_cannot_restore_state_after_concurrent_logout() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    api.reject_stale_bootstrap.store(true, Ordering::SeqCst);
    api.hold_bootstrap.store(true, Ordering::SeqCst);
    let pending = core.bootstrap_without_refresh(1_700_000_001);
    tokio::pin!(pending);
    tokio::select! {
        _ = api.bootstrap_entered.notified() => {},
        result = &mut pending => panic!("bootstrap must be held: {result:?}"),
    }
    core.sign_out().await.unwrap();
    api.release_bootstrap.notify_one();
    assert!(matches!(pending.await, Err(CoreError::StartCancelled)));
    assert_eq!(core.state().await.phase, Phase::SignedOut);
}

#[tokio::test(flavor = "current_thread")]
async fn access_only_core_read_preserves_owner_credentials_and_runtime_state() {
    let api = Arc::new(MockApi::new(0));
    let mut original = auth();
    original.compatibility = Some(StoredCompatibility {
        update_required: false,
        observed_at_unix: 1_700_000_000,
    });
    let expected_install_secret = original.install_secret.clone();
    let expected_compatibility = original.compatibility.clone();
    let store = Arc::new(MemoryStore::new(original));
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert_eq!(
        core.access_snapshot().await.unwrap().access_token(),
        "stale-access"
    );

    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.install_secret, expected_install_secret);
    assert_eq!(stored.compatibility, expected_compatibility);
    assert_eq!(stored.access_token.as_deref(), Some("stale-access"));
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-secret"));
}

#[tokio::test(flavor = "current_thread")]
async fn start_refreshes_once_and_reuses_the_same_operation() {
    let api = Arc::new(MockApi::new(0));
    api.reject_stale_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_eq!(operation_ids[0], operation_ids[1]);
    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.access_token.as_deref(), Some("fresh-access"));
    assert_eq!(stored.refresh_token.as_deref(), Some("fresh-refresh"));
    assert!(stored.saved_connection.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn start_timeout_is_not_replaced_by_pending_redundant_cleanup() {
    for (cause, cleanup) in [
        ("tunnel_start_timeout", "redundancy_stop_pending"),
        ("tunnel_handshake_timeout", "redundant_stop_pending"),
        ("service_start_reply_timeout", "redundancy_stop_pending"),
        ("service_start_reply_eof", "redundancy_stop_pending"),
        ("service_start_reply_io", "redundancy_stop_pending"),
    ] {
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.fail_next_starts.store(1, Ordering::SeqCst);
        *tunnel.start_failure_code.lock().unwrap() = Some(cause.into());
        tunnel
            .leave_failed_on_start_failure
            .store(true, Ordering::SeqCst);
        tunnel.fail_next_stops.store(1, Ordering::SeqCst);
        *tunnel.stop_failure_code.lock().unwrap() = Some(cleanup.into());
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api,
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let error = core.start(options(), 1_700_000_000).await.unwrap_err();
        assert!(matches!(error, CoreError::Tunnel(code) if code == cause));
        assert_eq!(core.state().await.phase, Phase::Stopping);
        let pending = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        core.stop().await.unwrap();
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert!(!pending.operation_id.is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn local_start_failure_stops_the_panel_lease_and_returns_to_ready() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(error.to_string().contains("test_start_failed"));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.local_start_failed"));
}

#[tokio::test(flavor = "current_thread")]
async fn failed_fixed_start_accepts_panel_release_and_clears_compensation() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let fixed = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };

    let start_error = core.start(fixed, 1_700_000_000).await.unwrap_err();
    assert!(start_error.to_string().contains("test_start_failed"));

    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Released
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn warm_start_local_stop_keeps_server_cleanup_until_acknowledged() {
    let api = Arc::new(MockApi::new(0));
    api.warm_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    core.start(options(), 1_700_000_000).await.unwrap();
    core.stop_locally().await.unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(core.has_pending_stop_cleanup().unwrap());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    assert!(core.stop().await.is_err());
    assert!(core.has_pending_stop_cleanup().unwrap());
    *api.stop_error.lock().unwrap() = None;
    core.stop().await.unwrap();
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    let calls = api.stop_calls.load(Ordering::SeqCst);
    core.stop_locally().await.unwrap();
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), calls);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_local_stop_preserves_auth_for_exact_cleanup_replay() {
    // Dropping the speculative access future poisons the real private IPC
    // channel. Exercise ordinary fresh and reused-WARM leases, not pair Stop.
    for warm_start in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.warm_start.store(warm_start, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(DropSensitiveAuth {
            inner: Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                local.clone(),
            )),
            blocked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            owner.clone(),
            local,
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));
        let connected = core.start(options(), 1_700_000_000).await.unwrap();
        owner.blocked.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(1), core.stop_locally())
            .await
            .expect("local Stop must not wait for auth")
            .unwrap();
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        let pending = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        assert_eq!(pending.lease_id, connected.lease_id);
        assert!(pending.accept_warm);
        assert!(pending.redundant_session_id.is_none());
        owner.blocked.store(false, Ordering::SeqCst);
        *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
        let retry = core.stop().await;
        assert!(
            matches!(retry, Err(CoreError::Api(CoreApiError::Retryable))),
            "cleanup did not reach the retryable panel: {retry:?}"
        );
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        *api.stop_error.lock().unwrap() = None;
        let stopped = core
            .stop()
            .await
            .expect("auth must survive local Stop for durable replay");
        assert_eq!(stopped.lease_id, connected.lease_id);
        assert_eq!(stopped.status, LeaseStatus::Warm);
        let ready = core.state().await;
        assert_eq!(ready.phase, Phase::Ready);
        assert_eq!(ready.connection.as_ref(), Some(&stopped));
        assert!(stopped.session_id.is_none());
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert_eq!(
            api.stop_operation_ids.lock().unwrap().as_slice(),
            &[pending.operation_id.clone(), pending.operation_id]
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn warm_start_direct_stop_still_contacts_panel() {
    let api = Arc::new(MockApi::new(0));
    api.warm_start.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn warm_start_failed_direct_stop_is_retried() {
    let api = Arc::new(MockApi::new(0));
    api.warm_start.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    core.start(options(), 1_700_000_000).await.unwrap();
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    assert!(core.stop().await.is_err());
    *api.stop_error.lock().unwrap() = None;
    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 2);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn warm_start_pending_stop_survives_core_reconstruction() {
    let api = Arc::new(MockApi::new(0));
    api.warm_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    core.stop_locally().await.unwrap();
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    drop(core);
    let restored = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    restored.stop().await.unwrap();
    assert!(!restored.has_pending_stop_cleanup().unwrap());
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id]
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn unavailable_panel_does_not_delay_local_close_or_lose_control_replay() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    api.hold_stop.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(1), core.stop_locally())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert!(core.local_stop_pending_cleanup().await);
    api.hold_stop.store(false, Ordering::SeqCst);
    core.stop().await.unwrap();
    let ids = api.stop_operation_ids.lock().unwrap();
    assert_eq!(ids.len(), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_local_stop_journals_cleanup_and_replays_after_restart() {
    let api = Arc::new(MockApi::new(0));
    let events = Arc::new(Mutex::new(Vec::new()));
    *api.operation_events.lock().unwrap() = Some(events.clone());
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let connected = core.start(options(), 1_700_000_000).await.unwrap();
    let stopped = core.stop_locally().await.unwrap();
    assert_eq!(stopped, connected);
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(core.local_stop_pending_cleanup().await);
    assert_eq!(events.lock().unwrap().as_slice(), &["local_stop"]);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    core.stop_locally().await.unwrap();
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .as_ref(),
        Some(&pending)
    );
    assert!(core.stop().await.is_err());
    assert!(core.local_stop_pending_cleanup().await);
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    reconstructed.bootstrap(1_700_000_001).await.unwrap();
    assert!(reconstructed.local_stop_pending_cleanup().await);
    assert!(reconstructed.stop().await.is_err());
    assert!(reconstructed.local_stop_pending_cleanup().await);
    *api.stop_error.lock().unwrap() = None;
    reconstructed.stop().await.unwrap();
    assert!(!reconstructed.local_stop_pending_cleanup().await);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[
            pending.operation_id.clone(),
            pending.operation_id.clone(),
            pending.operation_id
        ]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_local_stop_failure_retains_cleanup_without_claiming_local_disconnect() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    assert!(core.stop_locally().await.is_err());
    assert!(!core.local_stop_pending_cleanup().await);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_some());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    core.stop_locally().await.unwrap();
    assert!(core.local_stop_pending_cleanup().await);
    assert!(core.start_saved_stray_offline(1_700_000_001).await.is_err());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_local_stop_cleanup_fences_new_starts_and_conflicting_leases() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    core.start(options(), 1_700_000_000).await.unwrap();
    core.stop_locally().await.unwrap();
    assert!(core.start(options(), 1_700_000_001).await.is_err());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    *api.bootstrap_connection.lock().unwrap() = Some(connection("different-lease"));
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    reconstructed.bootstrap(1_700_000_002).await.unwrap();
    assert!(!reconstructed.local_stop_pending_cleanup().await);
    assert!(reconstructed.stop().await.is_err());
    assert!(reconstructed.stop_locally().await.is_err());
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .as_ref(),
        Some(&pending)
    );
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn failed_local_start_compensation_reuses_its_stop_id_after_process_reconstruction() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(core.start(options(), 1_700_000_000).await.is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("failed-start compensation must be durable before the first stop");
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone()]
    );

    *api.stop_error.lock().unwrap() = None;
    let issued = connection(&pending.lease_id);
    *api.bootstrap_connection.lock().unwrap() = Some(issued);
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    reconstructed.bootstrap(1_700_000_001).await.unwrap();
    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.pending_start.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_core_replays_applied_compensation_stop_when_bootstrap_omits_terminal_lease()
{
    let api = Arc::new(MockApi::new(0));
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
    api.applied_stop_replays_as_released
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(core.start(options(), 1_700_000_000).await.is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("lost applied stop response must retain its durable identity");
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone()]
    );
    assert!(api.bootstrap_connection.lock().unwrap().is_none());

    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let bootstrap = reconstructed.bootstrap(1_700_000_001).await.unwrap();
    assert!(bootstrap.connection.is_none());
    assert!(reconstructed.state().await.connection.is_none());

    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.pending_start.is_none());
    assert_eq!(
        reconstructed.state().await.connection.unwrap().status,
        LeaseStatus::Released
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn failed_local_start_waits_for_durable_compensation_identity_before_stopping_panel_lease() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(RejectCompensationJournalOnceStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Storage)
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    let stored_after_failure = store.load().unwrap().unwrap();
    let pending = stored_after_failure.pending_start.as_ref().unwrap();
    #[cfg(not(target_os = "android"))]
    assert_eq!(pending.native_start_attempted, Some(true));
    #[cfg(target_os = "android")]
    let _ = pending;
    assert!(stored_after_failure.pending_compensation_stop.is_none());
    let lease_id = core
        .state()
        .await
        .connection
        .expect("failed start must retain the issued lease")
        .lease_id;

    *api.bootstrap_connection.lock().unwrap() = Some(connection(&lease_id));
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    reconstructed.bootstrap(1_700_000_001).await.unwrap();

    assert!(reconstructed.start(options(), 1_700_000_001).await.is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("recovered storage must contain the compensation identity before panel stop");
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone()]
    );

    *api.stop_error.lock().unwrap() = None;
    reconstructed.stop().await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.pending_start.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_retry_finishes_failed_start_compensation_with_the_same_stop_id() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(core.start(options(), 1_700_000_000).await.is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    *api.stop_error.lock().unwrap() = None;

    core.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn explicit_stop_finishes_failed_start_compensation_with_the_same_stop_id() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(core.start(options(), 1_700_000_000).await.is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    *api.stop_error.lock().unwrap() = None;

    core.stop().await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[tokio::test]
async fn pending_cancelled_start_without_connection_reports_local_close_during_cleanup() {
    let mut stored = auth();
    stored.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        inferred_release: false,
        start_operation_id: None,
        operation_id: "durable-stop".into(),
        lease_id: "issued-lease".into(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: true,
        failure_code: None,
    });
    let api = Arc::new(MockApi::new(0));
    api.hold_stop.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        Arc::new(MemoryStore::new(stored)),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let stopping = {
        let core = core.clone();
        tokio::spawn(async move { core.stop().await })
    };
    api.stop_seen.notified().await;
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(core.state().await.connection.is_none());
    let locally_closed = core.local_stop_pending_cleanup().await;
    api.release_stop.notify_one();
    stopping.await.unwrap().unwrap();
    assert!(
        locally_closed,
        "confirmed local close must not require a published connection"
    );
    assert!(!core.local_stop_pending_cleanup().await);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_core_without_authoritative_bootstrap_replays_failed_start_compensation() {
    let mut stored_auth = auth();
    stored_auth.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "durable-stop".to_string(),
        lease_id: "issued-lease".to_string(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: true,
        failure_code: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    core.reconcile_pending_operation_for_retry().await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &["durable-stop".to_string()]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_core_replays_recovery_v2_compensation_without_legacy_stop() {
    let mut stored_auth = auth();
    stored_auth.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "durable-v2-stop".to_string(),
        lease_id: "20000000-0000-4000-8000-000000000002".to_string(),
        recovery_contract_version: Some(2),
        redundant_session_id: Some("20000000-0000-4000-8000-000000000001".to_string()),
        accept_warm: true,
        failure_code: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    core.reconcile_pending_operation_for_retry().await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
    let requests = api.redundant_stop_requests.lock().unwrap();
    assert_eq!(requests[0].operation_id, "durable-v2-stop");
    assert_eq!(
        requests[0].session_id,
        "20000000-0000-4000-8000-000000000001"
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_legacy_pinned_compensation_migrates_before_exact_replay() {
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "legacy-pinned-start".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: true,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    stored_auth.pinned_connection = Some(StoredConnection {
        lease_id: "legacy-pinned-lease".to_string(),
        pool_id: Some("pool-test".to_string()),
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::Pinned,
        configuration: awg3_configuration("legacy-pinned-secret"),
        valid_until_unix: None,
    });
    stored_auth.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "legacy-pinned-stop".to_string(),
        lease_id: "legacy-pinned-lease".to_string(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: false,
        failure_code: Some("tunnel_handshake_timeout".to_string()),
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    api.pinned_start.store(true, Ordering::SeqCst);
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.reconcile_pending_operation_for_retry().await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    let migrated = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("legacy compensation must remain durable after a transient replay");
    assert!(migrated.accept_warm);
    assert_eq!(migrated.operation_id, "legacy-pinned-stop");

    *api.stop_error.lock().unwrap() = None;
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &["legacy-pinned-stop", "legacy-pinned-stop"]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.pinned_connection.unwrap().valid_until_unix.is_some());
    assert_eq!(reconstructed.state().await.phase, Phase::Ready);
    assert_eq!(
        reconstructed.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn unrelated_dynamic_connection_cannot_migrate_a_legacy_fixed_compensation() {
    let mut stored_auth = auth();
    stored_auth.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "legacy-fixed-stop".to_string(),
        lease_id: "legacy-fixed-lease".to_string(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: false,
        failure_code: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        status: LeaseStatus::Warm,
        ..connection("unrelated-dynamic-lease")
    });
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();

    assert!(matches!(
        core.reconcile_pending_operation_for_retry().await,
        Err(CoreError::Storage)
    ));

    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    assert!(!pending.accept_warm);
    assert_eq!(pending.lease_id, "legacy-fixed-lease");
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_terminal_compensation_does_not_accept_a_warm_personal_response() {
    let mut stored_auth = auth();
    stored_auth.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "terminal-stop".to_string(),
        lease_id: "personal-lease".to_string(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: false,
        failure_code: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "connection_release_pending"
    ));

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &["terminal-stop".to_string()]
    );
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap()
            .operation_id,
        "terminal-stop"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn partial_local_start_failure_stops_local_before_panel_compensation() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    tunnel
        .leave_running_on_start_failure
        .store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    core.start(options(), 1_700_000_000).await.unwrap_err();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn failed_local_status_is_stopped_before_panel_compensation() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    tunnel
        .leave_failed_on_start_failure
        .store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    core.start(options(), 1_700_000_000).await.unwrap_err();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn storage_failure_before_start_never_allocates_a_panel_lease() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api.clone(),
        Arc::new(FailingSaveStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(error, nelomai_client_core::CoreError::Storage));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert!(core.state().await.connection.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn interrupted_start_reuses_its_durable_operation_id() {
    let api = Arc::new(MockApi::new(0));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "pending-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(
        api.operation_ids.lock().unwrap().as_slice(),
        ["pending-operation"]
    );
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn legacy_pending_start_without_allow_alternate_exact_replays_normal_dynamic_intent() {
    let api = Arc::new(MockApi::new(0));
    let stored_auth: StoredAuth = serde_json::from_value(serde_json::json!({
        "install_secret": "legacy-install-secret",
        "access_token": "stale-access",
        "refresh_token": "refresh-secret",
        "pending_start": {
            "operation_id": "legacy-pending-operation",
            "layer": "stray",
            "tic_connection_mode": "dynamic",
            "route_mode": "standalone"
        }
    }))
    .unwrap();
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let mut normal_dynamic_options = options();
    normal_dynamic_options.allow_alternate = true;

    core.connection_intent_attempt(normal_dynamic_options, 1_700_000_000)
        .await
        .unwrap();

    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, "legacy-pending-operation");
    assert!(requests[0].allow_alternate);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[test]
fn persisted_pending_start_is_cancellable_immediately_after_core_construction() {
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "pending-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(stored_auth)),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert!(core.signal_start_cancellation());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn legacy_entry_replays_the_stored_recovery_contract_without_mutating_it() {
    let api = Arc::new(MockApi::new(1));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "pending-recovery-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: Some(1),
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: Some("stored-fingerprint".to_string()),
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, "pending-recovery-operation");
    assert_eq!(requests[0].recovery_contract_version, Some(1));
    assert_eq!(
        requests[0].request_fingerprint.as_deref(),
        Some("stored-fingerprint")
    );
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        Some(StoredPendingStart {
            operation_id: "pending-recovery-operation".to_string(),
            issued_lease_id: None,
            native_start_attempted: None,
            refresh_probes_on_retry: false,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            allow_alternate: false,
            probes: Vec::new(),
            recovery_contract_version: Some(1),
            redundancy_contract_version: None,
            reserve_enabled: None,
            request_fingerprint: Some("stored-fingerprint".to_string()),
            cancel_operation_id: None,
        })
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn recovery_entry_replays_the_stored_legacy_contract_without_mutating_it() {
    let api = Arc::new(MockApi::new(1));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "pending-legacy-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert!(matches!(
        core.connection_intent_attempt(options(), 1_700_000_000)
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, "pending-legacy-operation");
    assert_eq!(requests[0].recovery_contract_version, None);
    assert_eq!(requests[0].request_fingerprint, None);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .unwrap()
            .cancel_operation_id,
        None
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_different_start_intent_cannot_replace_an_unresolved_operation() {
    let api = Arc::new(MockApi::new(0));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "unresolved-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let mut different_options = options();
    different_options.layer = Layer::Tic;
    different_options.route_mode = RouteMode::ViaTak;
    different_options.egress_mode = EgressMode::PreferIpv6;

    let error = core
        .start(different_options, 1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "operation_in_progress"
    ));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .unwrap()
            .operation_id,
        "unresolved-operation"
    );
}

fn pending_explicit_start() -> StoredPendingStart {
    StoredPendingStart {
        operation_id: "old-stray-start".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        redundancy_contract_version: None,
        reserve_enabled: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    }
}

fn pending_redundant_cleanup() -> StoredPendingStart {
    StoredPendingStart {
        recovery_contract_version: Some(2),
        redundancy_contract_version: Some(1),
        reserve_enabled: Some(true),
        request_fingerprint: Some("a".repeat(64)),
        cancel_operation_id: Some("pending-cancel".into()),
        ..pending_explicit_start()
    }
}

fn cached_stray_connection(lease_id: &str, kind: StoredConnectionKind) -> StoredConnection {
    StoredConnection {
        lease_id: lease_id.into(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: None,
        kind,
        configuration: "[Interface]\nPrivateKey = offline-secret\n".into(),
        valid_until_unix: Some(1_700_000_100),
    }
}

fn cleanup_reconciliation(state: OperationState) -> OperationReconcileResponse {
    OperationReconcileResponse {
        invalidated_lease_ids: None,
        previous_warm_releases_unknown: false,
        stop_acceptance: None,
        api_version: ApiVersion::V1,
        request_id: "cleanup-reconcile".into(),
        state,
        cancel_requested: true,
        lease_id: None,
        lease_status: None,
        retry_count: 1,
        next_attempt_at: None,
    }
}

#[tokio::test]
async fn cancelled_async_start_reconciles_original_operation_before_native_ownership() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let issued_lease_id = "20000000-0000-4000-8000-000000000002";
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            invalidated_lease_ids: Some(vec![issued_lease_id.into()]),
            ..cleanup_reconciliation(OperationState::Cancelled)
        });
    let mut stored = auth();
    let unrelated_cache =
        cached_stray_connection("unrelated-lease", StoredConnectionKind::DynamicWarm);
    stored.saved_connection = Some(unrelated_cache.clone());
    stored.pinned_connection = Some(StoredConnection {
        lease_id: issued_lease_id.into(),
        pool_id: Some("pool-test".into()),
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: None,
        kind: StoredConnectionKind::Pinned,
        configuration: "old-pinned-configuration".into(),
        valid_until_unix: None,
    });
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_recovery_v2_with_cancellation_epoch(options(), 1_700_000_000, true, epoch)
                .await
        })
    };
    api.start_seen.notified().await;
    assert!(core.signal_start_cancellation());
    api.release_start.notify_one();
    assert!(matches!(
        attempt.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    core.finish_start_attempt();
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    {
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].operation_id,
            api.operation_ids.lock().unwrap()[0]
        );
        assert!(requests[0].cancel_if_absent);
        assert_eq!(requests[0].contract_version, 2);
    }
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert!(store.load().unwrap().unwrap().pinned_connection.is_none());
    assert_eq!(
        store.load().unwrap().unwrap().saved_connection,
        Some(unrelated_cache)
    );
    api.hold_start.store(false, Ordering::SeqCst);
    core.start_recovery_v2(options(), 1_700_000_001, true)
        .await
        .unwrap();
    let ids = api.operation_ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
}

#[tokio::test]
async fn cancelled_async_start_persists_cache_removal_and_marker_atomically() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let mut stored = auth();
    let lease_id = "20000000-0000-4000-8000-000000000002";
    stored.saved_connection = Some(cached_stray_connection(
        lease_id,
        StoredConnectionKind::DynamicWarm,
    ));
    stored.pinned_connection = Some(cached_stray_connection(
        lease_id,
        StoredConnectionKind::Pinned,
    ));
    let store = Arc::new(RejectDynamicCacheRemovalStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_recovery_v2_with_cancellation_epoch(options(), 1_700_000_000, true, epoch)
                .await
        })
    };
    api.start_seen.notified().await;
    core.signal_start_cancellation();
    api.release_start.notify_one();
    assert!(matches!(attempt.await.unwrap(), Err(CoreError::Storage)));
    core.finish_start_attempt();
    let retained = store.load().unwrap().unwrap();
    assert!(retained
        .pending_start
        .as_ref()
        .unwrap()
        .cancel_operation_id
        .is_none());
    assert!(retained.saved_connection.is_some());
    assert!(retained.pinned_connection.is_some());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    let reconstructed = support::core(
        api,
        store,
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    assert!(matches!(
        reconstructed.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unresolved_v2_start_blocks_offline_cache_with_or_without_cancel_marker() {
    for marked in [false, true] {
        for kind in [
            StoredConnectionKind::DynamicWarm,
            StoredConnectionKind::Pinned,
        ] {
            let mut stored = auth();
            let mut pending = pending_redundant_cleanup();
            if !marked {
                pending.cancel_operation_id = None;
            }
            stored.pending_start = Some(pending);
            let cache = cached_stray_connection("cached-lease", kind);
            match kind {
                StoredConnectionKind::Pinned => stored.pinned_connection = Some(cache),
                _ => stored.saved_connection = Some(cache),
            }
            let tunnel = Arc::new(MemoryTunnel::default());
            let core = support::core(
                Arc::new(MockApi::new(0)),
                Arc::new(MemoryStore::new(stored)),
                tunnel.clone(),
                Arc::new(MemoryLogger::default()),
            );
            assert!(
                matches!(
                    core.start_saved_stray_offline(1_700_000_001).await,
                    Err(CoreError::SavedConnectionUnavailable)
                ),
                "marked={marked}, kind={kind:?}"
            );
            assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn cancelled_start_replay_repairs_old_cache_before_clearing_its_barrier() {
    let mut stored = auth();
    let pending = pending_redundant_cleanup();
    stored.pending_start = Some(pending.clone());
    stored.saved_connection = Some(cached_stray_connection(
        "unknown-old-lease",
        StoredConnectionKind::DynamicWarm,
    ));
    stored.pinned_connection = Some(cached_stray_connection(
        "other-old-lease",
        StoredConnectionKind::Pinned,
    ));
    let store = Arc::new(RejectDynamicCacheRemovalStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    assert!(matches!(core.stop().await, Err(CoreError::Storage)));
    let retained = store.load().unwrap().unwrap();
    assert_eq!(retained.pending_start.as_ref(), Some(&pending));
    assert!(retained.saved_connection.is_some());
    assert!(retained.pinned_connection.is_some());
    assert_eq!(
        api.reconcile_requests.lock().unwrap().len(),
        usize::from(!cfg!(target_os = "android"))
    );
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));

    let repaired_store = Arc::new(MemoryStore::new(retained));
    let reconstructed = support::core(
        api.clone(),
        repaired_store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    assert!(matches!(
        reconstructed.stop().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    let repaired = repaired_store.load().unwrap().unwrap();
    assert!(repaired.pending_start.is_none());
    assert!(repaired.saved_connection.is_none());
    assert!(repaired.pinned_connection.is_none());
    assert!(matches!(
        reconstructed.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        1 + usize::from(!cfg!(target_os = "android"))
    );
    assert!(requests.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert!(requests[0].cancel_if_absent);
}

#[tokio::test]
async fn cancelled_start_retry_reconciliation_keeps_barrier_when_cache_removal_fails() {
    for final_state in [
        OperationState::Cancelled,
        OperationState::Terminal,
        OperationState::Applied,
    ] {
        for marked in [false, true] {
            let mut stored = auth();
            let mut pending = pending_redundant_cleanup();
            if !marked {
                pending.cancel_operation_id = None;
            }
            stored.pending_start = Some(pending.clone());
            stored.saved_connection = Some(cached_stray_connection(
                "old-lease",
                StoredConnectionKind::DynamicWarm,
            ));
            let store = Arc::new(RejectDynamicCacheRemovalStore::new(stored));
            let api = Arc::new(MockApi::new(0));
            let mut reply = cleanup_reconciliation(final_state);
            if final_state == OperationState::Applied {
                reply.lease_id = Some("old-lease".into());
                reply.lease_status = Some(LeaseStatus::Released);
            }
            api.reconcile_responses
                .lock()
                .unwrap()
                .extend([reply.clone(), reply]);
            let core = support::core(
                api.clone(),
                store.clone(),
                Arc::new(MemoryTunnel::default()),
                Arc::new(MemoryLogger::default()),
            );
            assert!(matches!(
                core.reconcile_pending_operation_for_retry().await,
                Err(CoreError::Storage)
            ));
            let retained = store.load().unwrap().unwrap();
            let marked_for_retry = marked || final_state != OperationState::Applied;
            let retained_start = retained.pending_start.as_ref().unwrap();
            assert_eq!(retained_start.operation_id, pending.operation_id);
            assert_eq!(
                retained_start.cancel_operation_id.is_some(),
                marked_for_retry
            );
            assert!(retained.saved_connection.is_some());
            assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
            assert!(matches!(
                core.start_saved_stray_offline(1_700_000_001).await,
                Err(CoreError::SavedConnectionUnavailable)
            ));

            let working_store = Arc::new(MemoryStore::new(retained));
            let reconstructed = support::core(
                api.clone(),
                working_store.clone(),
                Arc::new(MemoryTunnel::default()),
                Arc::new(MemoryLogger::default()),
            );
            reconstructed
                .reconcile_pending_operation_for_retry()
                .await
                .unwrap();
            let repaired = working_store.load().unwrap().unwrap();
            assert!(repaired.pending_start.is_none());
            assert!(repaired.saved_connection.is_none());
            let requests = api.reconcile_requests.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert!(requests
                .iter()
                .all(|request| request.operation_id == pending.operation_id));
            assert_eq!(requests[0].cancel_if_absent, marked);
            assert_eq!(requests[1].cancel_if_absent, marked_for_retry);
        }
    }
}

#[tokio::test]
async fn cancelled_start_replay_preserves_cache_from_an_unrelated_layer() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let mut unrelated_cache = cached_stray_connection("tic-lease", StoredConnectionKind::Fixed);
    unrelated_cache.layer = Layer::Tic;
    stored.saved_connection = Some(unrelated_cache.clone());
    stored.pinned_connection = Some(cached_stray_connection(
        "stray-lease",
        StoredConnectionKind::Pinned,
    ));
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(matches!(
        core.stop().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    let repaired = store.load().unwrap().unwrap();
    assert!(repaired.pending_start.is_none());
    assert!(repaired.pinned_connection.is_none());
    assert_eq!(repaired.saved_connection, Some(unrelated_cache));
}

#[tokio::test]
async fn cancelled_async_start_replays_lost_cancellation_after_reconstruction() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    api.reconcile_outcomes
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Retryable));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_recovery_v2_with_cancellation_epoch(options(), 1_700_000_000, true, epoch)
                .await
        })
    };
    api.start_seen.notified().await;
    core.signal_start_cancellation();
    api.release_start.notify_one();
    let _ = attempt.await.unwrap();
    core.finish_start_attempt();
    let pending = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(pending.cancel_operation_id.is_some());
    assert!(core.has_pending_stop_cleanup().unwrap());
    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let _ = reconstructed.stop().await;
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert!(!reconstructed.has_pending_stop_cleanup().unwrap());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|r| r.operation_id == pending.operation_id && r.cancel_if_absent));
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancelled_async_start_does_not_cancel_a_live_native_owner() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_recovery_v2_with_cancellation_epoch(options(), 1_700_000_000, true, epoch)
                .await
        })
    };
    api.start_seen.notified().await;
    core.signal_start_cancellation();
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    api.release_start.notify_one();
    assert!(attempt.await.unwrap().is_err());
    core.finish_start_attempt();
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
    assert!(core.has_pending_stop_cleanup().unwrap());
}

#[tokio::test]
async fn cancelled_start_keeps_journal_when_reply_does_not_confirm_cancellation() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let mut reply = cleanup_reconciliation(OperationState::Cancelled);
    reply.cancel_requested = false;
    api.reconcile_responses.lock().unwrap().push_back(reply);
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(core.stop().await.is_err());
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert!(store.load().unwrap().unwrap().pending_start.is_some());
}

async fn assert_cancel_replay_is_fenced_during_owner_wait(
    hold_refresh: bool,
    activate_native: bool,
) {
    let statuses = if activate_native {
        vec![
            TunnelStatus::Stopped,
            TunnelStatus::Starting,
            TunnelStatus::Running,
        ]
    } else {
        vec![TunnelStatus::Stopped]
    };
    for native_status in statuses {
        let pending = pending_redundant_cleanup();
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        if hold_refresh {
            api.reconcile_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Unauthorized);
        }
        let tunnel = Arc::new(MemoryTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(HeldCleanupAuth {
            inner: Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                local.clone(),
            )),
            hold_refresh,
            entered: Notify::new(),
            release: Notify::new(),
            completed: AtomicUsize::new(0),
        });
        let core = Arc::new(nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            owner.clone(),
            local,
            Arc::new(MemoryLogger::default()),
        ));
        let task = {
            let core = core.clone();
            tokio::spawn(async move { core.stop().await })
        };
        owner.entered.notified().await;
        if activate_native {
            tunnel.native_session_owned.store(true, Ordering::SeqCst);
            *tunnel.status.lock().unwrap() = native_status;
        } else {
            core.signal_start_cancellation();
        }
        owner.release.notify_one();
        assert!(task.await.unwrap().is_err());
        assert_eq!(owner.completed.load(Ordering::SeqCst), 1);
        assert_eq!(
            api.reconcile_requests.lock().unwrap().len(),
            usize::from(hold_refresh)
        );
        assert_eq!(
            api.refresh_calls.load(Ordering::SeqCst),
            usize::from(hold_refresh)
        );
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
        assert!(core.has_pending_stop_cleanup().unwrap());
        tunnel.native_session_owned.store(false, Ordering::SeqCst);
        *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
        owner.release.notify_one();
        let _ = core.stop().await;
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test]
async fn cancelled_start_replay_native_activation_during_access_preserves_journal() {
    assert_cancel_replay_is_fenced_during_owner_wait(false, true).await;
}

#[tokio::test]
async fn cancelled_start_replay_native_activation_during_refresh_prevents_redispatch() {
    assert_cancel_replay_is_fenced_during_owner_wait(true, true).await;
}

#[tokio::test]
async fn cancelled_start_replay_generation_change_during_access_preserves_journal() {
    assert_cancel_replay_is_fenced_during_owner_wait(false, false).await;
}

#[tokio::test]
async fn cancelled_start_replay_generation_change_during_refresh_prevents_redispatch() {
    assert_cancel_replay_is_fenced_during_owner_wait(true, false).await;
}

async fn assert_cancel_replay_is_fenced_during_reconcile(activate_native: bool) {
    let statuses = if activate_native {
        vec![
            TunnelStatus::Stopped,
            TunnelStatus::Starting,
            TunnelStatus::Running,
        ]
    } else {
        vec![TunnelStatus::Stopped]
    };
    for native_status in statuses {
        let pending = pending_redundant_cleanup();
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.hold_reconcile.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let task = {
            let core = core.clone();
            tokio::spawn(async move { core.stop().await })
        };
        api.reconcile_seen.notified().await;
        if activate_native {
            tunnel.native_session_owned.store(true, Ordering::SeqCst);
            *tunnel.status.lock().unwrap() = native_status;
        } else {
            core.signal_start_cancellation();
        }
        api.release_reconcile.notify_one();
        assert!(task.await.unwrap().is_err());
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
        assert!(core.has_pending_stop_cleanup().unwrap());
        assert_eq!(core.state().await.phase, Phase::Stopping);
        tunnel.native_session_owned.store(false, Ordering::SeqCst);
        *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
        api.hold_reconcile.store(false, Ordering::SeqCst);
        let _ = core.stop().await;
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
    }
}

#[tokio::test]
async fn cancelled_start_replay_native_activation_during_reconcile_preserves_journal() {
    assert_cancel_replay_is_fenced_during_reconcile(true).await;
}

#[tokio::test]
async fn cancelled_start_replay_generation_change_during_reconcile_preserves_journal() {
    assert_cancel_replay_is_fenced_during_reconcile(false).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_start_waits_for_exact_old_cleanup_without_issuing_background_tokens() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses.lock().unwrap().extend([
        cleanup_reconciliation(OperationState::Compensating),
        cleanup_reconciliation(OperationState::Applying),
        cleanup_reconciliation(OperationState::Cancelled),
    ]);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    for request in requests.iter() {
        assert_eq!(request.operation_id, pending.operation_id);
        assert_eq!(
            request.kind,
            nelomai_contracts::OperationKind::RedundantStart
        );
        assert_eq!(request.contract_version, 2);
        assert_eq!(
            request.request_fingerprint,
            pending.request_fingerprint.clone().unwrap()
        );
        assert!(request.cancel_if_absent);
    }
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn completed_explicit_cleanup_does_not_rotate_native_background_credential() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_retry_budget_preserves_unresolved_operation() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses
        .lock()
        .unwrap()
        .extend((0..4).map(|_| {
            let mut response = cleanup_reconciliation(OperationState::Compensating);
            response.retry_count = 99; // Server worker backoff can be 300s.
            response
        }));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    let started_at = tokio::time::Instant::now();
    let result = core.prepare_explicit_start(&options(), epoch).await;
    assert_eq!(started_at.elapsed(), Duration::from_secs(15));
    assert!(
        matches!(result, Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
        if code == "operation_in_progress")
    );
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 4);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_wait_is_cancelled_immediately_by_user_stop() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Compensating));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task_core = core.clone();
    let task =
        tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
    api.reconcile_seen.notified().await;
    let cancelled_at = tokio::time::Instant::now();
    assert!(core.signal_start_cancellation());
    assert!(matches!(
        task.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(tokio::time::Instant::now(), cancelled_at);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_rechecks_native_tunnel_and_exact_journal_before_retry() {
    for native_started in [false, true] {
        let mut stored = auth();
        stored.pending_start = Some(pending_redundant_cleanup());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(cleanup_reconciliation(OperationState::Compensating));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let epoch = core.begin_start_attempt();
        let task_core = core.clone();
        let task =
            tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
        api.reconcile_seen.notified().await;
        if native_started {
            *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        } else {
            let mut changed = store.load().unwrap().unwrap();
            changed.pending_start.as_mut().unwrap().operation_id = "native-successor".into();
            store.save(&changed).unwrap();
        }
        assert!(task.await.unwrap().is_err());
        assert!(store.load().unwrap().unwrap().pending_start.is_some());
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_rejects_unconfirmed_response_without_retry_or_forgetting() {
    for mut response in [
        cleanup_reconciliation(OperationState::Compensating),
        cleanup_reconciliation(OperationState::Cancelled),
    ] {
        if response.state == OperationState::Compensating {
            response.cancel_requested = false;
        } else {
            response.lease_id = Some("live-lease".into());
            response.lease_status = Some(LeaseStatus::Connected);
            response.invalidated_lease_ids = Some(vec!["live-lease".into()]);
        }
        let pending = pending_redundant_cleanup();
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.reconcile_responses.lock().unwrap().push_back(response);
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        let epoch = core.begin_start_attempt();
        assert!(
            matches!(core.prepare_explicit_start(&options(), epoch).await,
            Err(CoreError::Api(CoreApiError::Rejected { code, .. })) if code == "invalid_client_api_response")
        );
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_refreshes_foreground_authority_once_without_rotating_background() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Unauthorized);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.reconcile_access_tokens.lock().unwrap().as_slice(),
        ["stale-access", "fresh-access"]
    );
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_refresh_budget_survives_compensating_poll() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_outcomes.lock().unwrap().extend([
        Err(CoreApiError::Unauthorized),
        Ok(cleanup_reconciliation(OperationState::Compensating)),
        Err(CoreApiError::Unauthorized),
        Ok(cleanup_reconciliation(OperationState::Cancelled)),
    ]);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.prepare_explicit_start(&options(), epoch).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 3);
    assert_eq!(
        api.reconcile_access_tokens.lock().unwrap().as_slice(),
        ["stale-access", "fresh-access", "fresh-access"]
    );
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_refresh_budget_rejects_consecutive_unauthorized() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_outcomes.lock().unwrap().extend([
        Err(CoreApiError::Unauthorized),
        Err(CoreApiError::Unauthorized),
    ]);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.prepare_explicit_start(&options(), epoch).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 2);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_refresh_budget_allows_first_refresh_on_later_poll() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_outcomes.lock().unwrap().extend([
        Ok(cleanup_reconciliation(OperationState::Compensating)),
        Err(CoreApiError::Unauthorized),
        Ok(cleanup_reconciliation(OperationState::Applying)),
        Ok(cleanup_reconciliation(OperationState::Cancelled)),
    ]);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 4);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_refresh_budget_resets_for_new_explicit_attempt() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_outcomes.lock().unwrap().extend([
        Err(CoreApiError::Unauthorized),
        Ok(cleanup_reconciliation(OperationState::Compensating)),
        Err(CoreApiError::Unauthorized),
        Err(CoreApiError::Unauthorized),
        Ok(cleanup_reconciliation(OperationState::Cancelled)),
    ]);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.prepare_explicit_start(&options(), epoch).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    core.finish_start_attempt();
    let epoch = core.begin_start_attempt();
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 2);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 5);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[cfg(not(target_os = "android"))]
async fn explicit_cleanup_fences_successor_replaced_during_awaited_status() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Compensating));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task = tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
    api.reconcile_seen.notified().await;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    tunnel.status_entered.notified().await;
    let mut successor = store.load().unwrap().unwrap();
    successor.pending_start.as_mut().unwrap().operation_id = "native-successor".into();
    store.save(&successor).unwrap();
    tunnel.status_release.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        successor.pending_start
    );
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_fences_successor_replaced_during_http_response() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.hold_reconcile.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task = tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
    api.reconcile_seen.notified().await;
    let mut successor = store.load().unwrap().unwrap();
    successor.pending_start.as_mut().unwrap().operation_id = "native-successor".into();
    store.save(&successor).unwrap();
    api.release_reconcile.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        successor.pending_start
    );
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_stop_cancels_held_http_without_refresh_or_forgetting() {
    for late_unauthorized in [true, false] {
        let pending = pending_redundant_cleanup();
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.hold_reconcile.store(true, Ordering::SeqCst);
        if late_unauthorized {
            api.reconcile_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Unauthorized);
        }
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        ));
        let epoch = core.begin_start_attempt();
        let task_core = core.clone();
        let mut task =
            tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
        api.reconcile_seen.notified().await;
        assert!(core.signal_start_cancellation());
        let cancelled = tokio::time::timeout(Duration::from_millis(1), &mut task).await;
        api.hold_reconcile.store(false, Ordering::SeqCst);
        api.release_reconcile.notify_one();
        if cancelled.is_err() {
            let _ = task.await;
        }
        assert!(matches!(cancelled, Ok(Ok(Err(CoreError::StartCancelled)))));
        assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_stop_during_owner_refresh_does_not_drop_ipc_or_redispatch_http() {
    let pending = pending_redundant_cleanup();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Unauthorized);
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task_core = core.clone();
    let task =
        tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
    api.reconcile_seen.notified().await;
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    core.signal_start_cancellation();
    assert!(matches!(
        task.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(api.refresh_completions.load(Ordering::SeqCst), 1);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
}

fn pending_cleanup_live_lease() -> StoredPendingStart {
    StoredPendingStart {
        recovery_contract_version: Some(1),
        request_fingerprint: Some("a".repeat(64)),
        ..pending_explicit_start()
    }
}

fn live_cleanup_reconciliation() -> OperationReconcileResponse {
    OperationReconcileResponse {
        stop_acceptance: None,
        lease_id: Some("old-stray-start".into()),
        lease_status: Some(LeaseStatus::Connected),
        ..cleanup_reconciliation(OperationState::Applied)
    }
}

fn cleanup_busy() -> CoreApiError {
    CoreApiError::Rejected {
        code: "operation_in_progress".into(),
        message: "Cleanup is still in progress".into(),
        retry_after_seconds: Some(1),
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_legacy_shares_refresh_budget_across_polls() {
    let mut pending = pending_explicit_start();
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.start_errors.lock().unwrap().extend([
        CoreApiError::Unauthorized,
        cleanup_busy(),
        CoreApiError::Unauthorized,
    ]);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.prepare_explicit_start(&options(), epoch).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 3);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_live_stop_shares_reconcile_refresh_budget() {
    let mut pending = pending_cleanup_live_lease();
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_outcomes.lock().unwrap().extend([
        Err(CoreApiError::Unauthorized),
        Ok(live_cleanup_reconciliation()),
    ]);
    api.stop_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Unauthorized);
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.prepare_explicit_start(&options(), epoch).await,
        Err(CoreError::SignedOut)
    ));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 2);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
}

async fn assert_cleanup_helper_tracks_own_stop_id(legacy: bool) {
    let pending = if legacy {
        pending_explicit_start()
    } else {
        pending_cleanup_live_lease()
    };
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    if !legacy {
        api.reconcile_responses
            .lock()
            .unwrap()
            .extend([live_cleanup_reconciliation(), live_cleanup_reconciliation()]);
    }
    api.stop_errors.lock().unwrap().push_back(cleanup_busy());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    let new_options = ConnectOptions {
        allow_alternate: true,
        ..options()
    };
    core.prepare_explicit_start(&new_options, epoch)
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 2);
    let stop_ids = api.stop_operation_ids.lock().unwrap();
    assert_eq!(stop_ids.len(), 2);
    assert!(!stop_ids[0].is_empty());
    assert_eq!(stop_ids[0], stop_ids[1]);
    assert_eq!(
        api.start_calls.load(Ordering::SeqCst),
        if legacy { 2 } else { 0 }
    );
    assert!(api
        .operation_ids
        .lock()
        .unwrap()
        .iter()
        .all(|id| id == "old-stray-start"));
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.background_token_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_legacy_tracks_own_durable_stop_id() {
    assert_cleanup_helper_tracks_own_stop_id(true).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_live_stop_tracks_own_durable_stop_id() {
    assert_cleanup_helper_tracks_own_stop_id(false).await;
}

async fn assert_cleanup_helper_cancels_http(legacy: bool) {
    for late_unauthorized in [true, false] {
        let mut pending = if legacy {
            pending_explicit_start()
        } else {
            pending_cleanup_live_lease()
        };
        pending.cancel_operation_id = Some("original-stop".into());
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        if legacy {
            api.hold_start.store(true, Ordering::SeqCst);
            if late_unauthorized {
                api.start_errors
                    .lock()
                    .unwrap()
                    .push_back(CoreApiError::Unauthorized);
            }
        } else {
            api.reconcile_responses
                .lock()
                .unwrap()
                .push_back(live_cleanup_reconciliation());
            api.hold_stop.store(true, Ordering::SeqCst);
            if late_unauthorized {
                api.stop_errors
                    .lock()
                    .unwrap()
                    .push_back(CoreApiError::Unauthorized);
            }
        }
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        ));
        let epoch = core.begin_start_attempt();
        let task_core = core.clone();
        let mut task =
            tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
        if legacy {
            api.start_seen.notified().await;
        } else {
            api.stop_seen.notified().await;
        }
        assert!(core.signal_start_cancellation());
        let cancelled = tokio::time::timeout(Duration::from_millis(1), &mut task).await;
        api.hold_start.store(false, Ordering::SeqCst);
        api.hold_stop.store(false, Ordering::SeqCst);
        api.release_start.notify_one();
        api.release_stop.notify_one();
        if cancelled.is_err() {
            let _ = task.await;
        }
        assert!(matches!(cancelled, Ok(Ok(Err(CoreError::StartCancelled)))));
        assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), usize::from(legacy));
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), usize::from(!legacy));
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_legacy_cancels_held_http_and_late_401() {
    assert_cleanup_helper_cancels_http(true).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_live_stop_cancels_held_http_and_late_401() {
    assert_cleanup_helper_cancels_http(false).await;
}

async fn assert_cleanup_helper_finishes_owner_refresh_before_cancel(legacy: bool) {
    let mut pending = if legacy {
        pending_explicit_start()
    } else {
        pending_cleanup_live_lease()
    };
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    if legacy {
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Unauthorized);
    } else {
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(live_cleanup_reconciliation());
        api.stop_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Unauthorized);
    }
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task_core = core.clone();
    let task =
        tokio::spawn(async move { task_core.prepare_explicit_start(&options(), epoch).await });
    if legacy {
        api.start_seen.notified().await;
    } else {
        api.stop_seen.notified().await;
    }
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(core.signal_start_cancellation());
    assert!(matches!(
        task.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(api.refresh_completions.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), usize::from(legacy));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), usize::from(!legacy));
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_legacy_finishes_owner_refresh_before_cancel() {
    assert_cleanup_helper_finishes_owner_refresh_before_cancel(true).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_live_stop_finishes_owner_refresh_before_cancel() {
    assert_cleanup_helper_finishes_owner_refresh_before_cancel(false).await;
}

async fn assert_cleanup_helper_fences_successor(legacy: bool) {
    let mut pending = if legacy {
        pending_explicit_start()
    } else {
        pending_cleanup_live_lease()
    };
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending);
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    if legacy {
        api.hold_start.store(true, Ordering::SeqCst);
    } else {
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(live_cleanup_reconciliation());
        api.hold_stop.store(true, Ordering::SeqCst);
    }
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task = tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
    if legacy {
        api.start_seen.notified().await;
    } else {
        api.stop_seen.notified().await;
    }
    // Same UUID, different intent: checking only operation_id is insufficient.
    let mut successor = store.load().unwrap().unwrap();
    successor.pending_start.as_mut().unwrap().allow_alternate = true;
    store.save(&successor).unwrap();
    api.hold_start.store(false, Ordering::SeqCst);
    api.hold_stop.store(false, Ordering::SeqCst);
    api.release_start.notify_one();
    api.release_stop.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        successor.pending_start
    );
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), usize::from(!legacy));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), usize::from(legacy));
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_legacy_fences_same_uuid_successor() {
    assert_cleanup_helper_fences_successor(true).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_helper_live_stop_fences_same_uuid_successor() {
    assert_cleanup_helper_fences_successor(false).await;
}

async fn assert_cleanup_native_after_owner_wait(hold_refresh: bool) {
    for legacy in [false, true] {
        for native_status in [TunnelStatus::Starting, TunnelStatus::Running] {
            let mut pending = if legacy {
                pending_explicit_start()
            } else {
                pending_cleanup_live_lease()
            };
            pending.cancel_operation_id = Some("original-stop".into());
            let mut stored = auth();
            stored.pending_start = Some(pending.clone());
            let store = Arc::new(MemoryStore::new(stored));
            let api = Arc::new(MockApi::new(0));
            if hold_refresh {
                if legacy {
                    api.start_errors
                        .lock()
                        .unwrap()
                        .push_back(CoreApiError::Unauthorized);
                } else {
                    api.reconcile_errors
                        .lock()
                        .unwrap()
                        .push_back(CoreApiError::Unauthorized);
                }
            }
            let tunnel = Arc::new(MemoryTunnel::default());
            let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
            let owner = Arc::new(HeldCleanupAuth {
                inner: Arc::new(support::TestOwner::new(
                    api.clone(),
                    store.clone(),
                    local.clone(),
                )),
                hold_refresh,
                entered: Notify::new(),
                release: Notify::new(),
                completed: AtomicUsize::new(0),
            });
            let core = Arc::new(nelomai_client_core::ClientCore::new(
                api.clone(),
                Arc::new(support::LegacyRuntime::new(store.clone())),
                owner.clone(),
                local,
                Arc::new(MemoryLogger::default()),
            ));
            let epoch = core.begin_start_attempt();
            let task =
                tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
            owner.entered.notified().await;
            *tunnel.status.lock().unwrap() = native_status;
            owner.release.notify_one();
            assert!(
                task.await.unwrap().is_err(),
                "legacy={legacy}, refresh={hold_refresh}"
            );
            assert_eq!(owner.completed.load(Ordering::SeqCst), 1);
            assert_eq!(
                api.refresh_calls.load(Ordering::SeqCst),
                usize::from(hold_refresh)
            );
            assert_eq!(
                api.reconcile_requests.lock().unwrap().len(),
                usize::from(hold_refresh && !legacy)
            );
            assert_eq!(
                api.start_calls.load(Ordering::SeqCst),
                usize::from(hold_refresh && legacy)
            );
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
            assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
            assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
            assert_eq!(*tunnel.status.lock().unwrap(), native_status);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_owner_access_prevents_mutation() {
    assert_cleanup_native_after_owner_wait(false).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_owner_refresh_prevents_redispatch() {
    assert_cleanup_native_after_owner_wait(true).await;
}

async fn assert_cleanup_native_after_reconcile(state: OperationState) {
    for native_status in [TunnelStatus::Starting, TunnelStatus::Running] {
        let mut pending = pending_cleanup_live_lease();
        pending.cancel_operation_id = Some("original-stop".into());
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.hold_reconcile.store(true, Ordering::SeqCst);
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(if state == OperationState::Applied {
                live_cleanup_reconciliation()
            } else {
                cleanup_reconciliation(state)
            });
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let epoch = core.begin_start_attempt();
        let task =
            tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
        api.reconcile_seen.notified().await;
        *tunnel.status.lock().unwrap() = native_status;
        api.release_reconcile.notify_one();
        assert!(task.await.unwrap().is_err());
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
        assert_eq!(*tunnel.status.lock().unwrap(), native_status);
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_applied_response_prevents_stop() {
    assert_cleanup_native_after_reconcile(OperationState::Applied).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_terminal_response_preserves_pending() {
    assert_cleanup_native_after_reconcile(OperationState::Cancelled).await;
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_legacy_replay_prevents_stop() {
    let mut pending = pending_explicit_start();
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.hold_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task = tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
    api.start_seen.notified().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    api.release_start.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
}

#[tokio::test(start_paused = true)]
async fn explicit_cleanup_native_activation_during_stop_response_preserves_pending() {
    let mut pending = pending_cleanup_live_lease();
    pending.cancel_operation_id = Some("original-stop".into());
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(live_cleanup_reconciliation());
    api.hold_stop.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let epoch = core.begin_start_attempt();
    let task = tokio::spawn(async move { core.prepare_explicit_start(&options(), epoch).await });
    api.stop_seen.notified().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    api.release_stop.notify_one();
    assert!(task.await.unwrap().is_err());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
}

#[tokio::test]
#[cfg(not(target_os = "android"))]
async fn redundant_pending_start_reconciles_its_original_kind_for_retry_and_cancel() {
    for cancel in [false, true] {
        let mut stored = auth();
        let mut pending = pending_explicit_start();
        pending.recovery_contract_version = Some(2);
        pending.redundancy_contract_version = Some(1);
        pending.reserve_enabled = Some(true);
        pending.request_fingerprint = Some("a".repeat(64));
        pending.cancel_operation_id = cancel.then(|| "pending-cancel".into());
        stored.pending_start = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "redundant-reconcile".into(),
                state: OperationState::Compensating,
                cancel_requested: cancel,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: Some("primary-lease".into()),
                lease_status: Some(LeaseStatus::Issued),
                retry_count: 1,
                next_attempt_at: None,
            });
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        let core = core.with_retry_policy(RetryPolicy::new(Vec::new()));
        if cancel {
            let epoch = core.begin_start_attempt();
            assert!(core
                .prepare_explicit_start(&options(), epoch)
                .await
                .is_err());
        } else {
            assert!(core.reconcile_pending_operation_for_retry().await.is_err());
        }
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].kind,
            nelomai_contracts::OperationKind::RedundantStart
        );
        assert_eq!(requests[0].operation_id, pending.operation_id);
        assert_eq!(requests[0].contract_version, 2);
        assert_eq!(requests[0].cancel_if_absent, cancel);
        assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_retry_requires_confirmed_cleanup_of_the_exact_lease() {
    for (lease_id, status) in [
        ("old-stray-start", LeaseStatus::Connected),
        ("other-lease", LeaseStatus::Released),
    ] {
        let api = Arc::new(MockApi::new(0));
        *api.stop_response_override.lock().unwrap() = Some(Connection {
            status,
            ..connection(lease_id)
        });
        let mut stored = auth();
        stored.pending_start = Some(pending_explicit_start());
        let store = Arc::new(MemoryStore::new(stored));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        let new_options = ConnectOptions {
            layer: Layer::Tic,
            route_mode: RouteMode::ViaTak,
            ..options()
        };
        let epoch = core.begin_start_attempt();
        assert!(core
            .prepare_explicit_start(&new_options, epoch)
            .await
            .is_err());
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_start
                .unwrap()
                .operation_id,
            "old-stray-start"
        );
        assert_eq!(
            api.start_requests.lock().unwrap().len(),
            1,
            "only exact old replay is allowed"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_retry_finishes_old_intent_before_starting_new_route() {
    let api = Arc::new(MockApi::new(0));
    let mut stored = auth();
    stored.pending_start = Some(pending_explicit_start());
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let new_options = ConnectOptions {
        layer: Layer::Tic,
        route_mode: RouteMode::ViaTak,
        ..options()
    };
    let epoch = core.begin_start_attempt();

    core.prepare_explicit_start(&new_options, epoch)
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    core.start_with_cancellation_epoch(new_options, 1_700_000_000, epoch)
        .await
        .unwrap();
    core.finish_start_attempt();

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].operation_id, "old-stray-start");
    assert_eq!(requests[0].layer, Layer::Stray);
    assert_ne!(requests[1].operation_id, "old-stray-start");
    assert_eq!(requests[1].layer, Layer::Tic);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_retry_preserves_failed_cleanup_and_reuses_its_stop_id() {
    let api = Arc::new(MockApi::new(0));
    api.stop_failures.store(1, Ordering::SeqCst);
    let mut stored = auth();
    let mut pending = pending_explicit_start();
    pending.cancel_operation_id = Some("existing-stop-id".into());
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let epoch = core.begin_start_attempt();
    assert!(core
        .prepare_explicit_start(&options(), epoch)
        .await
        .is_err());
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
    core.prepare_explicit_start(&options(), epoch)
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(
        *api.stop_operation_ids.lock().unwrap(),
        vec!["existing-stop-id", "existing-stop-id"]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_retry_does_not_touch_a_running_tunnel_or_matching_replay() {
    for running in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let mut stored = auth();
        stored.pending_start = Some(pending_explicit_start());
        let store = Arc::new(MemoryStore::new(stored));
        let tunnel = Arc::new(MemoryTunnel::default());
        if running {
            *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        }
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let requested = if running {
            ConnectOptions {
                layer: Layer::Tic,
                route_mode: RouteMode::ViaTak,
                ..options()
            }
        } else {
            options()
        };
        let epoch = core.begin_start_attempt();
        let result = core.prepare_explicit_start(&requested, epoch).await;
        assert_eq!(result.is_err(), running);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.load().unwrap().unwrap().pending_start,
            Some(pending_explicit_start())
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn allow_alternate_is_part_of_the_durable_start_intent() {
    let api = Arc::new(MockApi::new(0));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "unresolved-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let mut different_options = options();
    different_options.allow_alternate = true;

    let error = core
        .start(different_options, 1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "operation_in_progress"
    ));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert!(
        !store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .unwrap()
            .allow_alternate
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_start_with_durable_cancellation_in_progress_cannot_be_replayed() {
    let api = Arc::new(MockApi::new(0));
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "cancelling-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: Some("stable-stop-operation".to_string()),
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_000).await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "operation_in_progress"
    ));
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .unwrap()
            .cancel_operation_id
            .as_deref(),
        Some("stable-stop-operation")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn recovered_fixed_start_uses_a_new_operation_after_stale_cleanup() {
    let api = Arc::new(MockApi::new(0));
    api.stop_failures.store(1, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let fixed = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };

    core.start(fixed.clone(), 1_700_000_000).await.unwrap_err();
    assert!(store.load().unwrap().unwrap().pending_start.is_some());

    api.stop_as_released.store(true, Ordering::SeqCst);
    core.start(fixed, 1_700_000_001).await.unwrap();

    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_ne!(operation_ids[0], operation_ids[1]);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn failed_start_request_never_leaves_the_core_connecting() {
    let api = Arc::new(MockApi::new(1));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    core.start(options(), 1_700_000_000).await.unwrap_err();

    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
    let pending_operation = store
        .load()
        .unwrap()
        .unwrap()
        .pending_start
        .unwrap()
        .operation_id;

    core.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(
        api.operation_ids.lock().unwrap().as_slice(),
        [pending_operation.as_str(), pending_operation.as_str()]
    );
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn stop_refreshes_once_after_the_local_tunnel_is_stopped() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    api.reject_stale_stop.store(true, Ordering::SeqCst);

    core.stop().await.unwrap();

    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    {
        let operation_ids = api.stop_operation_ids.lock().unwrap();
        assert_eq!(operation_ids.len(), 2);
        assert_eq!(operation_ids[0], operation_ids[1]);
    }
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn failed_panel_stop_can_be_retried_after_the_local_tunnel_is_stopped() {
    let api = Arc::new(MockApi::new(0));
    api.stop_failures.store(1, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    core.start(options(), 1_700_000_000).await.unwrap();

    assert!(core.stop().await.is_err());
    assert_eq!(core.state().await.phase, Phase::Stopping);

    core.stop().await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn failed_local_stop_stays_pending_and_can_be_retried() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);

    assert!(core.stop().await.is_err());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 0);

    core.stop().await.unwrap();

    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 2);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.transport_resets.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn automatic_bootstrap_cannot_restore_a_running_configuration_from_a_stale_wake() {
    let api = Arc::new(MockApi::new(0));
    let lease_id = "11111111-1111-4111-8111-111111111111";
    *api.bootstrap_connection.lock().unwrap() = Some(connection(lease_id));
    *api.start_lease_override.lock().unwrap() = Some(lease_id.into());
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let allowed = AtomicBool::new(true);
    let current = || allowed.load(Ordering::SeqCst);
    let (paused, ()) = tokio::join!(core.bootstrap_guarded(1_700_000_000, &current), async {
        tunnel.status_entered.notified().await;
        allowed.store(false, Ordering::SeqCst);
        tunnel.status_release.notify_one();
    });
    assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    allowed.store(true, Ordering::SeqCst);
    core.bootstrap_guarded(1_700_000_001, &current)
        .await
        .unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn start_releases_an_active_panel_connection_left_without_a_local_tunnel() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        status: LeaseStatus::Connected,
        ..connection("11111111-1111-4111-8111-111111111111")
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel,
        logger.clone(),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);

    core.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.stale_released"));
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn stale_singleton_without_pending_start_reuses_stop_after_lost_ack_and_wake() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        status: LeaseStatus::Connected,
        ..connection("stale-singleton")
    });
    api.hold_stop.store(true, Ordering::SeqCst);
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
    api.applied_stop_replays_as_released
        .store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(vec![0]));
    core.bootstrap(1_700_000_000).await.unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_none());

    let allowed = AtomicBool::new(true);
    let gate = || allowed.load(Ordering::SeqCst);
    let (interrupted, ()) = tokio::join!(core.prepare_binding_change_guarded(&gate), async {
        api.stop_seen.notified().await;
        allowed.store(false, Ordering::SeqCst);
        api.hold_stop.store(false, Ordering::SeqCst);
        api.release_stop.notify_one();
    });
    assert!(matches!(interrupted, Err(CoreError::RecoveryDeferred)));
    let journal = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("lost Stop acknowledgement must retain its operation identity");
    assert!(journal.inferred_release);
    assert_eq!(journal.lease_id, "stale-singleton");
    assert_eq!(
        *api.stop_operation_ids.lock().unwrap(),
        [journal.operation_id.clone()]
    );

    let restarted = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    assert!(matches!(
        restarted
            .retry_pending_stop_cleanup_guarded(None, || false)
            .await,
        Err(CoreError::RecoveryDeferred)
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    assert!(matches!(
        restarted
            .retry_pending_stop_cleanup_guarded(Some(11), || true)
            .await,
        Err(CoreError::RecoveryDeferred)
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .as_ref(),
        Some(&journal)
    );
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    let stopped = restarted
        .retry_pending_stop_cleanup_guarded(Some(11), || true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.lease_id, "stale-singleton");
    assert_eq!(
        *api.stop_operation_ids.lock().unwrap(),
        [journal.operation_id.clone(), journal.operation_id]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    restarted.start(options(), 1_700_000_002).await.unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn stale_singleton_manual_stop_adopts_only_the_current_lease() {
    for same_owner in [true, false] {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(Connection {
            status: LeaseStatus::Connected,
            ..connection("stale-singleton")
        });
        api.hold_stop.store(true, Ordering::SeqCst);
        api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
        api.applied_stop_replays_as_released
            .store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(vec![0]));
        core.bootstrap(1_700_000_000).await.unwrap();
        let allowed = AtomicBool::new(true);
        let gate = || allowed.load(Ordering::SeqCst);
        let (interrupted, ()) = tokio::join!(core.prepare_binding_change_guarded(&gate), async {
            api.stop_seen.notified().await;
            allowed.store(false, Ordering::SeqCst);
            api.hold_stop.store(false, Ordering::SeqCst);
            api.release_stop.notify_one();
        });
        assert!(matches!(interrupted, Err(CoreError::RecoveryDeferred)));
        let journal = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();

        if same_owner {
            core.stop_locally().await.unwrap();
            let adopted = store
                .load()
                .unwrap()
                .unwrap()
                .pending_compensation_stop
                .unwrap();
            assert!(!adopted.inferred_release);
            assert_eq!(adopted.operation_id, journal.operation_id);
            core.retry_pending_stop_cleanup_guarded(None, || false)
                .await
                .unwrap()
                .unwrap();
            assert!(store
                .load()
                .unwrap()
                .unwrap()
                .pending_compensation_stop
                .is_none());
            assert_eq!(
                *api.stop_operation_ids.lock().unwrap(),
                [journal.operation_id.clone(), journal.operation_id]
            );
        } else {
            *api.bootstrap_connection.lock().unwrap() = Some(Connection {
                status: LeaseStatus::Connected,
                ..connection("new-singleton")
            });
            core.bootstrap(1_700_000_001).await.unwrap();
            assert!(matches!(
                core.retry_pending_stop_cleanup_guarded(Some(11), || true)
                    .await,
                Err(CoreError::Storage)
            ));
            assert!(matches!(core.stop_locally().await, Err(CoreError::Storage)));
            assert_eq!(
                store.load().unwrap().unwrap().pending_compensation_stop,
                Some(journal)
            );
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
        }
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn restored_session_is_stopped_as_a_whole_before_start_or_binding_change() {
    for (binding_change, async_stop) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let api = Arc::new(MockApi::new(0));
        let mut value = serde_json::to_value(connection("old-session-lease")).unwrap();
        value["session_id"] = serde_json::json!("20000000-0000-4000-8000-000000000001");
        if async_stop {
            api.accept_async_stop.store(true, Ordering::SeqCst);
            value["async_stop_v1"] = true.into();
        }
        *api.bootstrap_connection.lock().unwrap() = Some(serde_json::from_value(value).unwrap());
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        if binding_change {
            core.prepare_binding_change().await.unwrap();
        } else {
            core.start(options(), 1_700_000_001).await.unwrap();
        }
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        let stops = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(stops.len(), 1);
        assert_eq!(stops[0].lease_id, "old-session-lease");
        assert_eq!(stops[0].session_id, "20000000-0000-4000-8000-000000000001");
        assert_eq!(stops[0].background_cleanup, async_stop);
        assert!(!stops[0].retain_active_peer);
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn restored_session_replays_async_stop_before_start_after_a_lost_response() {
    let api = Arc::new(MockApi::new(0));
    let mut restored = serde_json::to_value(connection("old-session-lease")).unwrap();
    restored["session_id"] = "20000000-0000-4000-8000-000000000001".into();
    restored["async_stop_v1"] = true.into();
    *api.bootstrap_connection.lock().unwrap() =
        Some(serde_json::from_value(restored.clone()).unwrap());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    core.bootstrap(1_700_000_000).await.unwrap();
    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Retryable));
    assert!(core.start(options(), 1_700_000_001).await.is_err());
    let request = api.redundant_stop_requests.lock().unwrap()[0].clone();
    assert!(request.background_cleanup);
    assert!(!request.retain_active_peer);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    api.async_stop_responses
        .lock()
        .unwrap()
        .push_back(serde_json::json!({
            "api_version": "1", "request_id": "restored-stop-pending", "connection": restored,
        }));
    assert!(matches!(
        core.start(options(), 1_700_000_002).await,
        Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
            if code == "connection_release_pending"
    ));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    api.async_stop_responses.lock().unwrap().push_back(serde_json::json!({
        "api_version": "1", "request_id": "restored-stop", "connection": restored,
        "stop_acceptance": { "operation_id": request.operation_id, "session_id": request.session_id,
            "lease_id": request.lease_id, "accepted": true, "cleanup_pending": true }
    }));
    core.start(options(), 1_700_000_003).await.unwrap();
    assert_eq!(
        *api.redundant_stop_requests.lock().unwrap(),
        [request.clone(), request.clone(), request]
    );
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert!(!core.has_pending_stop_cleanup().unwrap());
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_stop_replays_exact_receipt_after_bootstrap_projects_reused_lease() {
    let old_session = "20000000-0000-4000-8000-000000000001";
    let new_session = "20000000-0000-4000-8000-000000000002";
    let lease = "reused-lease";
    for (new_session, native_stopped, receipt) in [
        (Some(new_session), true, true),
        (None, true, true),
        (Some(new_session), true, false),
        (Some(new_session), false, true),
    ] {
        let pending = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "original-stop".into(),
            lease_id: lease.into(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some(old_session.into()),
            accept_warm: false,
            failure_code: None,
        };
        let mut stored = auth();
        stored.pending_compensation_stop = Some(pending.clone());
        stored.saved_connection = Some(cached_stray_connection(
            lease,
            StoredConnectionKind::DynamicWarm,
        ));
        let unrelated =
            cached_stray_connection("separate-pinned-lease", StoredConnectionKind::Pinned);
        stored.pinned_connection = Some(unrelated.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        let mut successor = connection(lease);
        successor.session_id = new_session.map(str::to_owned);
        *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
        let acceptance = receipt.then(|| {
            serde_json::json!({
                "operation_id": pending.operation_id, "session_id": old_session,
                "lease_id": lease, "accepted": true, "cleanup_pending": false
            })
        });
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(serde_json::json!({
                "api_version": "1", "request_id": "receipt", "connection": successor,
                "stop_acceptance": acceptance,
            }));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap_without_refresh(1_700_000_000).await.unwrap();
        if !native_stopped {
            *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        }

        let result = core.retry_pending_stop_cleanup().await;
        let completed = native_stopped && receipt;
        assert_eq!(result.is_ok(), completed, "{result:?}");
        if let Ok(Some(stopped)) = result {
            assert_eq!(stopped.session_id.as_deref(), Some(old_session));
        }
        let requests = api.redundant_stop_requests.lock().unwrap().clone();
        assert_eq!(requests.len(), usize::from(native_stopped));
        if let Some(request) = requests.first() {
            assert_eq!(request.session_id, old_session);
            assert_eq!(request.operation_id, pending.operation_id);
            assert_eq!(request.lease_id, lease);
            assert!(!request.retain_active_peer);
            assert!(!request.background_cleanup);
        }
        assert_eq!(core.state().await.connection, Some(successor));
        let stored = store.load().unwrap().unwrap();
        assert_eq!(
            stored.pending_compensation_stop,
            (!completed).then_some(pending)
        );
        assert_eq!(stored.saved_connection.is_none(), completed);
        assert_eq!(stored.pinned_connection, Some(unrelated));
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_stop_closes_the_original_pair_after_bootstrap() {
    for (manual_stop, retain, foreign) in [
        (true, false, false),
        (false, false, false),
        (true, true, false),
        (false, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        let (original, api, store, tunnel, _) = missing_desktop_reserve().await;
        original.finish_start_attempt();
        if retain {
            let mut state = store.value.lock().unwrap();
            state
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .session
                .warm_stop_v1 = true;
            let mut native = tunnel.pair.lock().unwrap();
            native.as_mut().unwrap().warm_stop_v1 = true;
            native.as_mut().unwrap().session.role_confirmed = false;
        }
        tunnel.fail_pair_close.store(true, Ordering::SeqCst);
        let _interrupted = original.stop_locally().await;
        let pending = store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .clone()
            .unwrap();
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        tunnel.fail_pair_close.store(false, Ordering::SeqCst);
        tunnel.commands.lock().unwrap().clear();

        assert_eq!(pending.accept_warm, retain);
        if retain {
            let mut role = canonical_pair_role(&tunnel);
            role.action = nelomai_contracts::RedundantRoleAction::Acknowledged;
            api.desktop_role_responses.lock().unwrap().push_back(role);
        }

        let mut original_projection = connection(&pending.lease_id);
        if foreign {
            original_projection.session_id = Some("next-session".into());
        }
        original_projection.status = LeaseStatus::Connected;
        *api.bootstrap_connection.lock().unwrap() = Some(original_projection.clone());
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(serde_json::json!({
                "api_version": "1", "request_id": "stopped-after-reload",
                "connection": original_projection,
                "stop_acceptance": {
                    "operation_id": pending.operation_id,
                    "session_id": pending.redundant_session_id,
                    "lease_id": pending.lease_id,
                    "accepted": true,
                    "cleanup_pending": false,
                },
            }));
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let reopened = PairCore::new(
            api.clone(),
            store.clone(),
            owner,
            local,
            Arc::new(MemoryLogger::default()),
        );
        reopened
            .bootstrap_without_refresh(1_700_000_000)
            .await
            .unwrap();
        if manual_stop {
            reopened.stop_locally().await.unwrap();
        }
        let interrupt_role = retain && !manual_stop;
        if interrupt_role {
            api.desktop_role_block.store(true, Ordering::SeqCst);
            let tick = reopened.retry_pending_stop_cleanup();
            tokio::pin!(tick);
            tokio::time::timeout(Duration::from_secs(1), async {
                while api.desktop_role_calls.load(Ordering::SeqCst) == 0 {
                    tokio::select! {
                        result = &mut tick => panic!("cleanup ended before role confirmation: {result:?}"),
                        _ = tokio::task::yield_now() => {}
                    }
                }
            }).await.unwrap();
            reopened.signal_start_cancellation();
            let cancelled = tokio::time::timeout(Duration::from_secs(1), tick).await;
            api.desktop_role_block.store(false, Ordering::SeqCst);
            assert!(matches!(cancelled, Ok(Err(CoreError::StartCancelled))));
            assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
            assert_eq!(
                store
                    .value
                    .lock()
                    .unwrap()
                    .pending_compensation_stop
                    .as_ref(),
                Some(&pending)
            );
        }
        reopened.retry_pending_stop_cleanup().await.unwrap();
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert!(tunnel
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|command| command == "stop_pair"));
        let final_state = reopened.state().await;
        assert_eq!(final_state.phase, Phase::Ready);
        assert_eq!(
            final_state.connection,
            foreign.then_some(original_projection)
        );
        assert_eq!(
            api.desktop_role_calls.load(Ordering::SeqCst),
            usize::from(retain) + usize::from(interrupt_role)
        );
        assert_eq!(
            api.redundant_stop_requests.lock().unwrap()[0].operation_id,
            pending.operation_id
        );
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn passive_stop_of_previous_session_yields_during_http_and_replays_its_original_id() {
    let mut state = auth();
    let pending = StoredPendingCompensationStop {
        restore_killswitch_off: true,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "original-stop".into(),
        lease_id: "reused-lease".into(),
        recovery_contract_version: Some(2),
        redundant_session_id: Some("original-session".into()),
        accept_warm: false,
        failure_code: None,
    };
    state.pending_compensation_stop = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(state));
    let api = Arc::new(MockApi::new(0));
    let mut successor = connection(&pending.lease_id);
    successor.session_id = Some("new-session".into());
    *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.killswitch_supported.store(true, Ordering::SeqCst);
    tunnel.killswitch_enforced.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.bootstrap_without_refresh(1_700_000_000).await.unwrap();
    for (hold, seen, release) in [
        (&api.hold_stop, &api.stop_seen, &api.release_stop),
        (
            &api.hold_reconcile,
            &api.reconcile_seen,
            &api.release_reconcile,
        ),
    ] {
        hold.store(true, Ordering::SeqCst);
        let worker = {
            let core = core.clone();
            tokio::spawn(async move { core.retry_pending_stop_cleanup().await })
        };
        tokio::time::timeout(Duration::from_secs(1), seen.notified())
            .await
            .unwrap();
        core.signal_start_cancellation();
        let cancelled = tokio::time::timeout(Duration::from_secs(1), worker).await;
        hold.store(false, Ordering::SeqCst);
        release.notify_one();
        assert!(matches!(cancelled, Ok(Ok(Err(CoreError::StartCancelled)))));
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&pending)
        );
        assert_eq!(core.state().await.connection.as_ref(), Some(&successor));
    }
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            cancel_requested: false,
            ..cleanup_reconciliation(OperationState::Applied)
        });
    core.retry_pending_stop_cleanup().await.unwrap();
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(core.state().await.connection, Some(successor));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert!(!tunnel.killswitch_enforced.load(Ordering::SeqCst));
    let requests = api.redundant_stop_requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests
        .iter()
        .all(|r| r.operation_id == pending.operation_id && r.session_id == "original-session"));
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_stop_reconciles_a_legacy_blocking_receipt_for_reused_lease() {
    for (reported_scope, verified) in [(None, true), (Some("new-session"), true), (None, false)] {
        let mut state = auth();
        let pending = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "original-stop".into(),
            lease_id: "reused-lease".into(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some("original-session".into()),
            accept_warm: false,
            failure_code: None,
        };
        state.pending_compensation_stop = Some(pending.clone());
        let store = Arc::new(MemoryStore::new(state));
        let api = Arc::new(MockApi::new(0));
        let mut successor = connection(&pending.lease_id);
        successor.session_id = reported_scope.map(str::to_owned);
        *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(serde_json::json!({
                "api_version": "1", "request_id": "legacy-stop", "connection": successor,
            }));
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "read-original-stop".into(),
                state: if verified {
                    OperationState::Applied
                } else {
                    OperationState::Compensating
                },
                cancel_requested: false,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: reported_scope.map(|_| pending.lease_id.clone()),
                lease_status: reported_scope.map(|_| LeaseStatus::Connected),
                retry_count: 0,
                next_attempt_at: None,
            });
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap_without_refresh(1_700_000_000).await.unwrap();
        let outcome = core.retry_pending_stop_cleanup().await;
        assert_eq!(outcome.is_ok(), verified, "{outcome:?}");
        {
            let requests = api.reconcile_requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].operation_id, pending.operation_id);
            assert_eq!(
                requests[0].kind,
                nelomai_contracts::OperationKind::RedundantStop
            );
            assert_eq!(requests[0].contract_version, 2);
            assert!(!requests[0].cancel_if_absent);
            assert_eq!(
                requests[0].request_fingerprint,
                "6e5fd471fc45541cd12c36eb354c9342208214ad9055514998d3cbce4920e5fb"
            );
        }
        assert_eq!(core.state().await.connection, Some(successor));
        assert_eq!(
            store.load().unwrap().unwrap().pending_compensation_stop,
            (!verified).then_some(pending)
        );
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn desktop_stop_reports_missing_journal_even_when_native_close_is_pending() {
    let (core, _, store, tunnel, _) = missing_desktop_reserve().await;
    core.finish_start_attempt();
    store.reject_next_save.store(true, Ordering::SeqCst);
    tunnel.defer_pair_close_once.store(true, Ordering::SeqCst);

    let result = core.stop_locally().await;
    assert!(matches!(result, Err(CoreError::Storage)), "{result:?}");
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopping);

    core.stop_locally().await.unwrap();
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn reconstructed_stop_recovers_with_a_distinct_live_panel_lease() {
    let old_session = "20000000-0000-4000-8000-000000000001";
    let new_session = "20000000-0000-4000-8000-000000000002";
    for background_cleanup in [true, false] {
        let mut stored = auth();
        stored.pending_compensation_stop = Some(StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "original-stop".into(),
            lease_id: "old-lease".into(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some(old_session.into()),
            accept_warm: false,
            failure_code: None,
        });
        let mut successor = connection("new-lease");
        successor.session_id = Some(new_session.into());
        let mut old = connection("old-lease");
        if background_cleanup {
            old.session_id = Some(old_session.into());
        } else {
            old.status = LeaseStatus::Released;
        }
        let new_cache =
            cached_stray_connection(&successor.lease_id, StoredConnectionKind::DynamicWarm);
        stored.saved_connection = Some(new_cache.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
        let acceptance = background_cleanup.then(|| {
            serde_json::json!({
                "operation_id": "original-stop", "session_id": old_session,
                "lease_id": "old-lease", "accepted": true, "cleanup_pending": true,
            })
        });
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(serde_json::json!({
                "api_version": "1", "request_id": "original-stop-result", "connection": old,
                "stop_acceptance": acceptance,
            }));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap_without_refresh(1_700_000_000).await.unwrap();

        let completed = core.retry_pending_stop_cleanup().await.unwrap().unwrap();
        assert_eq!(completed.lease_id, "old-lease");
        assert_eq!(completed.session_id.as_deref(), Some(old_session));
        assert_eq!(core.state().await.connection, Some(successor));
        let stored = store.load().unwrap().unwrap();
        assert_eq!(stored.saved_connection, Some(new_cache));
        assert!(stored.pending_compensation_stop.is_none());
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].session_id, old_session);
        assert_eq!(requests[0].operation_id, "original-stop");
        assert_eq!(requests[0].background_cleanup, background_cleanup);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn inferred_stale_release_waits_for_a_fresh_wake_after_auth_and_reconstruction() {
    for session_id in [Some("restored-session"), None] {
        let api = Arc::new(MockApi::new(0));
        let mut old = connection("restored-lease");
        old.session_id = session_id.map(str::to_owned);
        *api.bootstrap_connection.lock().unwrap() = Some(old);
        let mut saved = auth();
        if session_id.is_none() {
            saved.pending_start = Some(pending_explicit_start());
        }
        let store = Arc::new(MemoryStore::new(saved));
        let tunnel = Arc::new(MemoryTunnel::default());
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(HeldCleanupAuth {
            inner: Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                local.clone(),
            )),
            hold_refresh: false,
            entered: Notify::new(),
            release: Notify::new(),
            completed: AtomicUsize::new(0),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            owner.clone(),
            local,
            Arc::new(MemoryLogger::default()),
        );
        let (bootstrap, ()) = tokio::join!(core.bootstrap(1_700_000_000), async {
            owner.entered.notified().await;
            owner.release.notify_one();
        });
        bootstrap.unwrap();
        let allowed = AtomicBool::new(true);
        let gate = || allowed.load(Ordering::SeqCst);
        let (stale, ()) = tokio::join!(core.prepare_binding_change_guarded(&gate), async {
            owner.entered.notified().await;
            allowed.store(false, Ordering::SeqCst);
            owner.release.notify_one();
        });
        assert!(matches!(stale, Err(CoreError::RecoveryDeferred)));
        let journal = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        let restarted = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        assert!(journal.inferred_release);
        let retry_allowed = Arc::new(AtomicBool::new(true));
        let retry_gate = retry_allowed.clone();
        let (interrupted, ()) = tokio::join!(
            core.retry_pending_stop_cleanup_guarded(Some(4), move || retry_gate
                .load(Ordering::SeqCst)),
            async {
                owner.entered.notified().await;
                retry_allowed.store(false, Ordering::SeqCst);
                owner.release.notify_one();
            }
        );
        assert!(matches!(interrupted, Err(CoreError::RecoveryDeferred)));
        let denied = restarted
            .retry_pending_stop_cleanup_guarded(None, || false)
            .await;
        assert!(
            matches!(denied, Err(CoreError::RecoveryDeferred)),
            "{denied:?}"
        );
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_compensation_stop
                .as_ref(),
            Some(&journal)
        );
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        let stopped = restarted
            .retry_pending_stop_cleanup_guarded(Some(5), || true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.lease_id, journal.lease_id);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        let stored = store.load().unwrap().unwrap();
        assert!(stored.pending_compensation_stop.is_none());
        assert!(stored.pending_start.is_none());
        if let Some(session_id) = session_id {
            let stops = api.redundant_stop_requests.lock().unwrap();
            assert_eq!(stops.len(), 1);
            assert_eq!(stops[0].session_id, session_id);
            assert_eq!(stops[0].operation_id, journal.operation_id);
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(
                *api.stop_operation_ids.lock().unwrap(),
                [journal.operation_id]
            );
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn explicit_stop_adopts_the_exact_inferred_release_for_unconditional_retry() {
    for session_id in [None, Some("old-session")] {
        let mut saved = auth();
        let mut old = connection("old-lease");
        old.session_id = session_id.map(str::to_owned);
        let pending = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: true,
            operation_id: "same-stop".into(),
            lease_id: old.lease_id.clone(),
            recovery_contract_version: session_id.map(|_| 2),
            redundant_session_id: old.session_id.clone(),
            accept_warm: false,
            failure_code: None,
        };
        saved.pending_compensation_stop = Some(pending.clone());
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(old);
        let store = Arc::new(MemoryStore::new(saved));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));
        core.bootstrap(1_700_000_000).await.unwrap();
        core.stop_locally().await.unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().pending_compensation_stop,
            Some(StoredPendingCompensationStop {
                restore_killswitch_off: false,
                background_cleanup: false,
                start_operation_id: None,
                inferred_release: false,
                ..pending.clone()
            })
        );
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        core.retry_pending_stop_cleanup_guarded(None, || false)
            .await
            .unwrap()
            .unwrap();
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        if session_id.is_some() {
            assert_eq!(
                api.redundant_stop_requests.lock().unwrap()[0].operation_id,
                pending.operation_id
            );
        } else {
            assert_eq!(
                *api.stop_operation_ids.lock().unwrap(),
                [pending.operation_id]
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn adopted_singleton_stop_rejects_foreign_lease_and_session_before_exact_retry() {
    let mut saved = auth();
    saved.pending_start = Some(pending_explicit_start());
    saved.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: true,
        operation_id: "exact-stop".into(),
        lease_id: "old-lease".into(),
        recovery_contract_version: None,
        redundant_session_id: None,
        accept_warm: true,
        failure_code: None,
    });
    let store = Arc::new(MemoryStore::new(saved));
    let api = Arc::new(MockApi::new(0));
    api.stop_as_released.store(true, Ordering::SeqCst);
    let old = connection("old-lease");
    *api.bootstrap_connection.lock().unwrap() = Some(old.clone());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    core.stop_locally().await.unwrap();
    let adopted = store.load().unwrap().unwrap();
    assert!(
        !adopted
            .pending_compensation_stop
            .as_ref()
            .unwrap()
            .inferred_release
    );
    for (lease_id, session_id) in [
        ("different-lease", None),
        ("old-lease", Some("other-session")),
    ] {
        *api.stop_response_override.lock().unwrap() = Some(Connection {
            status: LeaseStatus::Released,
            session_id: session_id.map(str::to_owned),
            ..connection(lease_id)
        });
        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(None, || false).await,
            Err(CoreError::Api(CoreApiError::Rejected { ref code, .. })) if code == "invalid_client_api_response"
        ));
        let after = store.load().unwrap().unwrap();
        assert_eq!(
            after.pending_compensation_stop,
            adopted.pending_compensation_stop
        );
        assert_eq!(after.pending_start, adopted.pending_start);
        let state = core.state().await;
        assert_eq!(state.phase, Phase::Stopping);
        assert_eq!(state.connection, Some(old.clone()));
    }
    *api.stop_response_override.lock().unwrap() = None;
    let stopped = core
        .retry_pending_stop_cleanup_guarded(None, || false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.lease_id, old.lease_id);
    assert_eq!(stopped.status, LeaseStatus::Released);
    let after = store.load().unwrap().unwrap();
    assert!(after.pending_compensation_stop.is_none());
    assert!(after.pending_start.is_none());
    assert_eq!(*api.stop_operation_ids.lock().unwrap(), ["exact-stop"; 3]);
}

#[tokio::test(flavor = "current_thread")]
async fn manual_stop_of_a_restored_session_does_not_stop_only_one_member() {
    let api = Arc::new(MockApi::new(0));
    let mut value = serde_json::to_value(connection("old-session-lease")).unwrap();
    value["session_id"] = serde_json::json!("20000000-0000-4000-8000-000000000001");
    *api.bootstrap_connection.lock().unwrap() = Some(serde_json::from_value(value).unwrap());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn redundant_compensation_rejects_foreign_stop_results_after_bootstrap() {
    for (status, session_id) in [
        (LeaseStatus::Issued, None),
        (LeaseStatus::Connected, None),
        (LeaseStatus::Warm, Some("another-session")),
        (LeaseStatus::Released, Some("another-session")),
    ] {
        let mut saved = auth();
        let journal = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "exact-stop".into(),
            lease_id: "failed-start-lease".into(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some("failed-session".into()),
            accept_warm: true,
            failure_code: None,
        };
        saved.pending_compensation_stop = Some(journal.clone());
        let store = Arc::new(MemoryStore::new(saved));
        let api = Arc::new(MockApi::new(0));
        let mut other = connection("different-lease");
        other.status = status;
        other.session_id = session_id.map(str::to_owned);
        let exact_replay = cfg!(not(target_os = "android")) && session_id.is_none();
        if exact_replay {
            api.redundant_stop_responses
                .lock()
                .unwrap()
                .push_back(Ok(other.clone()));
        }
        *api.bootstrap_connection.lock().unwrap() = Some(other);
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        let result = core.start_recovery_v2(options(), 1_700_000_001, true).await;
        if exact_replay {
            assert!(
                matches!(result, Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
                if code == "invalid_client_api_response")
            );
            let requests = api.redundant_stop_requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].lease_id, journal.lease_id);
            assert_eq!(requests[0].operation_id, journal.operation_id);
        } else {
            assert!(matches!(result, Err(CoreError::Storage)));
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        }
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.load().unwrap().unwrap().pending_compensation_stop,
            Some(journal)
        );
    }
}

#[tokio::test]
async fn inactive_projection_cannot_bypass_native_stop_confirmation_or_legacy_scope() {
    for (legacy, native_status) in [
        (true, Some(TunnelStatus::Stopped)),
        (false, Some(TunnelStatus::Running)),
        (false, Some(TunnelStatus::Starting)),
        (false, Some(TunnelStatus::Stopping)),
        (false, Some(TunnelStatus::Failed)),
        (false, None),
    ] {
        let mut saved = auth();
        let journal = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "exact-stop".into(),
            lease_id: "failed-start-lease".into(),
            recovery_contract_version: (!legacy).then_some(2),
            redundant_session_id: (!legacy).then(|| "failed-session".into()),
            accept_warm: true,
            failure_code: None,
        };
        saved.pending_compensation_stop = Some(journal.clone());
        let store = Arc::new(MemoryStore::new(saved));
        let api = Arc::new(MockApi::new(0));
        let mut old = connection("older-retained-lease");
        old.status = LeaseStatus::Warm;
        *api.bootstrap_connection.lock().unwrap() = Some(old);
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        if let Some(status) = native_status {
            *tunnel.status.lock().unwrap() = status;
        } else {
            tunnel.status_failures.store(1, Ordering::SeqCst);
        }
        assert!(core.stop().await.is_err());
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.load().unwrap().unwrap().pending_compensation_stop,
            Some(journal)
        );
    }
}

#[tokio::test]
async fn redundant_compensation_replays_after_bootstrap_exposes_an_older_warm_lease() {
    // A failed new Start leaves an exact v2 Stop journal. Once its session is
    // cleaned, bootstrap may expose a different, older retained WARM lease.
    for status in [
        LeaseStatus::Warm,
        LeaseStatus::Released,
        LeaseStatus::Failed,
    ] {
        let api = Arc::new(MockApi::new(0));
        api.redundant_start.store(true, Ordering::SeqCst);
        api.redundant_stop_responses
            .lock()
            .unwrap()
            .push_back(Err(CoreApiError::Retryable));
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.fail_next_starts.store(1, Ordering::SeqCst);
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel,
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));
        assert!(core
            .start_recovery_v2(options(), 1_700_000_000, true)
            .await
            .is_err());
        let journal = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        let mut old = connection("older-retained-lease");
        old.status = status;
        old.session_id = None;
        *api.bootstrap_connection.lock().unwrap() = Some(old);
        let restarted = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));
        restarted.bootstrap(1_700_000_001).await.unwrap();
        restarted
            .start_recovery_v2(options(), 1_700_000_002, true)
            .await
            .expect("a stale inactive projection must not strand exact session cleanup");
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        {
            let stops = api.redundant_stop_requests.lock().unwrap();
            assert_eq!(stops.len(), 2);
            assert_eq!(stops[0], stops[1]);
            assert_eq!(stops[1].operation_id, journal.operation_id);
            assert_eq!(stops[1].session_id, journal.redundant_session_id.unwrap());
            assert_eq!(stops[1].lease_id, journal.lease_id);
        }
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(restarted.state().await.phase, Phase::Connected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn session_stop_keeps_identity_across_pending_cleanup_and_restart() {
    for status in [
        Some(LeaseStatus::Issued),
        Some(LeaseStatus::Released),
        Some(LeaseStatus::Warm),
        None,
    ] {
        let api = Arc::new(MockApi::new(0));
        let mut value = serde_json::to_value(connection("old-session-lease")).unwrap();
        value["session_id"] = serde_json::json!("20000000-0000-4000-8000-000000000001");
        let mut pending: Connection = serde_json::from_value(value).unwrap();
        pending.status = status.unwrap_or(LeaseStatus::Issued);
        *api.bootstrap_connection.lock().unwrap() = Some(pending.clone());
        api.redundant_stop_responses
            .lock()
            .unwrap()
            .push_back(match status {
                Some(_) => Ok(pending),
                None => Err(CoreApiError::Retryable),
            });
        let store = Arc::new(MemoryStore::new(auth()));
        let make_core = || {
            support::core(
                api.clone(),
                store.clone(),
                Arc::new(MemoryTunnel::default()),
                Arc::new(MemoryLogger::default()),
            )
            .with_retry_policy(RetryPolicy::new(Vec::new()))
        };
        let core = make_core();
        core.bootstrap(1_700_000_000).await.unwrap();
        assert!(core.start(options(), 1_700_000_001).await.is_err());
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        let journal = store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .unwrap();
        assert_eq!(
            journal.redundant_session_id.as_deref(),
            Some("20000000-0000-4000-8000-000000000001")
        );
        // A foreign bootstrap projection cannot settle the persisted Stop.
        // The original scope still has to report its own completed Stop.
        for lease_id in ["old-session-lease", "remaining-member"] {
            {
                let mut bootstrap = api.bootstrap_connection.lock().unwrap();
                let connection = bootstrap.as_mut().unwrap();
                connection.lease_id = lease_id.into();
                connection.session_id = Some("other-session".into());
                connection.status = LeaseStatus::Issued;
            }
            let unrelated = make_core();
            unrelated.bootstrap(1_700_000_002).await.unwrap();
            if cfg!(not(target_os = "android")) {
                let mut incomplete = connection(&journal.lease_id);
                incomplete.session_id = journal.redundant_session_id.clone();
                incomplete.status = LeaseStatus::Released;
                api.redundant_stop_responses
                    .lock()
                    .unwrap()
                    .push_back(Ok(incomplete));
            }
            let result = unrelated.start(options(), 1_700_000_003).await;
            if cfg!(not(target_os = "android")) {
                assert!(
                    matches!(result, Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
                    if code == "connection_release_pending")
                );
            } else {
                assert!(matches!(result, Err(CoreError::Storage)));
            }
            assert_eq!(
                store
                    .load()
                    .unwrap()
                    .unwrap()
                    .pending_compensation_stop
                    .as_ref(),
                Some(&journal)
            );
            assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        }
        {
            let mut bootstrap = api.bootstrap_connection.lock().unwrap();
            let connection = bootstrap.as_mut().unwrap();
            connection.session_id = journal.redundant_session_id.clone();
        }
        let restarted = make_core();
        restarted.bootstrap(1_700_000_002).await.unwrap();
        restarted.start(options(), 1_700_000_003).await.unwrap();
        let stops = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(stops.len(), if cfg!(target_os = "android") { 2 } else { 4 });
        assert!(stops.iter().all(|request| request == &stops[0]));
        assert_eq!(stops[0].operation_id, journal.operation_id);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn new_redundant_connection_retains_stop_scope_even_with_an_older_panel_view() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start_recovery_v2(options(), 1_700_000_000, true)
        .await
        .unwrap();
    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn binding_change_releases_an_active_panel_connection_without_a_local_tunnel() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        status: LeaseStatus::Issued,
        ..connection("11111111-1111-4111-8111-111111111111")
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();

    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let allowed = AtomicBool::new(true);
    let can_prepare = || allowed.load(Ordering::SeqCst);
    let (deferred, ()) = tokio::join!(core.prepare_binding_change_guarded(&can_prepare), async {
        tunnel.status_entered.notified().await;
        allowed.store(false, Ordering::SeqCst);
        tunnel.status_release.notify_one();
    },);
    assert!(matches!(deferred, Err(CoreError::RecoveryDeferred)));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);

    core.prepare_binding_change().await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(matches!(
        core.state().await.connection.unwrap().status,
        LeaseStatus::Warm | LeaseStatus::Released
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_stale_release_rejects_warm_and_keeps_its_durable_compensation() {
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "fixed-pending-start".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        status: LeaseStatus::Issued,
        ..connection("fixed-stale-lease")
    });
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();

    let error = core.prepare_binding_change().await.unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "connection_release_pending"
    ));
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_some());
    let pending = stored
        .pending_compensation_stop
        .expect("fixed stale release must remain durable after an unexpected Warm");
    assert!(!pending.accept_warm);
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn start_keeps_a_warm_panel_connection_available_for_reuse() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(Connection {
        status: LeaseStatus::Warm,
        stopped_at: Some("2026-07-26T10:00:00Z".to_string()),
        ..connection("11111111-1111-4111-8111-111111111111")
    });
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();

    core.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn stop_always_stops_a_running_device_tunnel_when_the_panel_lease_is_finished() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let released = Connection {
        status: LeaseStatus::Released,
        stopped_at: Some("2026-07-31T10:00:00Z".to_string()),
        ..connection("11111111-1111-4111-8111-111111111111")
    };
    *api.bootstrap_connection.lock().unwrap() = Some(released.clone());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);

    let stopped = core.stop().await.unwrap();

    assert_eq!(stopped, released);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_configuration_restore_started_by_bootstrap() {
    let api = Arc::new(MockApi::new(0));
    api.hold_restore.store(true, Ordering::SeqCst);
    *api.bootstrap_connection.lock().unwrap() =
        Some(connection("11111111-1111-4111-8111-111111111111"));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    ));
    let boot_core = core.clone();
    let boot = tokio::spawn(async move { boot_core.bootstrap(1_700_000_000).await });
    tokio::time::timeout(Duration::from_secs(2), api.restore_entered.notified())
        .await
        .unwrap();
    core.sign_out().await.unwrap();
    let after = store.load().unwrap();
    api.restore_release.notify_one();
    assert!(matches!(
        boot.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(store.load().unwrap(), after);
    assert_eq!(core.state().await.phase, Phase::SignedOut);
}

#[tokio::test]
async fn nlm071_disconnect_fences_late_panel_start_presentation_and_keeps_cleanup() {
    let api = Arc::new(MockApi::new(0));
    api.hold_start.store(true, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let core = Arc::new(
        nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            owner,
            local.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new())),
    );
    let start = tokio::spawn({
        let core = core.clone();
        async move { core.start(options(), 1_700_000_000).await }
    });
    tokio::time::timeout(Duration::from_secs(1), api.start_seen.notified())
        .await
        .unwrap();
    let before = store.load().unwrap();
    assert!(before.as_ref().unwrap().pending_start.is_some());
    // A real owner-channel stop shares Core's cancellation epoch and state,
    // and must run despite the Start holding the connection writer gate.
    local.stop_local_on_disconnect().await.unwrap();
    api.release_start.notify_one();
    assert!(matches!(
        start.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert_eq!(store.load().unwrap(), before);
    assert_eq!(core.state().await.phase, Phase::Error);
}

#[tokio::test]
async fn nlm071_late_success_after_disconnect_cleans_up_without_replacing_error() {
    nlm071_late_success_cleanup(false, false).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn nlm071_stalled_retry_after_disconnect_does_not_restart_or_replace_error() {
    nlm071_cancelled_stalled_restart(false, "retry").await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn nlm071_late_stalled_restart_failure_preserves_disconnect_and_logout() {
    for logout in [false, true] {
        nlm071_cancelled_stalled_restart(logout, "failure").await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn nlm071_late_stalled_restart_success_closes_native_without_replacing_stop() {
    for logout in [false, true] {
        nlm071_cancelled_stalled_restart(logout, "success").await;
    }
}

async fn nlm071_cancelled_stalled_restart(logout: bool, stage: &str) {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let core = Arc::new(nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        Arc::new(support::TestOwner::new(api, store.clone(), local.clone())),
        local.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let connected = core.start(options(), 1_700_000_000).await.unwrap();
    tunnel
        .fail_next_starts
        .store(if stage == "success" { 0 } else { 2 }, Ordering::SeqCst);
    tunnel.block_start.store(stage != "retry", Ordering::SeqCst);
    let recovery = tokio::spawn({
        let core = core.clone();
        async move {
            core.recover_stalled_data_plane(
                &connected.lease_id,
                StalledDataPlaneRecovery::RestartLocalTunnel,
            )
            .await
        }
    });
    for _ in 0..1_000 {
        if tunnel.starts.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        tunnel.starts.load(Ordering::SeqCst),
        2,
        "replacement did not reach native Start"
    );
    if logout {
        local.stop_local().await.unwrap();
    } else {
        local.stop_local_on_disconnect().await.unwrap();
    }
    let expected = if logout {
        Phase::SignedOut
    } else {
        Phase::Error
    };
    assert_eq!(core.state().await.phase, expected);
    let stored_after_stop = store.load().unwrap();
    tunnel.block_start.store(false, Ordering::SeqCst);
    tunnel.start_release.notify_one();
    tokio::time::advance(Duration::from_millis(250)).await;
    let result = recovery.await.unwrap();
    assert_eq!(
        core.state().await.phase,
        expected,
        "retired {stage} overwrote stop"
    );
    assert!(core.state().await.connection.is_none());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        tunnel.starts.load(Ordering::SeqCst),
        2,
        "no post-cancel retry"
    );
    assert!(
        matches!(result, Err(CoreError::StartCancelled)),
        "{result:?}"
    );
    assert_eq!(store.load().unwrap(), stored_after_stop);
}

#[tokio::test]
async fn nlm071_stalled_handshake_after_owner_stop_cannot_publish_connected() {
    for logout in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let core = Arc::new(nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            Arc::new(support::TestOwner::new(api, store, local.clone())),
            local.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let connected = core.start(options(), 1_700_000_000).await.unwrap();
        tunnel.block_metrics.store(true, Ordering::SeqCst);
        let recovery = tokio::spawn({
            let core = core.clone();
            async move {
                core.recover_stalled_data_plane(
                    &connected.lease_id,
                    StalledDataPlaneRecovery::RestartLocalTunnel,
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.blocked_metrics_calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if logout {
            local.stop_local().await.unwrap();
        } else {
            local.stop_local_on_disconnect().await.unwrap();
        }
        tunnel.block_metrics.store(false, Ordering::SeqCst);
        tunnel.metrics_release.notify_one();
        let result = recovery.await.unwrap();
        assert_eq!(
            core.state().await.phase,
            if logout {
                Phase::SignedOut
            } else {
                Phase::Error
            }
        );
        assert!(core.state().await.connection.is_none());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert!(
            matches!(result, Err(CoreError::StartCancelled)),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn nlm071_late_success_after_logout_cleans_up_without_replacing_signed_out() {
    nlm071_late_success_cleanup(true, false).await;
}

#[tokio::test]
async fn nlm071_disconnect_during_compensation_stop_fences_cleanup_presentation() {
    nlm071_late_success_cleanup(false, true).await;
}

async fn nlm071_late_success_cleanup(logout: bool, disconnect_during_cleanup: bool) {
    let api = Arc::new(MockApi::new(0));
    api.hold_start
        .store(!disconnect_during_cleanup, Ordering::SeqCst);
    api.hold_stop.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    if disconnect_during_cleanup {
        tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    }
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let core = Arc::new(nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        Arc::new(support::TestOwner::new(
            api.clone(),
            store.clone(),
            local.clone(),
        )),
        local.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let start = tokio::spawn({
        let core = core.clone();
        async move { core.start(options(), 1_700_000_000).await }
    });
    tokio::time::timeout(Duration::from_secs(1), api.start_seen.notified())
        .await
        .unwrap();
    assert!(store.load().unwrap().unwrap().pending_start.is_some());
    if disconnect_during_cleanup {
        tokio::time::timeout(Duration::from_secs(1), api.stop_seen.notified())
            .await
            .unwrap();
    }
    if logout {
        core.sign_out().await.unwrap();
    } else {
        local.stop_local_on_disconnect().await.unwrap();
    }
    let phase = if logout {
        Phase::SignedOut
    } else {
        Phase::Error
    };
    assert_eq!(core.state().await.phase, phase);
    let auth_after_stop = store.load().unwrap().unwrap();
    api.release_start.notify_one();
    if !disconnect_during_cleanup {
        tokio::time::timeout(Duration::from_secs(1), api.stop_seen.notified())
            .await
            .unwrap();
    }
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    assert_eq!(pending.lease_id, api.operation_ids.lock().unwrap()[0]);
    assert_eq!(
        pending.operation_id,
        api.stop_operation_ids.lock().unwrap()[0]
    );
    api.release_stop.notify_one();
    assert!(start.await.unwrap().is_err());
    let after = store.load().unwrap().unwrap();
    assert!(after.pending_start.is_none());
    assert!(after.pending_compensation_stop.is_none());
    assert_eq!(after.access_token, auth_after_stop.access_token);
    assert_eq!(after.refresh_token, auth_after_stop.refresh_token);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    let state = core.state().await;
    assert_eq!(state.phase, phase);
    assert!(state.connection.is_none());
}

#[tokio::test]
async fn nlm071_failed_ordinary_compensation_after_disconnect_preserves_error_and_journal() {
    nlm071_failed_compensation(false, false).await;
}

#[tokio::test]
async fn nlm071_failed_ordinary_compensation_after_logout_preserves_signed_out_and_journal() {
    nlm071_failed_compensation(false, true).await;
}

#[tokio::test]
async fn nlm071_failed_redundant_compensation_after_disconnect_preserves_error_and_journal() {
    nlm071_failed_compensation(true, false).await;
}

#[tokio::test]
async fn nlm071_failed_redundant_compensation_after_logout_preserves_signed_out_and_journal() {
    nlm071_failed_compensation(true, true).await;
}

async fn nlm071_failed_compensation(redundant: bool, logout: bool) {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(redundant, Ordering::SeqCst);
    api.hold_stop.store(true, Ordering::SeqCst);
    if redundant {
        api.redundant_stop_responses
            .lock()
            .unwrap()
            .extend([Err(CoreApiError::Retryable), Err(CoreApiError::Retryable)]);
    } else {
        api.stop_errors
            .lock()
            .unwrap()
            .extend([CoreApiError::Retryable, CoreApiError::Retryable]);
    }
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let core = Arc::new(
        nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                local.clone(),
            )),
            local.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(vec![0])),
    );
    let start = tokio::spawn({
        let core = core.clone();
        async move {
            if redundant {
                core.start_recovery_v2(options(), 1_700_000_000, true).await
            } else {
                core.start(options(), 1_700_000_000).await
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(1), api.stop_seen.notified())
        .await
        .unwrap();
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_some());
    if logout {
        core.sign_out().await.unwrap();
    } else {
        local.stop_local_on_disconnect().await.unwrap();
    }
    let before = store.load().unwrap();
    api.hold_stop.store(false, Ordering::SeqCst);
    api.release_stop.notify_one();
    assert!(start.await.unwrap().is_err());
    assert_eq!(
        store.load().unwrap(),
        before,
        "failed cleanup must retain its exact durable journal"
    );
    let pending = before.unwrap().pending_compensation_stop.unwrap();
    if redundant {
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0].operation_id, pending.operation_id);
        assert_eq!(requests[0].lease_id, pending.lease_id);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    } else {
        let ids = api.stop_operation_ids.lock().unwrap();
        assert_eq!(
            ids.as_slice(),
            &[pending.operation_id.clone(), pending.operation_id]
        );
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    }
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    let state = core.state().await;
    assert_eq!(
        state.phase,
        if logout {
            Phase::SignedOut
        } else {
            Phase::Error
        }
    );
    assert!(state.connection.is_none());
    if logout {
        let resets = api.transport_resets.load(Ordering::SeqCst);
        let journal = store.load().unwrap();
        for _ in 0..2 {
            assert_eq!(core.retry_pending_stop_cleanup().await.unwrap(), None);
            assert_eq!(core.state().await.phase, Phase::SignedOut);
            assert_eq!(api.transport_resets.load(Ordering::SeqCst), resets);
            assert_eq!(store.load().unwrap(), journal);
        }
    }
}

#[tokio::test]
async fn nlm071_disconnect_stop_failure_preserves_auth_and_cleanup() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let core = nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        Arc::new(support::TestOwner::new(api, store.clone(), local.clone())),
        local.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    let before = store.load().unwrap();
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    assert!(local.stop_local_on_disconnect().await.is_err());
    assert_eq!(core.state().await.phase, Phase::Error);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(store.load().unwrap(), before);
    // A later confirmed logout keeps its original SignedOut presentation.
    local.stop_local().await.unwrap();
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[tokio::test(flavor = "current_thread")]
async fn external_quick_action_reconciles_the_local_tunnel_without_panel_operations() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;

    let stopped = core.reconcile_external_tunnel_state().await;

    assert_eq!(stopped.phase, Phase::Ready);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);

    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    assert_eq!(
        core.reconcile_external_tunnel_state().await.phase,
        Phase::Connecting
    );

    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let started = core.state().await;

    assert_eq!(started.phase, Phase::Connected);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_ready_without_connection_adopts_native_running_without_network() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    api.hold_bootstrap.store(true, Ordering::SeqCst);
    api.hold_restore.store(true, Ordering::SeqCst);
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;

    let state = tokio::time::timeout(
        Duration::from_millis(100),
        core.reconcile_external_tunnel_state(),
    )
    .await
    .expect("local snapshot must not await panel");
    assert_eq!(state.phase, Phase::Connected);
    assert_eq!(state.connection, None);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn logout_cancels_passive_reconciliation_before_a_stop_id_exists() {
    let api = Arc::new(MockApi::new(0));
    let pending = pending_cleanup_live_lease();
    let mut stored = auth();
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let local = nelomai_client_core::CoreLocalStop::new(Arc::new(MemoryTunnel::default()));
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let core = Arc::new(nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        owner,
        local.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Compensating));
    assert!(core.stop().await.is_err());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        Some(pending.clone())
    );
    assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
    api.reconcile_seen.notified().await;
    api.hold_reconcile.store(true, Ordering::SeqCst);
    let worker = {
        let core = core.clone();
        tokio::spawn(async move { core.retry_pending_stop_cleanup().await })
    };
    tokio::time::timeout(Duration::from_secs(1), api.reconcile_seen.notified())
        .await
        .unwrap();
    local.stop_local().await.unwrap();
    let cancelled = tokio::time::timeout(Duration::from_secs(1), worker).await;
    api.release_reconcile.notify_one();
    assert!(matches!(cancelled, Ok(Ok(Err(CoreError::StartCancelled)))));
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
}

#[tokio::test(flavor = "current_thread")]
async fn logout_cancels_passive_legacy_stop_started_without_a_journal() {
    exercise_legacy_stop(LegacyStopRace::Logout).await;
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_poll_during_failed_legacy_stop_cannot_discard_the_retry() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.hold_next_stop.store(true, Ordering::SeqCst);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    let (result, _) = tokio::join!(core.stop(), async {
        tunnel.stop_entered.notified().await;
        let observed = core.begin_foreground_observation().await;
        core.foreground_state_with_confirmation(observed, None, || true)
            .await;
        tunnel.stop_release.notify_one();
    });
    assert!(matches!(result, Err(CoreError::Tunnel(_))));
    assert_eq!(core.state().await.phase, Phase::Stopping);
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn late_legacy_stop_error_cannot_overwrite_confirmed_logout() {
    exercise_legacy_stop(LegacyStopRace::NativeError { direct: false }).await;
    exercise_legacy_stop(LegacyStopRace::NativeError { direct: true }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn interrupted_legacy_stop_replays_the_same_id_even_after_restart() {
    for restart in [false, true] {
        exercise_legacy_stop(LegacyStopRace::Repeat { restart }).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logout_during_durable_stop_ack_cannot_republish_ready() {
    struct LogoutAtAck {
        store: MemoryStore,
        local: Arc<nelomai_client_core::CoreLocalStop<MemoryTunnel>>,
    }
    impl SecretStore for LogoutAtAck {
        fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
            self.store.load()
        }
        fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
            let retiring = auth.pending_compensation_stop.is_none()
                && self
                    .load()?
                    .is_some_and(|old| old.pending_compensation_stop.is_some());
            self.store.save(auth)?;
            if retiring {
                let local = self.local.clone();
                std::thread::spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .unwrap()
                        .block_on(async {
                            tokio::time::timeout(Duration::from_secs(1), local.stop_local())
                                .await
                                .unwrap()
                                .unwrap();
                        })
                })
                .join()
                .unwrap();
            }
            Ok(())
        }
        fn delete(&self) -> Result<(), StorageError> {
            self.store.delete()
        }
    }
    let api = Arc::new(MockApi::new(0));
    let local = nelomai_client_core::CoreLocalStop::new(Arc::new(MemoryTunnel::default()));
    let store = Arc::new(LogoutAtAck {
        store: MemoryStore::new(auth()),
        local: local.clone(),
    });
    let core = nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        Arc::new(support::TestOwner::new(
            api.clone(),
            store.clone(),
            local.clone(),
        )),
        local.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    local.stop_local_for_user().await.unwrap();
    let result = core.retry_pending_stop_cleanup().await;
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert!(core.state().await.connection.is_none());
    assert!(matches!(result, Err(CoreError::StartCancelled)));
}

enum LegacyStopRace {
    Logout,
    Repeat { restart: bool },
    NativeError { direct: bool },
}

async fn exercise_legacy_stop(race: LegacyStopRace) {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        store.clone(),
        local.clone(),
    ));
    let core = Arc::new(nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        owner,
        local.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let running = core.start(options(), 1_700_000_000).await.unwrap();
    assert!(running.session_id.is_none());
    local.stop_local_for_user().await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    if let LegacyStopRace::NativeError { direct } = race {
        use futures::FutureExt;
        // A failed status read requires the real legacy Stop path.
        tunnel.status_failures.store(1, Ordering::SeqCst);
        tunnel.hold_next_stop.store(true, Ordering::SeqCst);
        let mut tick = Box::pin(async {
            if direct {
                core.complete_pending_stop().await.map(Some)
            } else {
                core.retry_pending_stop_cleanup().await
            }
        });
        assert!(tick.as_mut().now_or_never().is_none());
        assert!(tunnel.stop_entered.notified().now_or_never().is_some());
        local.stop_local().await.unwrap();
        assert_eq!(core.state().await.phase, Phase::SignedOut);
        // The outstanding native mutation still owns its writer.
        assert!(local
            .runtime_writer_gates()
            .quiesce()
            .now_or_never()
            .is_none());
        tunnel.fail_next_stops.store(1, Ordering::SeqCst);
        tunnel.stop_release.notify_one();
        assert!(tick.await.is_err());
        assert!(local
            .runtime_writer_gates()
            .quiesce()
            .now_or_never()
            .is_some());
        assert_eq!(core.state().await.phase, Phase::SignedOut);
        return;
    }
    api.hold_stop.store(true, Ordering::SeqCst);
    let worker = {
        let core = core.clone();
        tokio::spawn(async move { core.retry_pending_stop_cleanup().await })
    };
    tokio::time::timeout(Duration::from_secs(1), api.stop_seen.notified())
        .await
        .unwrap();
    if matches!(race, LegacyStopRace::Logout) {
        local.stop_local().await.unwrap();
    } else {
        local.stop_local_for_user().await.unwrap();
    }
    let cancelled = tokio::time::timeout(Duration::from_secs(1), worker).await;
    api.release_stop.notify_one();
    assert!(matches!(cancelled, Ok(Ok(Err(CoreError::StartCancelled)))));
    let LegacyStopRace::Repeat { restart } = race else {
        assert_eq!(core.state().await.phase, Phase::SignedOut);
        return;
    };
    api.hold_stop.store(false, Ordering::SeqCst);
    if restart {
        drop(core);
        drop(local);
        let replacement = nelomai_client_core::CoreLocalStop::new(tunnel);
        let restarted = nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            Arc::new(support::TestOwner::new(
                api.clone(),
                store.clone(),
                replacement.clone(),
            )),
            replacement,
            Arc::new(MemoryLogger::default()),
        );
        assert!(restarted
            .retry_pending_stop_cleanup()
            .await
            .unwrap()
            .is_some());
    } else {
        core.stop().await.unwrap();
    }
    let ids = api.stop_operation_ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_connected_poll_cannot_publish_running_after_logout() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let poll = {
        let core = core.clone();
        tokio::spawn(async move { core.state().await })
    };
    tunnel.status_entered.notified().await;
    core.sign_out().await.unwrap();
    tunnel.status_release.notify_one();
    assert_eq!(poll.await.unwrap().phase, Phase::SignedOut);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_bootstrap_outage_preserves_running_and_stopped_local_controls() {
    for running in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        if !running {
            core.stop().await.unwrap();
        }
        let before = core.state().await;
        api.bootstrap_fails.store(true, Ordering::SeqCst);
        assert!(core.bootstrap_for_foreground(1_700_000_001).await.is_err());
        let observation = core.begin_foreground_observation().await;
        let displayed = core
            .foreground_state(
                observation,
                Some(NativeConnectionIntent {
                    generation: 1,
                    desired_active: running,
                }),
            )
            .await;
        assert_eq!(
            displayed, before,
            "optional panel failure must preserve local controls"
        );
        assert_eq!(
            *tunnel.status.lock().unwrap(),
            if running {
                TunnelStatus::Running
            } else {
                TunnelStatus::Stopped
            }
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_bootstrap_keeps_authoritative_failures_and_initial_startup_policy() {
    for (error, expected) in [
        (CoreApiError::Unauthorized, Phase::SignedOut),
        (CoreApiError::AccessExpired, Phase::AccessExpired),
        (
            CoreApiError::Rejected {
                code: "invalid_request".into(),
                message: "invalid request".into(),
                retry_after_seconds: None,
            },
            Phase::Error,
        ),
    ] {
        let api = Arc::new(MockApi::new(0));
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        *api.bootstrap_error.lock().unwrap() = Some(error);
        assert!(core.bootstrap_for_foreground(1_700_000_001).await.is_err());
        assert_eq!(core.state().await.phase, expected);
    }
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    api.bootstrap_fails.store(true, Ordering::SeqCst);
    assert!(core.bootstrap(1_700_000_000).await.is_err());
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_expected_stop_clears_only_the_owned_runtime_warning() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    let policy_warning = core.split_tunnel_warning().await;
    assert_eq!(
        policy_warning.as_deref(),
        Some("split_tunnel_policy_unavailable")
    );
    core.signal_start_cancellation();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    // Another reader may see physical Stop before the native intent arrives.
    core.state().await;
    assert_eq!(
        core.split_tunnel_warning().await.as_deref(),
        Some("tunnel_runtime_stopped")
    );
    let observation = core.begin_foreground_observation().await;
    let stopped = core
        .foreground_state(
            observation,
            Some(NativeConnectionIntent {
                generation: 2,
                desired_active: false,
            }),
        )
        .await;
    assert_eq!(stopped.phase, Phase::Ready);
    assert_eq!(core.split_tunnel_warning().await, policy_warning);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_unexpected_stop_and_failure_keep_runtime_warning() {
    for (status, intent) in [
        (TunnelStatus::Stopped, Some(true)),
        (TunnelStatus::Stopped, None),
        (TunnelStatus::Failed, Some(false)),
    ] {
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            Arc::new(MockApi::new(0)),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        *tunnel.status.lock().unwrap() = status;
        let observation = core.begin_foreground_observation().await;
        let state = core
            .foreground_state(
                observation,
                intent.map(|desired_active| NativeConnectionIntent {
                    generation: 1,
                    desired_active,
                }),
            )
            .await;
        assert_ne!(state.phase, Phase::Connected);
        assert_eq!(
            core.split_tunnel_warning().await.as_deref(),
            Some("tunnel_runtime_stopped")
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_snapshot_finishes_while_configuration_restore_is_stalled() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(connection("native-lease"));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    api.hold_restore.store(true, Ordering::SeqCst);
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let observation = core.begin_foreground_observation().await;
    let state = tokio::time::timeout(
        Duration::from_millis(100),
        core.foreground_state(
            observation,
            Some(NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            }),
        ),
    )
    .await
    .expect("foreground state must not restore configuration over the network");
    assert_eq!(state.phase, Phase::Connected);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_tile_stop_retires_the_same_generation_without_bootstrap() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    // AndroidRecoveryStore.fenceRedundantStop preserves the generation until
    // the next start. Local closure and the durable Stop can arrive either way.
    for (generation, desired_active, status, expected) in [
        (3, true, TunnelStatus::Running, Phase::Connected),
        (3, false, TunnelStatus::Running, Phase::Stopping),
        (3, false, TunnelStatus::Stopping, Phase::Stopping),
        (3, false, TunnelStatus::Stopped, Phase::Ready),
        (3, true, TunnelStatus::Running, Phase::Ready),
        (4, true, TunnelStatus::Running, Phase::Connected),
        (3, false, TunnelStatus::Stopped, Phase::Connected),
        (4, false, TunnelStatus::Stopped, Phase::Ready),
    ] {
        *tunnel.status.lock().unwrap() = status;
        let observation = core.begin_foreground_observation().await;
        let state = core
            .foreground_state(
                observation,
                Some(NativeConnectionIntent {
                    generation,
                    desired_active,
                }),
            )
            .await;
        assert_eq!(
            state.phase, expected,
            "generation={generation}, active={desired_active}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_rejects_reordered_intent_and_old_generation() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    let old = core.begin_foreground_observation().await;
    let new = core.begin_foreground_observation().await;
    core.foreground_state(
        new,
        Some(NativeConnectionIntent {
            generation: 3,
            desired_active: false,
        }),
    )
    .await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    assert_eq!(
        core.foreground_state(
            old,
            Some(NativeConnectionIntent {
                generation: 2,
                desired_active: true,
            })
        )
        .await
        .phase,
        Phase::Ready
    );
    let late = core.begin_foreground_observation().await;
    assert_eq!(
        core.foreground_state(
            late,
            Some(NativeConnectionIntent {
                generation: 2,
                desired_active: true,
            })
        )
        .await
        .phase,
        Phase::Ready
    );
    let current = core.begin_foreground_observation().await;
    assert_eq!(
        core.foreground_state(
            current,
            Some(NativeConnectionIntent {
                generation: 4,
                desired_active: true,
            })
        )
        .await
        .phase,
        Phase::Connected
    );
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_cancel_epoch_rejects_a_late_native_stop() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.start(options(), 1_700_000_000).await.unwrap();
    let warning = core.split_tunnel_warning().await;
    let observation = core.begin_foreground_observation().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let poll = {
        let core = core.clone();
        tokio::spawn(async move {
            core.foreground_state(
                observation,
                Some(NativeConnectionIntent {
                    generation: 1,
                    desired_active: true,
                }),
            )
            .await
        })
    };
    tunnel.status_entered.notified().await;
    core.signal_start_cancellation();
    tunnel.status_release.notify_one();
    assert_eq!(poll.await.unwrap().phase, Phase::Connected);
    assert_eq!(core.split_tunnel_warning().await, warning);
}

#[tokio::test]
async fn logout_clears_runtimestop_warning_before_the_next_sign_in() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(
        core.split_tunnel_warning().await.as_deref(),
        Some("tunnel_runtime_stopped")
    );
    core.sign_out().await.unwrap();
    assert_eq!(core.split_tunnel_warning().await, None);
}

#[tokio::test]
async fn running_service_needs_a_ready_link_without_losing_stop_or_ownership() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    let running = core.state().await;
    assert_eq!(running.phase, Phase::Connected);
    for pending in [true, false, true, false, true] {
        tunnel.link_pending.store(pending, Ordering::SeqCst);
        assert_eq!(
            core.state_with_confirmation().await,
            (running.clone(), !pending)
        );
        let observation = core.begin_foreground_observation().await;
        assert_eq!(
            core.foreground_state_with_confirmation(observation, None, || true)
                .await,
            (running.clone(), !pending)
        );
        if pending {
            assert_ne!(core.killswitch_path_health().await.unwrap(), Some(true));
        }
    }
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    core.stop().await.unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[tokio::test]
async fn foreground_busy_writer_cannot_confirm_a_cached_connection() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.start(options(), 1_700_000_000).await.unwrap();
    let (running, confirmed) = core.state_with_confirmation().await;
    assert!(confirmed);
    assert_eq!(running.phase, Phase::Connected);
    let policy_warning = core.split_tunnel_warning().await;
    assert_eq!(
        policy_warning.as_deref(),
        Some("split_tunnel_policy_unavailable")
    );

    // Take the real connection writer while its independent path check is pending.
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let writer = tokio::spawn({
        let core = core.clone();
        async move { core.killswitch_path_health().await }
    });
    tunnel.status_entered.notified().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    let (cached, confirmed) =
        tokio::time::timeout(Duration::from_secs(1), core.state_with_confirmation())
            .await
            .expect("foreground must not wait on an active writer");
    assert_eq!(cached, running);
    assert!(!confirmed);
    assert_eq!(core.split_tunnel_warning().await, policy_warning);
    tunnel.status_release.notify_one();
    writer.await.unwrap().unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    assert!(core.state_with_confirmation().await.1);

    let observation = core.begin_foreground_observation().await;
    let (cached, confirmed) = core
        .foreground_state_with_confirmation(observation, None, || false)
        .await;
    assert_eq!(cached, running);
    assert!(!confirmed);
    let fresh = core.begin_foreground_observation().await;
    assert!(
        core.foreground_state_with_confirmation(fresh, None, || true)
            .await
            .1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_new_running_observation_fences_an_older_plain_state_poll() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.start(options(), 1_700_000_000).await.unwrap();
    let warning = core.split_tunnel_warning().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let old = {
        let core = core.clone();
        tokio::spawn(async move { core.state_with_confirmation().await })
    };
    tunnel.status_entered.notified().await;
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let new = core.begin_foreground_observation().await;
    core.foreground_state(
        new,
        Some(NativeConnectionIntent {
            generation: 2,
            desired_active: true,
        }),
    )
    .await;
    tunnel.status_release.notify_one();
    let (observed, confirmed) = old.await.unwrap();
    assert_eq!(observed.phase, Phase::Connected);
    assert!(!confirmed);
    assert_eq!(core.split_tunnel_warning().await, warning);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_native_running_preserves_admission_update_and_signed_out_states() {
    for (access, can_connect, required_update, expected) in [
        (AccessState::Active, false, false, Phase::AccessExpired),
        (AccessState::Expired, false, false, Phase::AccessExpired),
        (AccessState::Active, true, true, Phase::UpdateRequired),
        (AccessState::Active, true, false, Phase::NeedsPeerBinding),
    ] {
        let api = Arc::new(MockApi::new(0));
        let mut response = bootstrap();
        response.access.state = access;
        response.access.can_connect = can_connect;
        response.update.required = required_update;
        *api.bootstrap_reply.lock().unwrap() = Some(response);
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        let observation = core.begin_foreground_observation().await;
        assert_eq!(
            core.foreground_state(
                observation,
                Some(NativeConnectionIntent {
                    generation: 1,
                    desired_active: true,
                })
            )
            .await
            .phase,
            expected
        );
        assert_eq!(core.reconcile_external_tunnel_state().await.phase, expected);
        core.sign_out().await.unwrap();
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        let observation = core.begin_foreground_observation().await;
        assert_eq!(
            core.foreground_state(
                observation,
                Some(NativeConnectionIntent {
                    generation: 2,
                    desired_active: true,
                })
            )
            .await
            .phase,
            Phase::SignedOut
        );
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_intent_alone_never_implies_running_and_new_start_fences_old_read() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    let observation = core.begin_foreground_observation().await;
    assert_eq!(
        core.foreground_state(
            observation,
            Some(NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            })
        )
        .await
        .phase,
        Phase::Ready
    );
    let old = core.begin_foreground_observation().await;
    core.begin_start_attempt();
    core.finish_start_attempt();
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    assert_eq!(
        core.foreground_state(
            old,
            Some(NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            })
        )
        .await
        .phase,
        Phase::Ready
    );
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_recovers_configuration_after_external_quick_start_changes_lease() {
    let api = Arc::new(MockApi::new(0));
    let fresh_connection = connection("22222222-2222-4222-8222-222222222222");
    *api.bootstrap_connection.lock().unwrap() = Some(fresh_connection.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://old.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "PrivateKey = stale-secret".to_string(),
        valid_until_unix: Some(1_700_003_600),
    });
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    core.bootstrap(1_700_000_000).await.unwrap();

    assert_eq!(core.state().await.connection, Some(fresh_connection));
    let saved = store
        .load()
        .unwrap()
        .unwrap()
        .saved_connection
        .expect("configuration recovered for the running lease");
    assert_eq!(saved.lease_id, "22222222-2222-4222-8222-222222222222");
    assert_eq!(
        saved.configuration,
        "[Interface]\nPrivateKey = tunnel-secret\n"
    );
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.operation_ids.lock().unwrap().as_slice(),
        ["22222222-2222-4222-8222-222222222222"]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_does_not_fetch_a_legacy_configuration_for_native_redundancy() {
    for unreadable in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let fresh_connection = connection("22222222-2222-4222-8222-222222222222");
        *api.bootstrap_connection.lock().unwrap() = Some(fresh_connection.clone());
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        *tunnel.redundant_session_id.lock().unwrap() = Some("native-v2-session".into());
        tunnel.native_session_owned.store(true, Ordering::SeqCst);
        tunnel
            .redundant_ownership_unavailable
            .store(unreadable, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );

        core.bootstrap(1_700_000_000).await.unwrap();

        assert_eq!(core.state().await.phase, Phase::Connected);
        assert_eq!(core.state().await.connection, Some(fresh_connection));
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
        assert!(store.load().unwrap().unwrap().saved_connection.is_none());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logout_releases_recovered_pending_stop_observation_during_configuration_restore() {
    for hold_ownership in [false, true] {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() =
            Some(connection("22222222-2222-4222-8222-222222222222"));
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
        let store = Arc::new(MemoryStore::new(auth()));
        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            store.clone(),
            local.clone(),
        ));
        let core = Arc::new(nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(support::LegacyRuntime::new(store.clone())),
            owner,
            local.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        core.bootstrap(1_700_000_000).await.unwrap();
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        tunnel
            .hold_next_ownership
            .store(hold_ownership, Ordering::SeqCst);
        api.hold_start.store(!hold_ownership, Ordering::SeqCst);
        let worker = {
            let core = core.clone();
            tokio::spawn(async move {
                core.state_for_pending_stop(core.start_cancellation_epoch())
                    .await
            })
        };
        let seen = if hold_ownership {
            &tunnel.ownership_entered
        } else {
            &api.start_seen
        };
        tokio::time::timeout(Duration::from_secs(1), seen.notified())
            .await
            .unwrap();
        local.stop_local().await.unwrap();
        let observed = tokio::time::timeout(Duration::from_secs(1), worker).await;
        api.release_start.notify_one();
        // A passive observation may yield as soon as Logout signals the
        // cancellation, before native Stop acknowledges SignedOut.
        assert!(matches!(
            observed.unwrap().unwrap().phase,
            Phase::Stopping | Phase::SignedOut
        ));
        assert_eq!(core.state().await.phase, Phase::SignedOut);
        assert!(store.load().unwrap().unwrap().saved_connection.is_none());
        assert_eq!(
            api.start_calls.load(Ordering::SeqCst),
            usize::from(!hold_ownership)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn starting_bootstrap_observes_running_without_android_event() {
    let api = Arc::new(MockApi::new(0));
    let recovered = connection("22222222-2222-4222-8222-222222222222");
    *api.bootstrap_connection.lock().unwrap() = Some(recovered.clone());
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Connecting);
    assert!(core.connection_metrics_context().await.is_none());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.status_failures.store(1, Ordering::SeqCst);
    assert_eq!(core.state().await.phase, Phase::Connecting);
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(core.state().await.connection, Some(recovered.clone()));
    assert_eq!(
        core.connection_metrics_context().await.unwrap().session_id,
        recovered.lease_id
    );
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn state_does_not_finish_an_in_flight_local_start_from_native_status() {
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let starting = {
        let core = core.clone();
        tokio::spawn(async move { core.start(options(), 1_700_000_000).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while tunnel.starts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for status in [
        TunnelStatus::Running,
        TunnelStatus::Stopped,
        TunnelStatus::Failed,
    ] {
        *tunnel.status.lock().unwrap() = status;
        assert_eq!(core.state().await.phase, Phase::Connecting);
        assert!(core.connection_metrics_context().await.is_none());
    }
    tunnel.start_release.notify_one();
    starting.await.unwrap().unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread")]
async fn recovered_start_respects_local_attempt_and_terminal_native_states() {
    for (status, expected) in [
        (TunnelStatus::Running, Phase::Connected),
        (TunnelStatus::Stopped, Phase::Ready),
        (TunnelStatus::Failed, Phase::Error),
    ] {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(connection("recovered-lease"));
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        core.begin_start_attempt();
        *tunnel.status.lock().unwrap() = status;
        assert_eq!(core.state().await.phase, Phase::Connecting);
        core.finish_start_attempt();
        assert_eq!(core.state().await.phase, expected);
        assert_eq!(
            api.start_calls.load(Ordering::SeqCst),
            usize::from(status == TunnelStatus::Running)
        );
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn recovered_state_poll_does_not_overwrite_a_newer_bootstrap() {
    let api = Arc::new(MockApi::new(0));
    *api.bootstrap_connection.lock().unwrap() = Some(connection("recovered-lease"));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    let core = Arc::new(support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.bootstrap(1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    tunnel.hold_next_status.store(true, Ordering::SeqCst);
    let poll = {
        let core = core.clone();
        tokio::spawn(async move { core.state().await })
    };
    tokio::time::timeout(Duration::from_secs(2), tunnel.status_entered.notified())
        .await
        .unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    core.bootstrap(1_700_000_001).await.unwrap();
    tunnel.status_release.notify_one();
    assert_eq!(poll.await.unwrap().phase, Phase::Ready);
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(core.connection_metrics_context().await.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn saved_quick_connection_keeps_its_metrics_context() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    let started = core.start(options(), 1_700_000_000).await.unwrap();

    let context = core
        .connection_metrics_context()
        .await
        .expect("saved connection metrics context");

    assert_eq!(context.session_id, started.lease_id);
    assert_eq!(context.probe_url, started.probe_url);
}

#[tokio::test(flavor = "current_thread")]
async fn running_quick_tunnel_uses_saved_metrics_context_after_bootstrap() {
    for initial_status in [TunnelStatus::Running, TunnelStatus::Starting] {
        let api = Arc::new(MockApi::new(0));
        api.bootstrap_binding_without_connection
            .store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = initial_status;
        let mut stored = auth();
        stored.saved_connection = Some(StoredConnection {
            lease_id: "quick-lease".to_string(),
            pool_id: None,
            layer: Layer::Tic,
            tic_connection_mode: TicConnectionMode::Personal,
            route_mode: RouteMode::ViaTak,
            egress_mode: EgressMode::Ipv4,
            probe_url: Some("https://1b.example.test/probe".to_string()),
            kind: StoredConnectionKind::Fixed,
            configuration: "[Interface]\nPrivateKey = tunnel-secret\n".to_string(),
            valid_until_unix: None,
        });
        let core = support::core(
            api,
            Arc::new(MemoryStore::new(stored)),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );

        core.bootstrap(1_700_000_000).await.unwrap();
        assert_eq!(
            core.state().await.phase,
            if initial_status == TunnelStatus::Starting {
                Phase::Connecting
            } else {
                Phase::Connected
            }
        );
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        let state = core.state().await;
        let context = core
            .connection_metrics_context()
            .await
            .expect("quick tunnel metrics context after bootstrap");

        assert_eq!(state.phase, Phase::Connected);
        assert_eq!(state.connection, None);
        assert_eq!(context.session_id, "quick-lease");
        assert_eq!(
            context.probe_url.as_deref(),
            Some("https://1b.example.test/probe")
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn failed_fixed_runtime_requires_cleanup_before_it_can_start_again() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let options = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };
    core.start(options.clone(), 1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Failed;

    let state = core.state().await;

    assert_eq!(state.phase, Phase::Stopping);
    assert_eq!(
        core.split_tunnel_warning().await.as_deref(),
        Some("tunnel_runtime_stopped")
    );
    core.stop().await.unwrap();
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);

    core.start(options, 1_700_000_100).await.unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn foreground_status_failure_retains_stop_until_confirmed_running_or_stopped() {
    for running in [true, false] {
        let tunnel = Arc::new(MemoryTunnel::default());
        let logger = Arc::new(MemoryLogger::default());
        let core = support::core(
            Arc::new(MockApi::new(0)),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            logger.clone(),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        tunnel.status_failures.store(2, Ordering::SeqCst);
        for _ in 0..2 {
            let observation = core.begin_foreground_observation().await;
            assert_eq!(
                core.foreground_state(observation, None).await.phase,
                Phase::Connected
            );
            assert_eq!(
                core.split_tunnel_warning().await.as_deref(),
                Some("tunnel_status_unavailable")
            );
        }
        assert_eq!(
            logger
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|event| event.kind == "tunnel.status.unavailable")
                .count(),
            1
        );
        if !running {
            *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
        }
        let observation = core.begin_foreground_observation().await;
        let intent = NativeConnectionIntent {
            generation: 1,
            desired_active: running,
        };
        let observed = core.foreground_state(observation, Some(intent)).await;
        assert_eq!(
            observed.phase,
            if running {
                Phase::Connected
            } else {
                Phase::Ready
            }
        );
        assert_ne!(
            core.split_tunnel_warning().await.as_deref(),
            Some("tunnel_status_unavailable")
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn state_preserves_connected_during_transient_tunnel_status_failure() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        logger.clone(),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.status_failures.store(1, Ordering::SeqCst);

    let state = core.state().await;

    assert_eq!(state.phase, Phase::Connected);
    assert_eq!(
        core.split_tunnel_warning().await.as_deref(),
        Some("tunnel_status_unavailable")
    );
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "tunnel.status.unavailable"));

    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_ne!(
        core.split_tunnel_warning().await.as_deref(),
        Some("tunnel_status_unavailable")
    );
    assert_eq!(
        logger
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == "tunnel.status.unavailable")
            .count(),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn state_does_not_claim_protection_while_native_is_stopping() {
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_binding_without_connection
        .store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopping;
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    core.bootstrap(1_700_000_001).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Stopping);
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn starting_bootstrap_restores_configuration_only_for_legacy_owner() {
    for (redundant, external_event) in [(false, false), (false, true), (true, false), (true, true)]
    {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(connection("restored-lease"));
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
        if redundant {
            *tunnel.redundant_session_id.lock().unwrap() = Some("native-v2".into());
            tunnel.native_session_owned.store(true, Ordering::SeqCst);
        }
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        assert!(store.load().unwrap().unwrap().saved_connection.is_none());
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        *tunnel.status.lock().unwrap() = TunnelStatus::Running;
        if external_event {
            assert_eq!(
                core.reconcile_external_tunnel_state().await.phase,
                Phase::Connected
            );
        }
        assert_eq!(core.state().await.phase, Phase::Connected);
        let saved = store.load().unwrap().unwrap().saved_connection;
        if redundant {
            assert!(saved.is_none());
        } else {
            assert_eq!(saved.unwrap().lease_id, "restored-lease");
            assert!(core.connection_recovery_transport("restored-lease").is_ok());
        }
        core.state().await;
        assert_eq!(
            api.start_calls.load(Ordering::SeqCst),
            usize::from(!redundant)
        );
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn recovered_start_can_finish_stopping_but_cannot_finish_failed_user_stop() {
    for user_stop in [false, true] {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(connection("restored-lease"));
        let tunnel = Arc::new(MemoryTunnel::default());
        *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(vec![]));
        core.bootstrap(1_700_000_000).await.unwrap();
        *tunnel.status.lock().unwrap() = TunnelStatus::Stopping;
        assert_eq!(core.state().await.phase, Phase::Stopping);
        if user_stop {
            *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
            assert!(core.stop().await.is_err());
        }
        *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
        assert_eq!(
            core.state().await.phase,
            if user_stop {
                Phase::Stopping
            } else {
                Phase::Ready
            }
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_configuration_restore_triggered_by_state_poll() {
    let api = Arc::new(MockApi::new(0));
    api.hold_restore.store(true, Ordering::SeqCst);
    *api.bootstrap_connection.lock().unwrap() = Some(connection("restored-lease"));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.bootstrap(1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let poll = {
        let core = core.clone();
        tokio::spawn(async move { core.state().await })
    };
    tokio::time::timeout(Duration::from_secs(2), api.restore_entered.notified())
        .await
        .unwrap();
    core.sign_out().await.unwrap();
    let after = store.load().unwrap();
    api.restore_release.notify_one();
    assert_eq!(poll.await.unwrap().phase, Phase::SignedOut);
    assert_eq!(store.load().unwrap(), after);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn user_stop_does_not_wait_for_recovered_configuration_fetch() {
    let api = Arc::new(MockApi::new(0));
    api.hold_restore.store(true, Ordering::SeqCst);
    *api.bootstrap_connection.lock().unwrap() = Some(connection("restored-lease"));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Starting;
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    core.bootstrap(1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let poll = {
        let core = core.clone();
        tokio::spawn(async move { core.state().await })
    };
    tokio::time::timeout(Duration::from_secs(2), api.restore_entered.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), core.stop())
        .await
        .expect("Stop must not wait for a bootstrap configuration request")
        .unwrap();
    api.restore_release.notify_one();
    assert_eq!(poll.await.unwrap().phase, Phase::Ready);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn access_expiry_during_stop_is_not_overwritten_by_retry_state() {
    let api = Arc::new(MockApi::new(0));
    *api.stop_error.lock().unwrap() = Some(CoreApiError::AccessExpired);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();

    let error = core.stop().await.unwrap_err();

    assert!(matches!(
        error,
        nelomai_client_core::CoreError::AccessExpired
    ));
    assert_eq!(core.state().await.phase, Phase::AccessExpired);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_start_is_single_flight_and_configuration_never_enters_logs() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        logger.clone(),
    ));

    let (first, second) = tokio::join!(
        core.start(options(), 1_700_000_000),
        core.start(options(), 1_700_000_000)
    );
    assert_eq!(first.unwrap().lease_id, second.unwrap().lease_id);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(
        tunnel.configuration.lock().unwrap().as_deref(),
        Some("[Interface]\nPrivateKey = tunnel-secret\n")
    );
    let logs = format!("{:?}", logger.0.lock().unwrap());
    assert!(!logs.contains("tunnel-secret"));
    assert!(!logs.contains("stale-access"));
    assert!(!logs.contains("refresh-secret"));
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread")]
async fn retries_reuse_one_operation_id_and_stop_after_the_bound() {
    let api = Arc::new(MockApi::new(2));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(vec![0, 0, 0]));

    core.start(options(), 1_700_000_000).await.unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 3);
    let ids = api.operation_ids.lock().unwrap();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|value| value == &ids[0]));
}

#[tokio::test(flavor = "current_thread")]
async fn finished_tic_start_operation_is_replaced_once() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_no_longer_active".to_string(),
            message: "Это подключение уже завершено. Начните новое.".to_string(),
            retry_after_seconds: None,
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        logger.clone(),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let fixed = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };

    core.start(fixed, 1_700_000_000).await.unwrap();

    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_ne!(operation_ids[0], operation_ids[1]);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.start_operation_replaced"));
}

#[tokio::test(flavor = "current_thread")]
async fn finished_stray_start_operation_is_replaced_once() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_no_longer_active".to_string(),
            message: "Это подключение уже завершено. Начните новое.".to_string(),
            retry_after_seconds: None,
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let logger = Arc::new(MemoryLogger::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        logger.clone(),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    core.start(options(), 1_700_000_000).await.unwrap();

    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_ne!(operation_ids[0], operation_ids[1]);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.start_operation_replaced"));
}

#[tokio::test(flavor = "current_thread")]
async fn replacing_a_finished_start_operation_drops_its_old_cancel_operation_id() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors.lock().unwrap().extend([
        CoreApiError::Rejected {
            code: "connection_no_longer_active".to_string(),
            message: "Это подключение уже завершено. Начните новое.".to_string(),
            retry_after_seconds: None,
        },
        CoreApiError::Retryable,
    ]);
    let mut stored_auth = auth();
    stored_auth.pending_start = Some(StoredPendingStart {
        operation_id: "finished-operation".to_string(),
        issued_lease_id: None,
        native_start_attempted: None,
        refresh_probes_on_retry: false,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        allow_alternate: false,
        probes: Vec::new(),
        recovery_contract_version: None,
        redundancy_contract_version: None,
        reserve_enabled: None,
        request_fingerprint: None,
        cancel_operation_id: None,
    });
    let store = Arc::new(MemoryStore::new(stored_auth));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));

    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_eq!(operation_ids[0], "finished-operation");
    assert_ne!(operation_ids[1], operation_ids[0]);
    let pending = store.load().unwrap().unwrap().pending_start.unwrap();
    assert_eq!(pending.operation_id, operation_ids[1]);
    assert_eq!(pending.cancel_operation_id, None);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn retry_same_and_retry_after_policy_replay_the_exact_start_operation() {
    let raw = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/fixtures/valid/connection-intent-error-policy.json"),
    )
    .unwrap();
    let policy: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for case in policy["cases"].as_array().unwrap().iter().filter(|case| {
        matches!(
            case["decision"].as_str(),
            Some("retry_same_operation" | "retry_after")
        )
    }) {
        let code = case["code"].as_str().unwrap();
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: code.to_string(),
                message: "retry the durable operation".to_string(),
                retry_after_seconds: (case["decision"] == "retry_after").then_some(17),
            });
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );

        assert!(core
            .connection_intent_attempt(options(), 1_700_000_000)
            .await
            .is_err());
        let durable = store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .expect("retryable server operation must remain durable");
        assert_eq!(durable.recovery_contract_version, Some(1), "code={code}");
        assert!(
            durable
                .request_fingerprint
                .as_deref()
                .is_some_and(|value| !value.is_empty()),
            "code={code}"
        );

        core.connection_intent_attempt(options(), 1_700_000_017)
            .await
            .unwrap();

        let requests = api.start_requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "code={code}");
        assert_eq!(requests[0], requests[1], "code={code}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_stop_is_single_flight() {
    let api = Arc::new(MockApi::new(0));
    let core = Arc::new(support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    core.start(options(), 1_700_000_000).await.unwrap();

    let (first, second) = tokio::join!(core.stop(), core.stop());
    assert_eq!(first.unwrap().lease_id, second.unwrap().lease_id);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test]
async fn stalled_data_plane_recovery_rebinds_then_restarts_only_the_local_tunnel() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(
        core.recover_stalled_data_plane(&connection.lease_id, StalledDataPlaneRecovery::RebindUdp,)
            .await
            .unwrap(),
        StalledDataPlaneRecoveryOutcome::Rebound,
    );
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);

    assert_eq!(
        core.recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .unwrap(),
        StalledDataPlaneRecoveryOutcome::Reconnected,
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test]
async fn stalled_recovery_continues_after_stop_error_when_tunnel_is_already_stopped() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);

    assert_eq!(
        core.recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .unwrap(),
        StalledDataPlaneRecoveryOutcome::Reconnected,
    );
    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn rebind_propagates_the_current_wake_to_native_dispatch_guard() {
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let ready = Arc::new(AtomicBool::new(true));
    let guarded_ready = ready.clone();
    tunnel.block_rebind.store(true, Ordering::SeqCst);
    let (outcome, was_admitted) = tokio::join!(
        core.recover_stalled_data_plane_guarded_for_wake(
            &connection.lease_id,
            StalledDataPlaneRecovery::RebindUdp,
            Some(123),
            move || guarded_ready.load(Ordering::SeqCst)
        ),
        async {
            tokio::time::timeout(Duration::from_secs(1), async {
                while tunnel.blocked_rebinds.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            ready.store(false, Ordering::SeqCst);
            let admitted = tunnel
                .rebind_guard
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .is_current();
            tunnel.rebind_release.notify_one();
            admitted
        },
    );
    assert!(!was_admitted, "expired wake admitted native Rebind");
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn stalled_local_restart_waits_if_power_changes_during_native_stop() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let old_scope_is_current = AtomicBool::new(true);
    let allowed = || old_scope_is_current.load(Ordering::SeqCst);
    tunnel.hold_next_stop.store(true, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            &allowed,
        ),
        async {
            tunnel.stop_entered.notified().await;
            old_scope_is_current.store(false, Ordering::SeqCst);
            tunnel.stop_release.notify_one();
        },
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);

    *api.bootstrap_connection.lock().unwrap() = Some(connection.clone());
    core.bootstrap(1_700_000_001).await.unwrap();
    assert_eq!(
        core.reconcile_external_tunnel_state().await.phase,
        Phase::Stopping
    );
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &allowed)
            .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Busy))
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);

    let fresh_scope = || true;
    tunnel.status_failures.store(1, Ordering::SeqCst);
    assert!(core
        .resume_stalled_data_plane_restart_guarded(&connection.lease_id, &fresh_scope)
        .await
        .is_err());
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &fresh_scope)
            .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Reconnected))
    ));
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &fresh_scope)
            .await,
        Ok(None)
    ));
    // A passive cleanup may have observed Stopping before the wake completed.
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn queued_stalled_restart_waits_for_fresh_wake_after_native_deferral() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let power_current = Arc::new(AtomicBool::new(true));
    let allowed = {
        let power_current = power_current.clone();
        move || power_current.load(Ordering::SeqCst)
    };
    *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(10);
    let held = Arc::new(HeldStallStart::default());
    *tunnel.hold_next_stall_start.lock().unwrap() = Some(held.clone());
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded_for_wake(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            Some(10),
            allowed.clone(),
        ),
        async {
            tokio::time::timeout(Duration::from_secs(2), held.entered.notified())
                .await
                .unwrap();
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
            power_current.store(false, Ordering::SeqCst);
            held.release.notify_one();
        },
    );
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);

    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake("other-lease", Some(10), || true)
            .await,
        Ok(None)
    ));
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake(
            &connection.lease_id,
            Some(10),
            allowed,
        )
        .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Busy))
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);

    *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(20);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake(
            &connection.lease_id,
            Some(20),
            || true
        )
        .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Reconnected))
    ));
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake(
            &connection.lease_id,
            Some(20),
            || true
        )
        .await,
        Ok(None)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.connection, Some(connection));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn explicit_stop_drops_the_queued_stall_start_transport_waiter() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let api = Arc::new(MockApi::new(0));
    let core = Arc::new(support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let held = Arc::new(HeldStallStart::default());
    *tunnel.hold_next_stall_start.lock().unwrap() = Some(held.clone());
    let recovery = {
        let core = core.clone();
        let lease_id = connection.lease_id.clone();
        tokio::spawn(async move {
            core.recover_stalled_data_plane_guarded_for_wake(
                &lease_id,
                StalledDataPlaneRecovery::RestartLocalTunnel,
                Some(10),
                || true,
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), held.entered.notified())
        .await
        .unwrap();
    core.signal_start_cancellation();
    let result = tokio::time::timeout(Duration::from_secs(2), recovery)
        .await
        .expect("explicit Stop must release the queued Start waiter")
        .unwrap();
    assert!(matches!(result, Err(CoreError::StartCancelled)));

    held.release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), held.finished.notified())
        .await
        .unwrap();
    assert!(held.caller_closed.load(Ordering::SeqCst));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    core.stop_locally().await.unwrap();
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn explicit_stop_retries_a_dispatched_stall_start_after_helper_is_busy() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let held = Arc::new(HeldStallStart::default());
    held.accepted_before_reply.store(true, Ordering::SeqCst);
    *tunnel.hold_next_stall_start.lock().unwrap() = Some(held.clone());
    let recovery = {
        let core = core.clone();
        let lease_id = connection.lease_id.clone();
        tokio::spawn(async move {
            core.recover_stalled_data_plane_guarded_for_wake(
                &lease_id,
                StalledDataPlaneRecovery::RestartLocalTunnel,
                Some(10),
                || true,
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), held.entered.notified())
        .await
        .unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Starting);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    *tunnel.stop_failure_code.lock().unwrap() = Some("dispatcher_busy".into());
    tunnel
        .redundant_ownership_unavailable
        .store(true, Ordering::SeqCst);

    let stop_result = tokio::time::timeout(Duration::from_secs(2), core.stop_locally())
        .await
        .unwrap();
    assert!(stop_result.is_err());
    let result = recovery.await.unwrap();
    assert!(matches!(result, Err(CoreError::Tunnel(code)) if code.contains("dispatcher_busy")));
    assert!(core.retry_pending_stop_cleanup().await.is_err());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    held.release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), held.finished.notified())
        .await
        .unwrap();
    tunnel
        .redundant_ownership_unavailable
        .store(false, Ordering::SeqCst);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);

    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(core.state().await.connection.as_ref(), Some(&connection));
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .unwrap();
    assert_eq!(pending.lease_id, connection.lease_id);
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [pending.operation_id]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn native_stall_start_deferral_preserves_the_undispatched_retry_budget() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();

    // Stop was admitted in wake 10. The helper observes wake 20 before
    // receiving the following Start, while the caller's check still passes.
    *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(10);
    tunnel.hold_next_stop.store(true, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded_for_wake(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            Some(10),
            || true,
        ),
        async {
            tunnel.stop_entered.notified().await;
            *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(20);
            tunnel.stop_release.notify_one();
        },
    );
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);

    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake(
            &connection.lease_id,
            Some(20),
            || true
        )
        .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Reconnected))
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 3);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.connection, Some(connection));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn stalled_restart_verifies_a_dispatched_start_after_its_wake_scope_ends() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let power_current = Arc::new(AtomicBool::new(true));
    let allowed = {
        let power_current = power_current.clone();
        move || power_current.load(Ordering::SeqCst)
    };
    *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(10);
    tunnel.block_start.store(true, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded_for_wake(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            Some(10),
            allowed,
        ),
        async {
            tokio::time::timeout(Duration::from_secs(2), async {
                while tunnel.starts.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            power_current.store(false, Ordering::SeqCst);
            tunnel.start_release.notify_one();
        },
    );
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(core.state().await.phase, Phase::Stopping);

    *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(20);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded_for_wake(
            &connection.lease_id,
            Some(20),
            || true
        )
        .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Reconnected))
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(core.state().await.connection, Some(connection));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn failed_restart_stop_during_sleep_keeps_running_tunnel_after_wake() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let power_current = AtomicBool::new(true);
    let allowed = || power_current.load(Ordering::SeqCst);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    tunnel.hold_next_stop.store(true, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            &allowed,
        ),
        async {
            tunnel.stop_entered.notified().await;
            power_current.store(false, Ordering::SeqCst);
            tunnel.stop_release.notify_one();
        },
    );
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &|| true)
            .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Skipped))
    ));
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    let state = core.state().await;
    assert_eq!(state.phase, Phase::Connected);
    assert_eq!(state.connection, Some(connection));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn stalled_local_restart_waits_if_power_changes_during_native_start_retry_delay() {
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let old_scope_is_current = AtomicBool::new(true);
    let allowed = || old_scope_is_current.load(Ordering::SeqCst);
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(
        core.recover_stalled_data_plane_guarded(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            &allowed,
        ),
        async {
            while tunnel.starts.load(Ordering::SeqCst) != 2 {
                tokio::task::yield_now().await;
            }
            old_scope_is_current.store(false, Ordering::SeqCst);
        },
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
    assert_eq!(outcome.unwrap(), StalledDataPlaneRecoveryOutcome::Busy);

    tunnel.fail_next_starts.store(1, Ordering::SeqCst);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &|| true)
            .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Failed(_)))
    ));
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &|| true)
            .await,
        Ok(None)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 3);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_plain_pending_start_does_not_authorize_stale_passive_stop_cleanup() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let mut stored = store.load().unwrap().unwrap();
    stored.pending_start = Some(pending_explicit_start());
    store.save(&stored).unwrap();
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert_eq!(core.state().await.connection, Some(connection));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn explicit_stop_retires_a_parked_stalled_local_restart() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let allowed = || tunnel.stops.load(Ordering::SeqCst) == 0;
    assert_eq!(
        core.recover_stalled_data_plane_guarded(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
            &allowed,
        )
        .await
        .unwrap(),
        StalledDataPlaneRecoveryOutcome::Busy,
    );

    // Match the user Stop action, which signals before awaiting writer ownership.
    core.signal_start_cancellation();
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &|| true)
            .await,
        Ok(Some(StalledDataPlaneRestartOutcome::Skipped))
    ));
    core.stop_locally().await.unwrap();
    assert!(core.has_pending_stop_cleanup().unwrap());
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(matches!(
        core.resume_stalled_data_plane_restart_guarded(&connection.lease_id, &|| true)
            .await,
        Ok(None)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stalled_recovery_retries_one_local_start_failure_without_replacing_the_lease() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.fail_next_starts.store(1, Ordering::SeqCst);

    assert_eq!(
        core.recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .unwrap(),
        StalledDataPlaneRecoveryOutcome::Reconnected,
    );
    let recovered_state = core.state().await;
    assert_eq!(recovered_state.phase, Phase::Connected);
    assert_eq!(
        recovered_state
            .connection
            .as_ref()
            .map(|value| value.lease_id.as_str()),
        Some(connection.lease_id.as_str()),
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 3);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn stalled_awg3_recovery_does_not_report_reconnected_without_a_handshake() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let mut stored = store.load().unwrap().unwrap();
    stored.saved_connection.as_mut().unwrap().configuration = awg3_configuration("tunnel-secret");
    store.save(&stored).unwrap();
    tunnel.metrics_supported.store(true, Ordering::SeqCst);

    assert!(core
        .recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .is_err());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 2);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn queued_stop_after_failed_handshake_rechecks_awg3_on_a_fresh_wake() {
    #[derive(Clone, Copy)]
    enum Close {
        WakeChanged,
        Accepted,
        UserStop,
    }
    for close in [Close::WakeChanged, Close::Accepted, Close::UserStop] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = Arc::new(support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let connection = core.start(options(), 1_700_000_000).await.unwrap();
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(10);
        tunnel.hold_next_stop.store(true, Ordering::SeqCst);
        let worker = core.clone();
        let lease_id = connection.lease_id.clone();
        let repair = tokio::spawn(async move {
            worker
                .recover_stalled_data_plane_guarded_for_wake(
                    &lease_id,
                    StalledDataPlaneRecovery::RestartLocalTunnel,
                    Some(10),
                    || true,
                )
                .await
        });
        // The first Stop has reached native. Only the cleanup after the next
        // Start and failed handshake is held before dispatch.
        tokio::time::timeout(Duration::from_secs(1), tunnel.stop_entered.notified())
            .await
            .unwrap();
        tunnel.hold_guarded_stop.store(true, Ordering::SeqCst);
        tunnel.stop_release.notify_one();
        tokio::time::timeout(
            Duration::from_secs(30),
            tunnel.guarded_stop_entered.notified(),
        )
        .await
        .expect("the negative handshake must queue a guarded singleton Stop");
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
        let probes = tunnel.metrics_calls.load(Ordering::SeqCst);
        match close {
            Close::UserStop => {
                tokio::time::timeout(Duration::from_secs(1), core.stop_locally())
                    .await
                    .expect(
                        "user Stop must take ownership without releasing the stale native queue",
                    )
                    .unwrap();
                assert!(matches!(
                    repair.await.unwrap(),
                    Err(CoreError::StartCancelled)
                ));
                assert_eq!(tunnel.guarded_stops_dispatched.load(Ordering::SeqCst), 1);
                assert_eq!(tunnel.stops.load(Ordering::SeqCst), 2);
                assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
                assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
                assert!(core.has_pending_stop_cleanup().unwrap());
                core.retry_pending_stop_cleanup().await.unwrap().unwrap();
                assert_eq!(core.state().await.phase, Phase::Ready);
                assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
            }
            Close::Accepted => {
                tunnel.release_guarded_stop.notify_one();
                assert!(
                    matches!(repair.await.unwrap(), Err(CoreError::Tunnel(code)) if code == "tunnel_handshake_timeout")
                );
                assert_eq!(tunnel.guarded_stops_dispatched.load(Ordering::SeqCst), 2);
                assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
                assert_eq!(core.state().await.phase, Phase::Stopping);
            }
            Close::WakeChanged => {
                *tunnel.stall_start_wake_stamp.lock().unwrap() = Some(11);
                tunnel.handshake_after_rebind.store(true, Ordering::SeqCst);
                tunnel.release_guarded_stop.notify_one();
                assert_eq!(
                    repair.await.unwrap().unwrap(),
                    StalledDataPlaneRecoveryOutcome::Busy
                );
                assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
                assert!(matches!(
                    core.resume_stalled_data_plane_restart_guarded_for_wake(
                        &connection.lease_id,
                        Some(11),
                        || true
                    )
                    .await,
                    Ok(Some(StalledDataPlaneRestartOutcome::Reconnected))
                ));
                assert!(tunnel.metrics_calls.load(Ordering::SeqCst) > probes);
                assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
                assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
                assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
                let state = core.state().await;
                assert_eq!(state.phase, Phase::Connected);
                assert_eq!(state.connection, Some(connection));
                assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stop_retries_are_bounded_and_reuse_the_operation_id() {
    let api = Arc::new(MockApi::new(0));
    api.stop_failures.store(2, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(vec![0, 0]));
    core.start(options(), 1_700_000_000).await.unwrap();

    core.stop().await.unwrap();
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 3);
    let ids = api.stop_operation_ids.lock().unwrap();
    assert!(ids.iter().all(|value| value == &ids[0]));
}

#[tokio::test(flavor = "current_thread")]
async fn logout_cancels_delayed_offline_start_and_preserves_cleanup_configuration() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "offline-cleanup-ref".into(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: None,
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "[Interface]\nPrivateKey = synthetic".into(),
        valid_until_unix: Some(1_700_003_600),
    });
    let expected = stored.saved_connection.clone();
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let start_core = core.clone();
    let start =
        tokio::spawn(async move { start_core.start_saved_stray_offline(1_700_000_000).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while tunnel.starts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("offline adapter entered");
    core.sign_out().await.unwrap();
    tunnel.start_release.notify_one();
    assert!(matches!(
        start.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        core.reconcile_external_tunnel_state().await.phase,
        Phase::SignedOut
    );
    assert_eq!(store.load().unwrap().unwrap().saved_connection, expected);
    assert!(core.start_saved_stray_offline(1_700_000_001).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn valid_saved_stray_starts_offline_but_a_critical_update_blocks_it() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "[Interface]\nPrivateKey = offline-secret\n".to_string(),
        valid_until_unix: Some(1_700_000_100),
    });
    stored.compatibility = Some(StoredCompatibility {
        update_required: false,
        observed_at_unix: 1_699_999_000,
    });
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    assert_eq!(
        core.start_saved_stray_offline(1_700_000_000).await.unwrap(),
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);

    let mut blocked = store.load().unwrap().unwrap();
    blocked.compatibility.as_mut().unwrap().update_required = true;
    store.save(&blocked).unwrap();
    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "требуется обязательное обновление приложения"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_start_exposes_connecting_until_the_tunnel_is_ready() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "[Interface]\nPrivateKey = offline-secret\n".to_string(),
        valid_until_unix: Some(1_700_000_100),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.start_delay_millis.store(1_000, Ordering::SeqCst);
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(stored)),
        tunnel,
        Arc::new(MemoryLogger::default()),
    ));
    let start = tokio::spawn({
        let core = core.clone();
        async move { core.start_saved_stray_offline(1_700_000_000).await }
    });

    tokio::task::yield_now().await;

    let state = core.state().await;
    assert_eq!(state.phase, Phase::Connecting);
    assert_eq!(
        state
            .connection
            .as_ref()
            .map(|value| value.lease_id.as_str()),
        Some("11111111-1111-4111-8111-111111111111")
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    start.await.unwrap().unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_awg3_handshake_cleanup_failure_remains_stoppable() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: awg3_configuration("offline-secret"),
        valid_until_unix: Some(1_700_000_100),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(stored)),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_stop_failed"
    ));
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    let state = core.state().await;
    assert_eq!(state.phase, Phase::Stopping);
    assert_eq!(
        state
            .connection
            .as_ref()
            .map(|connection| connection.lease_id.as_str()),
        Some("11111111-1111-4111-8111-111111111111")
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_awg3_handshake_failure_returns_to_ready_after_cleanup() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: awg3_configuration("offline-secret"),
        valid_until_unix: Some(1_700_000_100),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    let state = core.state().await;
    assert_eq!(state.phase, Phase::Ready);
    assert!(state.connection.is_none());
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_handshake_timeout_surfaces_dynamic_cache_reconciliation_failure() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: awg3_configuration("offline-secret"),
        valid_until_unix: Some(1_700_000_100),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let logger = Arc::new(MemoryLogger::default());
    let store = Arc::new(RejectDynamicCacheRemovalStore::new(stored));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        logger.clone(),
    );

    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::Storage));
    assert!(store.load().unwrap().unwrap().saved_connection.is_some());
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.offline_handshake_storage_failed"));
    let starts_after_failure = tunnel.starts.load(Ordering::SeqCst);
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_000).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), starts_after_failure);
    assert!(logger
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == "connection.offline_cache_quarantined"));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_pinned_awg3_handshake_failure_blocks_the_saved_configuration() {
    let mut stored = auth();
    stored.pinned_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::Pinned,
        configuration: awg3_configuration("offline-secret"),
        valid_until_unix: None,
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );

    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    let retry_not_before = store
        .load()
        .unwrap()
        .unwrap()
        .pinned_connection
        .unwrap()
        .valid_until_unix
        .unwrap();
    assert!(matches!(
        core.start_saved_stray_offline(retry_not_before).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn expired_warm_stray_is_not_started_offline() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "PrivateKey = expired".to_string(),
        valid_until_unix: Some(1_700_000_000),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(stored)),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    assert!(core.start_saved_stray_offline(1_700_000_000).await.is_err());
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn remembered_critical_update_blocks_online_start_before_the_api_call() {
    let mut stored = auth();
    stored.compatibility = Some(StoredCompatibility {
        update_required: true,
        observed_at_unix: 1_700_000_000,
    });
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(stored)),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let error = core.start(options(), 1_700_000_001).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "требуется обязательное обновление приложения"
    );
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn retry_policy_stops_after_its_configured_bound() {
    let api = Arc::new(MockApi::new(usize::MAX));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(vec![0, 0]));

    assert!(core.start(options(), 1_700_000_000).await.is_err());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 3);
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
}

#[tokio::test(flavor = "current_thread")]
async fn offline_bootstrap_can_fall_back_to_a_valid_saved_stray() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::Pinned,
        configuration: "PrivateKey = offline".to_string(),
        valid_until_unix: None,
    });
    let api = Arc::new(MockApi::new(0));
    api.bootstrap_fails.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert!(core.bootstrap(1_700_000_000).await.is_err());
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
    assert_eq!(
        core.start_saved_stray_offline(1_700_000_000).await.unwrap(),
        "11111111-1111-4111-8111-111111111111"
    );
    let migrated = store.load().unwrap().unwrap();
    assert!(migrated.saved_connection.is_none());
    assert_eq!(
        migrated.pinned_connection.unwrap().lease_id,
        "11111111-1111-4111-8111-111111111111"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pinned_and_fixed_configurations_are_kept_without_a_synthetic_expiry() {
    let api = Arc::new(MockApi::new(0));
    api.pinned_start.store(true, Ordering::SeqCst);
    let pinned_store = Arc::new(MemoryStore::new(auth()));
    let pinned_core = support::core(
        api,
        pinned_store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    pinned_core.start(options(), 1_700_000_000).await.unwrap();
    let pinned = pinned_store
        .load()
        .unwrap()
        .unwrap()
        .pinned_connection
        .unwrap();
    assert_eq!(pinned.kind, StoredConnectionKind::Pinned);
    assert_eq!(pinned.valid_until_unix, None);

    let fixed_store = Arc::new(MemoryStore::new(auth()));
    let fixed_core = support::core(
        Arc::new(MockApi::new(0)),
        fixed_store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    fixed_core
        .start(
            ConnectOptions {
                layer: Layer::Tic,
                tic_connection_mode: TicConnectionMode::Personal,
                route_mode: RouteMode::ViaTak,
                egress_mode: EgressMode::Ipv4,
                probes: Vec::new(),
                allow_alternate: false,
            },
            1_700_000_000,
        )
        .await
        .unwrap();
    let fixed = fixed_store
        .load()
        .unwrap()
        .unwrap()
        .saved_connection
        .unwrap();
    assert_eq!(fixed.kind, StoredConnectionKind::Fixed);
    assert_eq!(fixed.valid_until_unix, None);
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_connection_uses_a_new_operation_after_stop() {
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let options = ConnectOptions {
        layer: Layer::Tic,
        tic_connection_mode: TicConnectionMode::Personal,
        route_mode: RouteMode::ViaTak,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    };

    core.start(options.clone(), 1_700_000_000).await.unwrap();
    core.stop().await.unwrap();
    core.start(options, 1_700_000_100).await.unwrap();

    let operation_ids = api.operation_ids.lock().unwrap();
    assert_eq!(operation_ids.len(), 2);
    assert_ne!(operation_ids[0], operation_ids[1]);
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_delayed_pin_success_without_replacing_cleanup_snapshot() {
    for unpin in [false, true] {
        exercise_logout_during_pin_change(unpin).await;
    }
}

async fn exercise_logout_during_pin_change(unpin: bool) {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    ));
    let current = core.start(options(), 1_700_000_000).await.unwrap();
    if unpin {
        core.pin_stray().await.unwrap();
    }
    api.hold_pin.store(true, Ordering::SeqCst);
    let worker = core.clone();
    let pending = tokio::spawn(async move {
        if unpin {
            worker.unpin_stray(&current.lease_id, 1_700_000_100).await
        } else {
            worker.pin_stray().await
        }
    });
    api.pin_entered.notified().await;
    core.sign_out().await.unwrap();
    let cleanup = store.load().unwrap().unwrap();
    api.pin_release.notify_one();
    assert!(matches!(
        pending.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert!(core.state().await.connection.is_none());
    assert_eq!(store.load().unwrap().unwrap(), cleanup);
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_offline_start_error_and_handshake_cleanup() {
    exercise_offline_failure_after_logout(false).await;
}

#[tokio::test]
async fn cancelled_queued_local_stop_cannot_hide_completed_native_stop() {
    exercise_queued_local_stop_completion(true).await;
}

#[tokio::test]
async fn retained_queued_local_stop_publishes_its_own_result_after_cancelled_tail() {
    exercise_queued_local_stop_completion(false).await;
}

async fn exercise_queued_local_stop_completion(cancel_second: bool) {
    for transition in [false, true] {
        for fail_stop in [false, true] {
            let api = Arc::new(MockApi::new(0));
            let store = Arc::new(MemoryStore::new(auth()));
            let tunnel = Arc::new(MemoryTunnel::default());
            tunnel.hold_next_stop.store(true, Ordering::SeqCst);
            tunnel
                .fail_next_stops
                .store(usize::from(fail_stop), Ordering::SeqCst);
            let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
            let core = nelomai_client_core::ClientCore::new(
                api.clone(),
                Arc::new(support::LegacyRuntime::new(store.clone())),
                Arc::new(support::TestOwner::new(api, store, local.clone())),
                local.clone(),
                Arc::new(MemoryLogger::default()),
            );
            let first = {
                let local = local.clone();
                tokio::spawn(async move {
                    if transition {
                        local.stop_local_for_transition().await
                    } else {
                        local.stop_local().await
                    }
                })
            };
            tokio::time::timeout(Duration::from_secs(1), tunnel.stop_entered.notified())
                .await
                .unwrap();
            let epoch = core.start_cancellation_epoch();
            let second = {
                let local = local.clone();
                tokio::spawn(async move { local.stop_local().await })
            };
            tokio::time::timeout(Duration::from_secs(1), async {
                while core.start_cancellation_epoch() == epoch {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
            let second = if cancel_second {
                second.abort();
                assert!(second.await.unwrap_err().is_cancelled());
                None
            } else {
                // A later cancelled request must not suppress the live retry,
                // including when the first stop failed or had another phase.
                let second_epoch = core.start_cancellation_epoch();
                let third = {
                    let local = local.clone();
                    tokio::spawn(async move { local.stop_local().await })
                };
                tokio::time::timeout(Duration::from_secs(1), async {
                    while core.start_cancellation_epoch() == second_epoch {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                third.abort();
                assert!(third.await.unwrap_err().is_cancelled());
                Some(second)
            };
            tunnel.stop_release.notify_one();
            assert_eq!(first.await.unwrap().is_err(), fail_stop);
            if let Some(second) = second {
                second.await.unwrap().unwrap();
            }
            let state = core.state().await;
            assert_eq!(
                state.phase,
                if !cancel_second {
                    Phase::SignedOut
                } else if fail_stop {
                    Phase::Error
                } else if transition {
                    Phase::Ready
                } else {
                    Phase::SignedOut
                }
            );
            assert!(state.connection.is_none());
            assert_eq!(
                tunnel.stops.load(Ordering::SeqCst),
                if cancel_second { 1 } else { 2 }
            );
            // A retry remains usable, including after a genuine native error.
            local.stop_local().await.unwrap();
            assert_eq!(core.state().await.phase, Phase::SignedOut);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logout_fences_offline_handshake_cleanup_success_and_failure() {
    exercise_offline_failure_after_logout(true).await;
}

async fn exercise_offline_failure_after_logout(handshake: bool) {
    for fail_cleanup in [false, true] {
        let mut stored = auth();
        stored.saved_connection = Some(StoredConnection {
            lease_id: "synthetic-offline".into(),
            pool_id: None,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probe_url: None,
            kind: StoredConnectionKind::DynamicWarm,
            configuration: if handshake {
                awg3_configuration("synthetic")
            } else {
                "[Interface]\nPrivateKey = synthetic".into()
            },
            valid_until_unix: Some(2000),
        });
        let store = Arc::new(MemoryStore::new(stored));
        let tunnel = Arc::new(MemoryTunnel::default());
        if handshake {
            tunnel.metrics_supported.store(true, Ordering::SeqCst);
            tunnel.block_metrics.store(true, Ordering::SeqCst);
        } else {
            tunnel.block_start.store(true, Ordering::SeqCst);
            tunnel.fail_next_starts.store(1, Ordering::SeqCst);
            tunnel
                .leave_running_on_start_failure
                .store(true, Ordering::SeqCst);
        }
        let core = Arc::new(support::core(
            Arc::new(MockApi::new(0)),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let worker = core.clone();
        let pending = tokio::spawn(async move { worker.start_saved_stray_offline(1000).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while if handshake {
                tunnel.blocked_metrics_calls.load(Ordering::SeqCst) == 0
            } else {
                tunnel.starts.load(Ordering::SeqCst) == 0
            } {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if handshake {
            // Cancellation wakes the handshake even while metrics is blocked.
            // Hold its compensation explicitly so this test exercises cleanup
            // after the owner's stop, independent of task scheduling.
            tunnel.hold_next_stop.store(true, Ordering::SeqCst);
            core.signal_start_cancellation();
            tokio::time::timeout(Duration::from_secs(2), tunnel.stop_entered.notified())
                .await
                .unwrap();
        }
        core.sign_out().await.unwrap();
        let cleanup = store.load().unwrap().unwrap();
        tunnel
            .fail_next_stops
            .store(usize::from(fail_cleanup), Ordering::SeqCst);
        tunnel.stop_release.notify_one();
        tunnel.start_release.notify_one();
        tunnel.metrics_release.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert_eq!(
            core.state().await.phase,
            if fail_cleanup {
                Phase::Error
            } else {
                Phase::SignedOut
            },
            "handshake={handshake}, cleanup failure={fail_cleanup}"
        );
        assert!(core.state().await.connection.is_none());
        assert_eq!(store.load().unwrap().unwrap(), cleanup);
        if !fail_cleanup {
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn user_stop_during_stray_pin_retains_the_confirmed_pin_without_reconnecting() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let current = core.start(options(), 1_700_000_000).await.unwrap();
    api.hold_pin.store(true, Ordering::SeqCst);
    let (pin, stop, _) = tokio::join!(
        biased;
        core.pin_stray(),
        async {
            api.pin_entered.notified().await;
            core.stop().await
        },
        async { api.pin_release.notify_one(); }
    );
    stop.unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(pin.unwrap().pinned);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .pinned_connection
            .unwrap()
            .lease_id,
        current.lease_id
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pin_and_unpin_move_the_configuration_between_separate_slots() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let started = core.start(options(), 1_700_000_000).await.unwrap();
    let pinned = core.pin_stray().await.unwrap();
    assert_eq!(pinned.lease_id, started.lease_id);
    assert!(pinned.pinned);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.saved_connection.is_none());
    assert_eq!(
        stored.pinned_connection.as_ref().unwrap().kind,
        StoredConnectionKind::Pinned
    );

    let unpinned = core
        .unpin_stray(&pinned.lease_id, 1_700_000_100)
        .await
        .unwrap();
    assert!(!unpinned.pinned);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pinned_connection.is_none());
    let warm = stored.saved_connection.unwrap();
    assert_eq!(warm.kind, StoredConnectionKind::DynamicWarm);
    assert_eq!(warm.valid_until_unix, Some(1_700_003_700));
    assert_eq!(api.pin_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.unpin_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_pin_keeps_the_active_tunnel_and_saved_configuration() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let started = core.start(options(), 1_700_000_000).await.unwrap();
    api.pin_fails.store(true, Ordering::SeqCst);

    assert!(core.pin_stray().await.is_err());

    assert_eq!(core.state().await.phase, Phase::Connected);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.saved_connection.unwrap().lease_id, started.lease_id);
    assert!(stored.pinned_connection.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn alternate_stray_does_not_overwrite_the_saved_pin() {
    let api = Arc::new(MockApi::new(0));
    let mut stored = auth();
    stored.pinned_connection = Some(StoredConnection {
        lease_id: "pinned-lease".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::Pinned,
        configuration: "PrivateKey = pinned-secret".to_string(),
        valid_until_unix: None,
    });
    *api.start_lease_override.lock().unwrap() = Some("alternate-lease".to_string());
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    let connection = core.start(options(), 1_700_000_000).await.unwrap();

    assert_eq!(connection.lease_id, "alternate-lease");
    let stored = store.load().unwrap().unwrap();
    assert_eq!(stored.pinned_connection.unwrap().lease_id, "pinned-lease");
    assert_eq!(stored.saved_connection.unwrap().lease_id, "alternate-lease");
}

#[tokio::test(flavor = "current_thread")]
async fn unbind_clears_dynamic_and_pinned_connections() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "alternate-lease".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "PrivateKey = alternate-secret".to_string(),
        valid_until_unix: Some(1_700_003_600),
    });
    stored.pinned_connection = Some(StoredConnection {
        lease_id: "pinned-lease".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::Pinned,
        configuration: "PrivateKey = pinned-secret".to_string(),
        valid_until_unix: None,
    });
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    core.complete_unbind().await.unwrap();

    let stored = store.load().unwrap().unwrap();
    assert!(stored.saved_connection.is_none());
    assert!(stored.pinned_connection.is_none());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(core.state().await.phase, Phase::NeedsPeerBinding);
}

#[test]
fn connection_intent_backoff_and_network_wakeup_are_bounded_and_coalesced() {
    assert_eq!(
        RetrySchedule::default().delays_seconds(),
        [0, 2, 5, 15, 30, 60, 300]
    );

    let mut coordinator = ConnectionIntentCoordinator::default();
    assert!(matches!(
        coordinator.start_or_resume(options(), 1_000).unwrap(),
        StartDisposition::Recovering { .. }
    ));
    let generation = coordinator.generation();
    assert!(coordinator.wake_for_network_change());
    assert!(!coordinator.wake_for_network_change());
    assert!(coordinator.take_network_wakeup());
    assert!(!coordinator.take_network_wakeup());

    let expected = [1_000, 1_002, 1_005, 1_015, 1_030, 1_060, 1_300, 1_300];
    for next_retry_at in expected {
        assert_eq!(
            coordinator.schedule_retry(generation, 1_000),
            Some(next_retry_at)
        );
    }
    assert!(coordinator.wake_for_network_change());
    assert!(coordinator.take_network_wakeup());
    assert_eq!(coordinator.schedule_retry(generation, 1_000), Some(1_002));
}

#[test]
fn connection_intent_has_one_attempt_and_late_success_is_compensated_after_cancel() {
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator.start_or_resume(options(), 1_000).unwrap();
    let old_generation = coordinator.generation();
    assert!(coordinator.begin_attempt(old_generation));
    assert!(!coordinator.begin_attempt(old_generation));
    assert!(coordinator.cancel_intent(old_generation));
    assert_eq!(
        coordinator.accept_result(old_generation),
        RecoveryDecision::DiscardAndCompensate
    );
    assert_eq!(
        coordinator.start_or_resume(options(), 1_001),
        Err(nelomai_client_core::ConnectionIntentError::AttemptStillActive)
    );
    assert!(coordinator.complete_compensation(old_generation));
    assert!(matches!(
        coordinator.start_or_resume(options(), 1_002).unwrap(),
        StartDisposition::Recovering { .. }
    ));
}

#[test]
fn connection_intent_explicit_retry_rearms_a_blocked_terminal_intent() {
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator.start_or_resume(options(), 1_000).unwrap();
    let blocked_generation = coordinator.generation();
    assert!(coordinator.begin_attempt(blocked_generation));
    assert!(coordinator.mark_terminal(blocked_generation, true));
    assert_eq!(
        coordinator.status(),
        nelomai_client_core::ConnectionIntentStatus::BlockedTerminal
    );

    let disposition = coordinator.start_or_resume(options(), 1_001).unwrap();
    let StartDisposition::Recovering {
        generation,
        next_retry_at_unix,
    } = disposition
    else {
        panic!("blocked intent must be rearmed")
    };
    assert_ne!(generation, blocked_generation);
    assert_eq!(next_retry_at_unix, None);
    assert_eq!(
        coordinator.status(),
        nelomai_client_core::ConnectionIntentStatus::Recovering
    );
    assert!(coordinator.begin_attempt(generation));
}

#[test]
fn pending_token_refresh_retries_the_same_connection_without_network_backoff() {
    let decision = classify_recovery("auth_refresh_pending", RecoveryPolicyContext::default());
    assert_eq!(decision, RecoveryDecision::RetryAfter(2));
    assert!(decision.preserves_operation());
}

#[test]
fn connection_intent_classifier_matches_the_shared_policy_fixture() {
    let raw = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/fixtures/valid/connection-intent-error-policy.json"),
    )
    .unwrap();
    let policy: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for case in policy["cases"].as_array().unwrap() {
        let code = case["code"].as_str().unwrap();
        let expected = case["decision"].as_str().unwrap();
        let decision = classify_recovery(code, RecoveryPolicyContext::default());
        assert_eq!(
            decision.policy_name(),
            expected,
            "wrong decision for {code}"
        );
        assert_eq!(
            decision.preserves_operation(),
            !matches!(expected, "retry_new_operation" | "terminal"),
            "wrong operation preservation for {code}"
        );
    }
    assert_eq!(
        classify_recovery("future_unknown_error", RecoveryPolicyContext::default()),
        RecoveryDecision::Terminal
    );
}

#[test]
fn connection_intent_bounded_retries_and_retry_after_do_not_loop() {
    assert_eq!(
        classify_recovery(
            "connection_release_pending",
            RecoveryPolicyContext::default()
        ),
        RecoveryDecision::RetrySameOperation
    );
    for (code, retry_after_seconds) in [
        ("operation_in_progress", 2),
        ("device_operation_busy", 30),
        ("connection_retryable", 2),
    ] {
        assert_eq!(
            classify_recovery(
                code,
                RecoveryPolicyContext {
                    retry_after_seconds: Some(retry_after_seconds),
                    ..RecoveryPolicyContext::default()
                }
            ),
            RecoveryDecision::RetryAfter(retry_after_seconds),
            "{code} must preserve the same operation and the panel retry window",
        );
    }
    assert_eq!(
        classify_recovery("service_unavailable", RecoveryPolicyContext::default()),
        RecoveryDecision::RetryOnce
    );
    assert_eq!(
        classify_recovery(
            "service_unavailable",
            RecoveryPolicyContext {
                service_recovery_attempted: true,
                ..RecoveryPolicyContext::default()
            }
        ),
        RecoveryDecision::Terminal
    );
    assert_eq!(
        classify_recovery(
            "amneziawg_profile_mismatch",
            RecoveryPolicyContext {
                profile_reissue_attempted: true,
                ..RecoveryPolicyContext::default()
            }
        ),
        RecoveryDecision::Terminal
    );
    assert_eq!(
        classify_recovery(
            "connection_stall_not_recyclable",
            RecoveryPolicyContext {
                stalled_reconcile_attempted: true,
                ..RecoveryPolicyContext::default()
            }
        ),
        RecoveryDecision::Terminal
    );
    assert_eq!(
        classify_recovery(
            "connection_stall_recycle_rate_limited",
            RecoveryPolicyContext {
                retry_after_seconds: Some(10_000),
                ..RecoveryPolicyContext::default()
            }
        ),
        RecoveryDecision::RetryAfter(900)
    );
    assert_eq!(
        classify_recovery(
            "connection_stall_recycle_rate_limited",
            RecoveryPolicyContext::default()
        ),
        RecoveryDecision::RetryAfter(300)
    );
}

#[test]
fn connection_intent_stall_plan_replaces_only_unpinned_dynamic_awg3() {
    assert_eq!(
        stall_recovery_plan(&options(), false, RecoveryTransport::AmneziaWg3),
        StallRecoveryPlan::ReplaceDynamic {
            failure_code: "tunnel_data_plane_stalled",
            allow_alternate: true,
        }
    );

    let mut personal = options();
    personal.layer = Layer::Tic;
    personal.tic_connection_mode = TicConnectionMode::Personal;
    personal.route_mode = RouteMode::ViaTak;
    assert_eq!(
        stall_recovery_plan(&personal, false, RecoveryTransport::AmneziaWg3),
        StallRecoveryPlan::PreservePeer
    );
    assert_eq!(
        stall_recovery_plan(&options(), true, RecoveryTransport::AmneziaWg3),
        StallRecoveryPlan::PreservePeer
    );
    assert_eq!(
        stall_recovery_plan(&options(), false, RecoveryTransport::Other),
        StallRecoveryPlan::PreservePeer
    );
}

#[test]
fn connection_intent_handle_stall_keeps_the_same_intent_generation() {
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator.start_or_resume(options(), 1_000).unwrap();
    let generation = coordinator.generation();
    assert!(coordinator.begin_attempt(generation));
    assert_eq!(
        coordinator.mark_connected(
            generation,
            connection("11111111-1111-4111-8111-111111111111"),
        ),
        RecoveryDecision::Accept
    );

    assert_eq!(
        coordinator
            .handle_stall(
                generation,
                StallTrigger {
                    options: options(),
                    pinned: false,
                    transport: RecoveryTransport::AmneziaWg3,
                }
            )
            .unwrap(),
        StallRecoveryPlan::ReplaceDynamic {
            failure_code: "tunnel_data_plane_stalled",
            allow_alternate: true,
        }
    );
    assert_eq!(coordinator.generation(), generation);
    assert_eq!(
        coordinator.status(),
        nelomai_client_core::ConnectionIntentStatus::Recovering
    );
}

#[test]
fn connection_intent_can_replace_a_quick_toggle_placeholder_during_its_first_attempt() {
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator.start_or_resume(options(), 1_000).unwrap();
    let generation = coordinator.generation();
    assert!(coordinator.begin_attempt(generation));
    let mut resolved = options();
    resolved.egress_mode = EgressMode::PreferIpv6;

    assert!(coordinator.replace_active_options(generation, resolved.clone()));
    assert_eq!(
        coordinator.mark_connected(generation, connection("resolved-lease")),
        RecoveryDecision::Accept
    );
    assert!(coordinator
        .handle_stall(
            generation,
            StallTrigger {
                options: resolved,
                pinned: false,
                transport: RecoveryTransport::AmneziaWg3,
            },
        )
        .is_ok());
}

#[test]
fn connection_intent_rejects_a_stale_stall_callback_for_a_new_generation() {
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator.start_or_resume(options(), 1_000).unwrap();
    let stale_generation = coordinator.generation();
    assert!(coordinator.cancel_intent(stale_generation));

    coordinator.start_or_resume(options(), 1_001).unwrap();
    let current_generation = coordinator.generation();
    let scheduled_retry = coordinator
        .schedule_retry(current_generation, 1_001)
        .unwrap();

    assert!(coordinator
        .handle_stall(
            stale_generation,
            StallTrigger {
                options: options(),
                pinned: false,
                transport: RecoveryTransport::AmneziaWg3,
            },
        )
        .is_err());
    assert_eq!(coordinator.generation(), current_generation);
    assert_eq!(
        coordinator.start_or_resume(options(), 1_002).unwrap(),
        StartDisposition::Recovering {
            generation: current_generation,
            next_retry_at_unix: Some(scheduled_retry),
        }
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_core_attempt_leaves_retries_to_the_coordinator() {
    let api = Arc::new(MockApi::new(1));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert!(matches!(
        core.connection_intent_attempt(options(), 1_700_000_000)
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    let request = api.start_requests.lock().unwrap()[0].clone();
    assert!(request.require_measured_selection);
    assert_eq!(request.recovery_contract_version, Some(1));
    assert_eq!(
        request.request_fingerprint.as_deref(),
        Some("b359819586b12285e3c8636ac51d823ade7f87a084f4097bf3f3735bae8c3c39")
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_busy_retry_reuses_the_durable_operation_id() {
    for code in ["operation_in_progress", "device_operation_busy"] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: code.to_string(),
                message: "Retry later".to_string(),
                retry_after_seconds: Some(2),
            });
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );

        assert!(core
            .connection_intent_attempt(options(), 1_700_000_000)
            .await
            .is_err());
        core.connection_intent_attempt(options(), 1_700_000_002)
            .await
            .unwrap();

        let operation_ids = api.operation_ids.lock().unwrap();
        assert_eq!(
            operation_ids.len(),
            2,
            "unexpected request count for {code}"
        );
        assert_eq!(
            operation_ids[0], operation_ids[1],
            "{code} must retry the exact server operation",
        );
    }
}

#[cfg(not(target_os = "android"))]
async fn start_waiting_for_authorization(cancel: bool) {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Unauthorized);
    let store = Arc::new(MemoryStore::new(auth()));
    let local = nelomai_client_core::CoreLocalStop::new(Arc::new(MemoryTunnel::default()));
    let owner = Arc::new(PendingRefreshAuth {
        inner: Arc::new(support::TestOwner::new(
            api.clone(),
            store.clone(),
            local.clone(),
        )),
        pending: tokio::sync::Mutex::new(None),
        refresh_available: AtomicBool::new(false),
    });
    let core = nelomai_client_core::ClientCore::new(
        api.clone(),
        Arc::new(support::LegacyRuntime::new(store.clone())),
        owner.clone(),
        local,
        Arc::new(MemoryLogger::default()),
    );

    let epoch = core.begin_start_attempt();
    assert!(matches!(
        core.connection_intent_attempt_with_cancellation_epoch(options(), 1_700_000_000, epoch)
            .await,
        Err(CoreError::AuthRefreshPending)
    ));
    core.finish_start_attempt();
    let start = store.load().unwrap().unwrap().pending_start.unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);

    if cancel {
        assert!(core.signal_start_cancellation());
    }
    owner.refresh_available.store(true, Ordering::SeqCst);
    let retry = core
        .connection_intent_attempt_with_cancellation_epoch(options(), 1_700_000_002, epoch)
        .await;
    if cancel {
        assert!(matches!(retry, Err(CoreError::StartCancelled)));
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        return;
    }
    retry.unwrap();
    let sent = api.start_requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(sent[1].operation_id, start.operation_id);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn connection_intent_reuses_the_pending_start_after_authorization_recovers() {
    start_waiting_for_authorization(false).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn connection_intent_stop_prevents_replaying_start_after_authorization_recovers() {
    start_waiting_for_authorization(true).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cleanup_retry_updates_probes_and_keeps_the_new_request_on_response_loss() {
    let api = Arc::new(MockApi::new(0));
    let waiting = CoreApiError::Rejected {
        code: "connection_retryable".into(),
        message: "pending cleanup".into(),
        retry_after_seconds: Some(2),
    };
    api.start_errors
        .lock()
        .unwrap()
        .extend([waiting, CoreApiError::Retryable]);
    let store = Arc::new(MemoryStore::new(auth()));
    let make_core = || {
        support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
    };
    let core = make_core();
    let first = ConnectOptions {
        probes: reserve_probe("wireguard-only"),
        ..options()
    };
    assert!(core
        .connection_intent_attempt(first, 1_700_000_000)
        .await
        .is_err());
    drop(core);
    let core = make_core();
    let measured = reserve_probe("new-amneziawg-candidate");
    let retry = ConnectOptions {
        probes: measured.clone(),
        ..options()
    };
    assert!(matches!(
        core.connection_intent_attempt(retry, 1_700_000_002).await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    drop(core);
    let core = make_core();
    let later = ConnectOptions {
        probes: reserve_probe("later-probe"),
        ..options()
    };
    core.connection_intent_attempt(later, 1_700_000_004)
        .await
        .unwrap();
    let passed = api.start_requests.lock().unwrap();
    assert_eq!(passed.len(), 3);
    assert_eq!(passed[1].operation_id, passed[0].operation_id);
    assert_eq!(passed[1].request_fingerprint, passed[0].request_fingerprint);
    assert_eq!(passed[1].probes, measured);
    assert_eq!(passed[2], passed[1]);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[cfg(not(target_os = "android"))]
async fn stop_cancels_a_start_waiting_for_probes_across_ipc_and_network_failures() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let make_core = || support::core(api.clone(), store.clone(), tunnel.clone(), logger.clone());
    let core = make_core();
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "cleanup pending".into(),
            retry_after_seconds: Some(2),
        });
    let start = ConnectOptions {
        probes: reserve_probe("first"),
        ..options()
    };
    assert!(core
        .connection_intent_attempt(start.clone(), 1_700_000_000)
        .await
        .is_err());
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);

    assert!(core.complete_pending_stop().await.is_err());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());

    tunnel.status_failures.store(1, Ordering::SeqCst);
    api.reconcile_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    assert!(core.stop_locally().await.is_err());
    assert!(core.has_pending_stop_cleanup().unwrap());
    let cancelled = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(cancelled.cancel_operation_id.is_some());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    drop(core);
    let core = make_core();

    *tunnel.status.lock().unwrap() = TunnelStatus::Running;
    assert!(core.retry_pending_stop_cleanup().await.is_err());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);

    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    assert!(matches!(
        core.retry_pending_stop_cleanup().await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        Some(cancelled.clone())
    );
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Cancelled));
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        request.operation_id == cancelled.operation_id && request.cancel_if_absent
    }));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stop_records_cancellation_before_the_first_start_reply_despite_ipc_failure() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let logger = Arc::new(MemoryLogger::default());
    let make_core = || support::core(api.clone(), store.clone(), tunnel.clone(), logger.clone());
    let core = make_core();
    api.hold_start.store(true, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "cleanup pending".into(),
            retry_after_seconds: Some(2),
        });
    let (start, stop) = tokio::join!(
        core.connection_intent_attempt(
            ConnectOptions {
                probes: reserve_probe("first"),
                ..options()
            },
            1_700_000_000
        ),
        async {
            api.start_seen.notified().await;
            assert!(core.signal_start_cancellation());
            tunnel.status_failures.store(2, Ordering::SeqCst);
            api.release_start.notify_one();
            core.stop_locally().await
        }
    );
    assert!(matches!(start, Err(CoreError::StartCancelled)));
    assert!(matches!(stop, Err(CoreError::Tunnel(_))));
    let cancelled = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(!cancelled.refresh_probes_on_retry);
    assert!(cancelled.cancel_operation_id.is_some());
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    drop(core);

    tunnel.status_failures.store(0, Ordering::SeqCst);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(cleanup_reconciliation(OperationState::Cancelled));
    let core = make_core();
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, cancelled.operation_id);
    assert_eq!(
        Some(requests[0].request_fingerprint.as_str()),
        cancelled.request_fingerprint.as_deref()
    );
    assert!(requests[0].cancel_if_absent);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stop_retires_an_unowned_failed_tunnel_while_start_waits_for_probes() {
    for retry_after_restart in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let logger = Arc::new(MemoryLogger::default());
        let make_core =
            || support::core(api.clone(), store.clone(), tunnel.clone(), logger.clone());
        let mut core = make_core();
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: "connection_retryable".into(),
                message: "cleanup pending".into(),
                retry_after_seconds: Some(2),
            });
        assert!(core
            .connection_intent_attempt(
                ConnectOptions {
                    probes: reserve_probe("first"),
                    ..options()
                },
                1_700_000_000
            )
            .await
            .is_err());
        *tunnel.status.lock().unwrap() = TunnelStatus::Failed;
        if retry_after_restart {
            tunnel.status_failures.store(1, Ordering::SeqCst);
            assert!(matches!(
                core.stop_locally().await,
                Err(CoreError::Tunnel(_))
            ));
            assert!(core.has_pending_stop_cleanup().unwrap());
            drop(core);
            core = make_core();
            tunnel.native_session_owned.store(true, Ordering::SeqCst);
            assert!(core.retry_pending_stop_cleanup().await.is_err());
            assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
            assert!(api.reconcile_requests.lock().unwrap().is_empty());
            tunnel.native_session_owned.store(false, Ordering::SeqCst);
        } else {
            assert!(matches!(
                core.stop_locally().await,
                Err(CoreError::SavedConnectionUnavailable)
            ));
            assert!(api.reconcile_requests.lock().unwrap().is_empty());
        }
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(cleanup_reconciliation(OperationState::Cancelled));
        assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
        assert_eq!(core.state().await.phase, Phase::Ready);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stop_cancels_a_redundant_start_waiting_for_probes() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    let pinned = cached_stray_connection("previous-pinned-lease", StoredConnectionKind::Pinned);
    let warm = cached_stray_connection("previous-warm-lease", StoredConnectionKind::DynamicWarm);
    {
        let mut stored = store.value.lock().unwrap();
        stored.pinned_connection = Some(pinned.clone());
        stored.saved_connection = Some(warm.clone());
    }
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "cleanup pending".into(),
            retry_after_seconds: Some(2),
        });
    let epoch = core.begin_start_attempt();
    assert!(core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            ConnectOptions {
                probes: reserve_probe("first"),
                ..options()
            },
            1_700_000_000,
            true,
            epoch,
        )
        .await
        .is_err());
    core.finish_start_attempt();
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
    let operation_id = store
        .value
        .lock()
        .unwrap()
        .pending_start
        .as_ref()
        .unwrap()
        .operation_id
        .clone();
    let mut cancelled = cleanup_reconciliation(OperationState::Cancelled);
    cancelled.invalidated_lease_ids = Some(Vec::new());
    api.reconcile_responses.lock().unwrap().push_back(cancelled);

    assert!(matches!(
        core.stop().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert!(!core.has_pending_stop_cleanup().unwrap());
    let stored = store.value.lock().unwrap();
    assert!(stored.pending_start.is_none());
    assert_eq!(stored.pinned_connection, Some(pinned));
    assert_eq!(stored.saved_connection, Some(warm));
    assert!(tunnel.commands.lock().unwrap().is_empty());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, operation_id);
    assert!(requests[0].cancel_if_absent);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn legacy_start_retries_structured_busy_with_the_same_operation_id() {
    for code in ["operation_in_progress", "device_operation_busy"] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: code.to_string(),
                message: "Retry later".to_string(),
                retry_after_seconds: Some(2),
            });
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(vec![0]));

        core.start(options(), 1_700_000_000).await.unwrap();

        let operation_ids = api.operation_ids.lock().unwrap();
        assert_eq!(
            operation_ids.len(),
            2,
            "unexpected request count for {code}"
        );
        assert_eq!(
            operation_ids[0], operation_ids[1],
            "legacy {code} retry must keep the original operation",
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn cancellation_polls_server_owned_unknown_start_until_authoritative_terminal() {
    for nonterminal in [
        OperationState::Pending,
        OperationState::Applying,
        OperationState::Compensating,
    ] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Retryable);
        api.reconcile_responses.lock().unwrap().extend([
            OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "reconcile-pending".to_string(),
                state: nonterminal,
                cancel_requested: true,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: Some("server-owned-lease".to_string()),
                lease_status: Some(LeaseStatus::Issued),
                retry_count: 1,
                next_attempt_at: None,
            },
            OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "reconcile-terminal".to_string(),
                state: OperationState::Terminal,
                cancel_requested: false,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: Some("server-owned-lease".to_string()),
                lease_status: Some(LeaseStatus::Failed),
                retry_count: 2,
                next_attempt_at: None,
            },
        ]);
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );

        assert!(core
            .connection_intent_attempt(options(), 1_700_000_000)
            .await
            .is_err());
        let mut pending = store.load().unwrap().unwrap().pending_start.unwrap();
        assert!(core.signal_start_cancellation());

        let error = core.stop().await.unwrap_err();
        assert!(matches!(
            error,
            CoreError::Api(CoreApiError::Rejected {
                ref code,
                retry_after_seconds: Some(2),
                ..
            }) if code == "operation_in_progress"
        ));
        assert_eq!(core.state().await.phase, Phase::Stopping);
        let recorded = store.load().unwrap().unwrap().pending_start.unwrap();
        assert!(recorded.cancel_operation_id.is_some());
        pending.cancel_operation_id = recorded.cancel_operation_id.clone();
        assert_eq!(recorded, pending, "state={nonterminal:?}");
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);

        assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(store.load().unwrap().unwrap().pending_start.is_none());

        core.connection_intent_attempt(options(), 1_700_000_002)
            .await
            .unwrap();
        let operation_ids = api.operation_ids.lock().unwrap();
        assert_eq!(operation_ids.len(), 2);
        assert_ne!(operation_ids[0], operation_ids[1]);
        let reconciliations = api.reconcile_requests.lock().unwrap();
        assert_eq!(reconciliations.len(), 2);
        assert!(reconciliations.iter().all(|request| {
            request.operation_id == pending.operation_id
                && request.contract_version == 1
                && request.request_fingerprint == pending.request_fingerprint.clone().unwrap()
                && request.cancel_if_absent
        }));
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn cancellation_not_found_tombstone_clears_pending_without_replaying_start() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "reconcile-cancelled-absence".to_string(),
            state: OperationState::NotFound,
            cancel_requested: true,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: None,
            lease_status: None,
            retry_count: 0,
            next_attempt_at: None,
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );

    assert!(core
        .connection_intent_attempt(options(), 1_700_000_000)
        .await
        .is_err());
    let pending = store.load().unwrap().unwrap().pending_start.unwrap();
    let first_request = api.start_requests.lock().unwrap()[0].clone();
    assert!(core.signal_start_cancellation());

    assert!(matches!(
        core.stop().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));

    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(
        api.start_requests.lock().unwrap().as_slice(),
        &[first_request]
    );
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    let reconciliations = api.reconcile_requests.lock().unwrap();
    assert_eq!(reconciliations.len(), 1);
    assert_eq!(reconciliations[0].operation_id, pending.operation_id);
    assert_eq!(reconciliations[0].contract_version, 1);
    assert_eq!(
        reconciliations[0].request_fingerprint,
        pending.request_fingerprint.unwrap()
    );
    assert!(reconciliations[0].cancel_if_absent);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn retry_reconcile_polls_nonterminal_server_owned_operations_without_replay() {
    for state in [
        OperationState::Pending,
        OperationState::Applying,
        OperationState::Compensating,
    ] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Retryable);
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "reconcile-request".to_string(),
                state,
                cancel_requested: false,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: Some("server-owned-lease".to_string()),
                lease_status: Some(LeaseStatus::Issued),
                retry_count: 3,
                next_attempt_at: None,
            });
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        assert!(core
            .connection_intent_attempt(options(), 1_700_000_000)
            .await
            .is_err());
        let durable = store.load().unwrap().unwrap().pending_start.unwrap();

        let error = core
            .reconcile_pending_operation_for_retry()
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            CoreError::Api(CoreApiError::Rejected {
                ref code,
                retry_after_seconds: Some(15),
                ..
            }) if code == "operation_in_progress"
        ));
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1, "state={state:?}");
        assert_eq!(
            store.load().unwrap().unwrap().pending_start,
            Some(durable.clone()),
            "state={state:?}"
        );
        let reconciliations = api.reconcile_requests.lock().unwrap();
        assert_eq!(reconciliations.len(), 1, "state={state:?}");
        assert_eq!(reconciliations[0].operation_id, durable.operation_id);
        assert_eq!(reconciliations[0].contract_version, 1);
        assert_eq!(
            reconciliations[0].request_fingerprint,
            durable.request_fingerprint.unwrap()
        );
        assert!(!reconciliations[0].cancel_if_absent);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn retry_reconcile_exact_replays_not_found_and_applied_active_and_replaces_only_authoritative_terminal(
) {
    for (state, lease_status, must_replay_exactly) in [
        (OperationState::NotFound, None, true),
        (OperationState::Applied, Some(LeaseStatus::Issued), true),
        (OperationState::Applied, Some(LeaseStatus::Released), false),
        (OperationState::Terminal, Some(LeaseStatus::Failed), false),
        (OperationState::Cancelled, None, false),
    ] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Retryable);
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "reconcile-request".to_string(),
                state,
                cancel_requested: false,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: lease_status.map(|_| "reconciled-lease".to_string()),
                lease_status,
                retry_count: 0,
                next_attempt_at: None,
            });
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        assert!(core
            .connection_intent_attempt(options(), 1_700_000_000)
            .await
            .is_err());
        let first_request = api.start_requests.lock().unwrap()[0].clone();
        let durable = store.load().unwrap().unwrap().pending_start.unwrap();

        core.reconcile_pending_operation_for_retry().await.unwrap();
        if must_replay_exactly {
            assert_eq!(
                store.load().unwrap().unwrap().pending_start,
                Some(durable),
                "state={state:?} must retain the exact durable request"
            );
        } else {
            assert!(
                store.load().unwrap().unwrap().pending_start.is_none(),
                "state={state:?} status={lease_status:?} is authoritative"
            );
        }
        core.connection_intent_attempt(options(), 1_700_000_001)
            .await
            .unwrap();

        let requests = api.start_requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "state={state:?} status={lease_status:?}");
        if must_replay_exactly {
            assert_eq!(requests[1], first_request, "state={state:?}");
        } else {
            assert_ne!(
                requests[1].operation_id, first_request.operation_id,
                "state={state:?} status={lease_status:?}"
            );
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn retry_reconcile_does_not_clear_a_lease_without_authoritative_terminal_status() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "reconcile-request".to_string(),
            state: OperationState::Terminal,
            cancel_requested: false,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: Some("unconfirmed-lease".to_string()),
            lease_status: None,
            retry_count: 0,
            next_attempt_at: None,
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(core
        .connection_intent_attempt(options(), 1_700_000_000)
        .await
        .is_err());
    let pending = store.load().unwrap().unwrap().pending_start.unwrap();

    let error = core
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Api(CoreApiError::Rejected { ref code, .. })
            if code == "invalid_client_api_response"
    ));
    assert_eq!(store.load().unwrap().unwrap().pending_start, Some(pending));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn ordinary_stop_cannot_mutate_runtime_transition_snapshot() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    assert!(core
        .connection_intent_attempt(options(), 1_700_000_000)
        .await
        .is_err());
    let mut frozen = store.load().unwrap().unwrap();
    assert!(frozen
        .pending_start
        .as_ref()
        .unwrap()
        .cancel_operation_id
        .is_none());
    core.runtime_writer_gates()
        .set_transition_stop_pending(true);
    for attempted in [false, true] {
        frozen
            .pending_start
            .as_mut()
            .unwrap()
            .native_start_attempted = Some(attempted);
        store.save(&frozen).unwrap();
        assert!(matches!(
            core.stop().await,
            Err(CoreError::Tunnel(ref code)) if code == "runtime_transition_stop_pending"
        ));
        assert!(matches!(
            core.stop_locally().await,
            Err(CoreError::Tunnel(ref code)) if code == "runtime_transition_stop_pending"
        ));
        assert_eq!(store.load().unwrap().unwrap(), frozen);
    }
    core.runtime_writer_gates()
        .set_transition_stop_pending(false);
    assert!(!matches!(
        core.stop_locally().await,
        Err(CoreError::Tunnel(ref code)) if code == "runtime_transition_stop_pending"
    ));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn cancellation_stops_an_already_applied_unknown_recovery_lease() {
    let api = Arc::new(MockApi::new(0));
    api.stop_failures.store(1, Ordering::SeqCst);
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    api.reconcile_responses.lock().unwrap().extend([
        OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "reconcile-request-1".to_string(),
            state: OperationState::Applied,
            cancel_requested: true,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: Some("late-lease".to_string()),
            lease_status: Some(LeaseStatus::Issued),
            retry_count: 0,
            next_attempt_at: None,
        },
        OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "reconcile-request-2".to_string(),
            state: OperationState::Applied,
            cancel_requested: true,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: Some("late-lease".to_string()),
            lease_status: Some(LeaseStatus::Issued),
            retry_count: 0,
            next_attempt_at: None,
        },
    ]);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    assert!(core
        .connection_intent_attempt(options(), 1_700_000_000)
        .await
        .is_err());

    assert!(core.signal_start_cancellation());
    assert!(matches!(
        core.stop().await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert_eq!(core.state().await.phase, Phase::Stopping);
    let pending_after_failed_stop = store.load().unwrap().unwrap().pending_start.unwrap();
    assert!(pending_after_failed_stop.cancel_operation_id.is_some());

    *api.stop_error.lock().unwrap() = None;
    let stopped = core.stop().await.unwrap();

    assert_eq!(stopped.lease_id, "late-lease");
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 2);
    {
        let stop_operation_ids = api.stop_operation_ids.lock().unwrap();
        assert_eq!(stop_operation_ids.len(), 2);
        assert_eq!(stop_operation_ids[0], stop_operation_ids[1]);
    }
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::Ready);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelling_a_legacy_retry_after_interrupts_the_wait_then_cleans_up_the_unknown_start() {
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "device_operation_busy".to_string(),
            message: "Retry later".to_string(),
            retry_after_seconds: Some(900),
        });
    let store = Arc::new(MemoryStore::new(auth()));
    let core = Arc::new(
        support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(vec![0])),
    );
    let mut start_options = options();
    start_options.allow_alternate = true;
    start_options.probes = vec![ProbeResult {
        candidate_id: "candidate-1".to_string(),
        latency_ms: Some(12.5),
        failure_code: None,
        measured_at: "2026-08-30T10:00:00Z".to_string(),
    }];
    let start = {
        let core = core.clone();
        tokio::spawn(async move { core.start(start_options, 1_700_000_000).await })
    };
    tokio::task::yield_now().await;
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);

    assert!(core.signal_start_cancellation());
    let error = start.await.unwrap().unwrap_err();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert!(store.load().unwrap().unwrap().pending_start.is_some());

    let stopped = core.stop().await.unwrap();

    assert_eq!(stopped.lease_id, api.operation_ids.lock().unwrap()[0]);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests[0], requests[1]);
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_pending_clears_after_probe_validation_proves_no_operation_exists() {
    for (code, probes) in [
        ("probe_results_required", Vec::new()),
        (
            "stale_probe_result",
            vec![ProbeResult {
                candidate_id: "expired-candidate".to_string(),
                latency_ms: Some(12.5),
                failure_code: None,
                measured_at: "2026-08-30T10:00:00Z".to_string(),
            }],
        ),
        (
            "candidate_expired",
            vec![ProbeResult {
                candidate_id: "expired-candidate".to_string(),
                latency_ms: Some(12.5),
                failure_code: None,
                measured_at: "2026-08-30T10:00:00Z".to_string(),
            }],
        ),
    ] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: code.to_string(),
                message: "Probe validation failed".to_string(),
                retry_after_seconds: None,
            });
        let mut stored_auth = auth();
        stored_auth.pending_start = Some(StoredPendingStart {
            operation_id: "22222222-2222-4222-8222-222222222222".to_string(),
            issued_lease_id: None,
            native_start_attempted: None,
            refresh_probes_on_retry: false,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            allow_alternate: false,
            probes,
            recovery_contract_version: None,
            redundancy_contract_version: None,
            reserve_enabled: None,
            request_fingerprint: None,
            cancel_operation_id: None,
        });
        let store = Arc::new(MemoryStore::new(stored_auth));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );

        assert!(matches!(
            core.stop().await,
            Err(CoreError::SavedConnectionUnavailable)
        ));

        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1, "code={code}");
        assert!(
            store.load().unwrap().unwrap().pending_start.is_none(),
            "code={code}"
        );
        assert_eq!(core.state().await.phase, Phase::Ready, "code={code}");
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_panel_start_compensates_the_late_lease_before_local_start() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    while api.start_calls.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(core.signal_start_cancellation());
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());

    let next_start = {
        let core = core.clone();
        tokio::spawn(async move { core.start(options(), 1_700_000_001).await })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    next_start.await.unwrap().unwrap();

    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_while_local_start_is_in_flight_stops_local_before_panel_compensation() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    while tunnel.starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(core.signal_start_cancellation());
    tunnel.block_start.store(false, Ordering::SeqCst);
    tunnel.start_release.notify_one();
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());

    core.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancellation_while_handshake_is_in_flight_stops_local_before_panel_compensation() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    tunnel.block_metrics.store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    for _ in 0..10 {
        if tunnel.blocked_metrics_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::advance(Duration::from_millis(20)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.blocked_metrics_calls.load(Ordering::SeqCst), 1);

    assert!(core.signal_start_cancellation());
    for _ in 0..32 {
        if api.stop_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    #[cfg(target_os = "android")]
    {
        let attempts = tunnel.start_operations.lock().unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(*tunnel.rejected_start_operations.lock().unwrap(), *attempts);
    }
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancellation_while_post_rebind_handshake_is_in_flight_compensates_promptly() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    tunnel
        .block_metrics_after_rebind
        .store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    for _ in 0..40 {
        if tunnel.blocked_metrics_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.blocked_metrics_calls.load(Ordering::SeqCst), 1);

    assert!(core.signal_start_cancellation());
    for _ in 0..32 {
        if api.stop_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancellation_while_udp_rebind_is_in_flight_compensates_promptly() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.operation_events.lock().unwrap() = Some(events.clone());
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.block_rebind.store(true, Ordering::SeqCst);
    *tunnel.operation_events.lock().unwrap() = Some(events.clone());
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    for _ in 0..40 {
        if tunnel.blocked_rebinds.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.blocked_rebinds.load(Ordering::SeqCst), 1);
    #[cfg(target_os = "macos")]
    let guard = tunnel
        .rebind_guard
        .lock()
        .unwrap()
        .take()
        .expect("the AWG3 handshake retry must send a native dispatch guard");
    #[cfg(target_os = "macos")]
    assert!(guard.is_current());

    assert!(core.signal_start_cancellation());
    #[cfg(target_os = "macos")]
    assert!(
        !guard.is_current(),
        "Stop must revoke pending native dispatch"
    );
    for _ in 0..32 {
        if api.stop_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        &["local_stop", "panel_stop"]
    );
    assert_eq!(api.stop_operation_ids.lock().unwrap().len(), 1);
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_post_local_start_replays_lost_compensation_id_after_reconstruction() {
    let api = Arc::new(MockApi::new(0));
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
    api.applied_stop_replays_as_released
        .store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    let core = Arc::new(
        support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new())),
    );
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    while tunnel.starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(core.signal_start_cancellation());
    tunnel.block_start.store(false, Ordering::SeqCst);
    tunnel.start_release.notify_one();
    assert!(matches!(
        attempt.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    core.finish_start_attempt();

    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("lost response must preserve the durable compensation identity");
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone()]
    );

    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    reconstructed.start(options(), 1_700_000_001).await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(reconstructed.state().await.phase, Phase::Connected);
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_start_defers_panel_compensation_until_local_cleanup_retry_succeeds() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    tunnel.fail_next_stops.store(1, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    while tunnel.starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(core.signal_start_cancellation());
    tunnel.block_start.store(false, Ordering::SeqCst);
    tunnel.start_release.notify_one();
    let error = attempt.await.unwrap().unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "test_stop_failed"
    ));
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("local cleanup failure must retain the durable compensation identity");

    core.stop().await.unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn desktop_coordinator_does_not_double_compensate_an_internally_cancelled_start() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_start.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator
        .start_or_resume(options(), 1_700_000_000)
        .unwrap();
    let generation = coordinator.generation();
    assert!(coordinator.begin_attempt(generation));
    let cancel_epoch = core.start_cancellation_epoch();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                false,
                cancel_epoch,
                &|| true,
            )
            .await
        })
    };
    while tunnel.starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(coordinator.cancel_intent(generation));
    assert!(core.signal_start_cancellation());
    tunnel.block_start.store(false, Ordering::SeqCst);
    tunnel.start_release.notify_one();
    let result = attempt.await.unwrap();
    assert!(matches!(result, Err(CoreError::StartCancelled)));

    match result {
        Err(CoreError::StartCancelled) => {
            assert!(coordinator.complete_compensation(generation));
        }
        Ok(attempt) => {
            assert_eq!(
                coordinator.mark_connected(generation, attempt.connection),
                RecoveryDecision::DiscardAndCompensate
            );
            core.compensate_stale_connection_intent_result(&mut attempt.compensation.unwrap())
                .await
                .unwrap();
            assert!(coordinator.complete_compensation(generation));
        }
        Err(error) => panic!("unexpected start result: {error}"),
    }

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cancelled_panel_start_replays_lost_compensation_with_the_same_id_after_reconstruction() {
    let api = Arc::new(MockApi::new(0));
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
    api.applied_stop_replays_as_released
        .store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = Arc::new(
        support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new())),
    );
    let cancel_epoch = core.begin_start_attempt();
    let attempt = {
        let core = core.clone();
        tokio::spawn(async move {
            core.start_with_cancellation_epoch(options(), 1_700_000_000, cancel_epoch)
                .await
        })
    };
    while api.start_calls.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    assert!(core.signal_start_cancellation());
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    assert!(matches!(
        attempt.await.unwrap(),
        Err(CoreError::StartCancelled)
    ));
    core.finish_start_attempt();

    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("lost stop response must retain the pre-dispatch compensation identity");
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone()]
    );
    assert_eq!(api.stop_failure_codes.lock().unwrap().as_slice(), &[None]);
    assert_eq!(api.bootstrap_connection.lock().unwrap().as_ref(), None);

    let reconstructed = Arc::new(
        support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new())),
    );
    let bootstrap = reconstructed.bootstrap(1_700_000_001).await.unwrap();
    assert!(bootstrap.connection.is_none());
    let reconciliation = {
        let reconstructed = reconstructed.clone();
        tokio::spawn(async move { reconstructed.reconcile_pending_operation_for_retry().await })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    reconciliation.await.unwrap().unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        &[pending.operation_id.clone(), pending.operation_id]
    );
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.pending_start.is_none());

    let next_start = {
        let reconstructed = reconstructed.clone();
        tokio::spawn(async move { reconstructed.start(options(), 1_700_000_002).await })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    next_start.await.unwrap().unwrap();

    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn secret_store_failure_during_stop_never_blocks_the_local_tunnel_stop() {
    for locally in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(ToggleLoadStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api,
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        store.fail_load.store(true, Ordering::SeqCst);

        #[cfg(not(target_os = "android"))]
        let error = if locally {
            core.stop_locally().await
        } else {
            core.stop().await
        }
        .unwrap_err();
        #[cfg(target_os = "android")]
        let error = core.stop().await.unwrap_err();

        assert!(matches!(error, CoreError::Storage));
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(*tunnel.status.lock().unwrap(), TunnelStatus::Stopped);
    }
}

#[tokio::test]
async fn connection_intent_metrics_context_survives_a_failed_local_recovery() {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    tunnel.fail_next_starts.store(2, Ordering::SeqCst);

    assert!(core
        .recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .is_err());
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert_eq!(
        core.connection_metrics_context()
            .await
            .map(|context| context.session_id),
        Some(connection.lease_id)
    );
    core.stop().await.unwrap();
    assert!(core.connection_metrics_context().await.is_none());
}

#[tokio::test]
async fn connection_intent_missing_local_configuration_does_not_arm_recovery_metrics() {
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let mut stored = store.load().unwrap().unwrap();
    stored.saved_connection = None;
    stored.pinned_connection = None;
    store.save(&stored).unwrap();

    assert_eq!(
        core.recover_stalled_data_plane(
            &connection.lease_id,
            StalledDataPlaneRecovery::RestartLocalTunnel,
        )
        .await
        .unwrap(),
        StalledDataPlaneRecoveryOutcome::Skipped
    );
    assert!(core.active_recovery_options().await.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_cancel_during_api_local_start_and_handshake_compensates_late_success() {
    for stage in ["api", "local_start", "handshake"] {
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        match stage {
            "local_start" => tunnel.start_delay_millis.store(100, Ordering::SeqCst),
            "handshake" => {
                api.awg3_start.store(true, Ordering::SeqCst);
                tunnel.metrics_supported.store(true, Ordering::SeqCst);
                tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
                tunnel.metrics_delay_millis.store(100, Ordering::SeqCst);
            }
            _ => {}
        }
        let store = Arc::new(MemoryStore::new(auth()));
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        let mut coordinator = ConnectionIntentCoordinator::default();
        coordinator
            .start_or_resume(options(), 1_700_000_000)
            .unwrap();
        let generation = coordinator.generation();
        assert!(coordinator.begin_attempt(generation));

        let attempt_core = core.clone();
        let epoch = core.start_cancellation_epoch();
        let attempt = tokio::spawn(async move {
            attempt_core
                .desktop_connection_intent_attempt_guarded_with_compensation(
                    options(),
                    1_700_000_000,
                    false,
                    epoch,
                    &|| true,
                )
                .await
        });
        loop {
            let reached_stage = match stage {
                "api" => api.start_calls.load(Ordering::SeqCst) > 0,
                "local_start" => tunnel.starts.load(Ordering::SeqCst) > 0,
                "handshake" => tunnel.metrics_calls.load(Ordering::SeqCst) > 0,
                _ => unreachable!(),
            };
            if reached_stage {
                break;
            }
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
        }
        assert!(coordinator.cancel_intent(generation));
        let late_attempt = attempt.await.unwrap().unwrap();
        assert_eq!(
            coordinator.accept_result(generation),
            RecoveryDecision::DiscardAndCompensate,
            "stage={stage} lease={}",
            late_attempt.connection.lease_id,
        );
        core.compensate_stale_connection_intent_result(&mut late_attempt.compensation.unwrap())
            .await
            .unwrap();
        assert!(coordinator.complete_compensation(generation));
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert_eq!(
            core.state().await.connection.unwrap().status,
            LeaseStatus::Warm
        );
        assert_ne!(*tunnel.status.lock().unwrap(), TunnelStatus::Running);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(api.stop_failure_codes.lock().unwrap().as_slice(), &[None]);
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_compensation_stop
            .is_none());
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cancelled_desktop_start_uses_exact_stop_after_the_panel_issues_a_lease() {
    for (lose_receipt, accepts_cleanup, invalidates_warm) in [
        (false, true, false),
        (true, true, true),
        (false, false, true),
    ] {
        let (core, api, store, tunnel) = desktop_pair_fixture();
        let core = core.with_retry_policy(RetryPolicy::new(Vec::new()));
        api.async_stop_start.store(true, Ordering::SeqCst);
        api.accept_async_stop
            .store(accepts_cleanup, Ordering::SeqCst);
        api.hold_start.store(true, Ordering::SeqCst);
        let lease_id = "20000000-0000-4000-8000-000000000002";
        let unrelated =
            cached_stray_connection("unrelated-lease", StoredConnectionKind::DynamicWarm);
        if invalidates_warm {
            *api.invalidated_start_lease_ids.lock().unwrap() =
                Some(vec!["released-warm-lease".into()]);
        }
        {
            let mut state = store.value.lock().unwrap();
            if invalidates_warm {
                state.pinned_connection = Some(cached_stray_connection(
                    "unrelated-pinned-lease",
                    StoredConnectionKind::Pinned,
                ));
                state.saved_connection = Some(cached_stray_connection(
                    "released-warm-lease",
                    StoredConnectionKind::DynamicWarm,
                ));
            } else {
                state.pinned_connection = Some(cached_stray_connection(
                    lease_id,
                    StoredConnectionKind::Pinned,
                ));
                state.saved_connection = Some(unrelated.clone());
            }
        }
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(cleanup_reconciliation(OperationState::Compensating));
        if lose_receipt {
            api.redundant_stop_responses
                .lock()
                .unwrap()
                .push_back(Err(CoreApiError::Retryable));
        }
        let epoch = core.begin_start_attempt();
        let (result, ()) = tokio::join!(
            core.desktop_connection_intent_attempt_with_cancellation_epoch(
                options(),
                1_700_000_000,
                true,
                epoch,
            ),
            async {
                api.start_seen.notified().await;
                assert!(core.signal_start_cancellation());
                api.release_start.notify_one();
            }
        );
        core.finish_start_attempt();
        assert!(
            matches!(result, Err(CoreError::StartCancelled)),
            "{result:?}"
        );
        assert!(tunnel.commands.lock().unwrap().is_empty());
        assert!(api.reconcile_requests.lock().unwrap().is_empty());
        let request = api.redundant_stop_requests.lock().unwrap()[0].clone();
        assert_eq!(request.session_id, "20000000-0000-4000-8000-000000000001");
        assert_eq!(request.lease_id, lease_id);
        assert!(request.background_cleanup);
        assert!(!request.retain_active_peer);
        if invalidates_warm {
            let stored = store.value.lock().unwrap();
            assert!(stored.saved_connection.is_none());
            assert_eq!(
                stored.pinned_connection.as_ref().unwrap().lease_id,
                "unrelated-pinned-lease"
            );
        } else {
            assert!(store.value.lock().unwrap().pinned_connection.is_none());
        }
        if lose_receipt {
            assert!(core.has_pending_stop_cleanup().unwrap());
            assert_eq!(core.state().await.phase, Phase::Stopping);
            core.retry_pending_stop_cleanup().await.unwrap().unwrap();
            assert_eq!(
                *api.redundant_stop_requests.lock().unwrap(),
                [request.clone(), request]
            );
        }
        assert_eq!(core.state().await.phase, Phase::Ready);
        let stored = store.value.lock().unwrap();
        assert!(stored.pending_start.is_none());
        assert!(stored.pending_compensation_stop.is_none());
        assert_eq!(
            stored.saved_connection,
            (!invalidates_warm).then_some(unrelated)
        );
        assert_eq!(
            stored
                .pinned_connection
                .as_ref()
                .map(|lease| lease.lease_id.as_str()),
            invalidates_warm.then_some("unrelated-pinned-lease")
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cancelled_desktop_start_with_legacy_panel_stop_retires_the_previous_warm_peer() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    *api.invalidated_start_lease_ids.lock().unwrap() = None;
    let core = core.with_retry_policy(RetryPolicy::new(Vec::new()));
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let mut pinned =
        cached_stray_connection("unrelated-pinned-lease", StoredConnectionKind::Pinned);
    pinned.valid_until_unix = None;
    {
        let mut state = store.value.lock().unwrap();
        state.saved_connection = Some(cached_stray_connection(
            "released-warm-lease",
            StoredConnectionKind::DynamicWarm,
        ));
        state.pinned_connection = Some(pinned.clone());
    }
    let epoch = core.begin_start_attempt();
    let (result, ()) = tokio::join!(
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        ),
        async {
            api.start_seen.notified().await;
            assert!(core.signal_start_cancellation());
            api.release_start.notify_one();
        },
    );
    core.finish_start_attempt();
    assert!(
        matches!(result, Err(CoreError::StartCancelled)),
        "{result:?}"
    );
    assert!(tunnel.commands.lock().unwrap().is_empty());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    {
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].session_id,
            "20000000-0000-4000-8000-000000000001"
        );
        assert_eq!(requests[0].lease_id, "20000000-0000-4000-8000-000000000002");
    }
    assert_eq!(core.state().await.phase, Phase::Ready);

    let stored = store.value.lock().unwrap().clone();
    assert!(stored.pending_start.is_none());
    assert!(stored.pending_compensation_stop.is_none());
    assert_eq!(stored.pinned_connection, Some(pinned));
    let local = nelomai_client_core::CoreLocalStop::new(Arc::new(MemoryTunnel::default()));
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let offline = nelomai_client_core::ClientCore::new(
        api,
        store,
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    assert_eq!(
        offline
            .start_saved_stray_offline(1_700_000_001)
            .await
            .unwrap(),
        "unrelated-pinned-lease"
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cancelled_desktop_start_survives_an_unavailable_native_service() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.hold_start.store(true, Ordering::SeqCst);
    let issued_lease_id = "20000000-0000-4000-8000-000000000002";
    let unrelated = cached_stray_connection("previous-lease", StoredConnectionKind::DynamicWarm);
    {
        let mut stored = store.value.lock().unwrap();
        stored.saved_connection = Some(unrelated.clone());
        stored.pinned_connection = Some(cached_stray_connection(
            issued_lease_id,
            StoredConnectionKind::Pinned,
        ));
    }
    let epoch = core.begin_start_attempt();
    let (result, ()) = tokio::join!(
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        ),
        async {
            api.start_seen.notified().await;
            assert!(core.signal_start_cancellation());
            tunnel.legacy.status_failures.store(1, Ordering::SeqCst);
            api.release_start.notify_one();
        }
    );
    core.finish_start_attempt();
    assert!(matches!(result, Err(CoreError::Tunnel(_))), "{result:?}");
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    let pending = store.value.lock().unwrap().pending_start.clone().unwrap();
    assert!(pending.cancel_operation_id.is_some());
    assert_eq!(pending.native_start_attempted, Some(false));
    assert_eq!(pending.issued_lease_id.as_deref(), Some(issued_lease_id));

    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let restarted = PairCore::new(
        api.clone(),
        store.clone(),
        Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        )),
        local,
        Arc::new(MemoryLogger::default()),
    );
    *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Running;
    assert!(restarted.retry_pending_stop_cleanup().await.is_err());
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert!(restarted.has_pending_stop_cleanup().unwrap());
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);

    *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Failed;
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            invalidated_lease_ids: Some(vec![issued_lease_id.into()]),
            ..cleanup_reconciliation(OperationState::Cancelled)
        });
    assert!(restarted
        .retry_pending_stop_cleanup()
        .await
        .unwrap()
        .is_none());
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(tunnel.commands.lock().unwrap().is_empty());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].cancel_if_absent);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    let stored = store.value.lock().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.pinned_connection.is_none());
    assert_eq!(stored.saved_connection, Some(unrelated));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn pair_stop_at_readiness_deadline_does_not_dispatch_another_status() {
    let (core, _, _, tunnel) = desktop_pair_fixture();
    tunnel.hold_primary_start.store(true, Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    let start = core.desktop_connection_intent_attempt_with_cancellation_epoch(
        options(),
        1_700_000_000,
        true,
        epoch,
    );
    tokio::pin!(start);
    // Poll up to the readiness sleep, then make the wake and timer ready
    // together before giving the Start future control again.
    tokio::select! {
        result = &mut start => panic!("unexpected early result {result:?}"),
        _ = tunnel.primary_start_entered.notified() => {}
    }
    tunnel.release_primary_start.notify_one();
    tokio::select! {
        biased;
        result = &mut start => panic!("unexpected early result {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    tokio::time::advance(std::time::Duration::from_millis(101)).await;
    let (_, _waiting) = core.begin_foreground_stop();
    assert!(matches!(start.await, Err(CoreError::StartCancelled)));
    core.finish_start_attempt();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    let commands = tunnel.commands.lock().unwrap();
    assert!(!commands.iter().any(|c| c == "status"), "{commands:?}");
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn foreground_stop_hands_cancelled_pair_to_worker_after_native_close_only() {
    for (waiting, interrupted) in [(false, false), (true, false), (true, true)] {
        let (core, api, store, tunnel) = desktop_pair_fixture();
        api.async_stop_start.store(true, Ordering::SeqCst);
        api.accept_async_stop.store(true, Ordering::SeqCst);
        tunnel.hold_primary_start.store(true, Ordering::SeqCst);
        let epoch = core.begin_start_attempt();
        let (result, mut waiter) = tokio::join!(
            core.desktop_connection_intent_attempt_with_cancellation_epoch(
                options(),
                1_700_000_000,
                true,
                epoch,
            ),
            async {
                tunnel.primary_start_entered.notified().await;
                let waiter = if waiting {
                    let (cancelled, guard) = core.begin_foreground_stop();
                    assert!(cancelled);
                    Some(guard)
                } else {
                    assert!(core.signal_start_cancellation());
                    None
                };
                // Complete native Start while the UI still waits on the
                // desktop intent. The lifecycle Stop has not yet been polled.
                tunnel.release_primary_start.notify_one();
                waiter
            }
        );
        core.finish_start_attempt();
        assert!(matches!(result, Err(CoreError::StartCancelled)));
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        if waiting {
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
            let pending = store
                .value
                .lock()
                .unwrap()
                .pending_compensation_stop
                .clone()
                .unwrap();
            assert!(pending.background_cleanup);
            assert!(pending.start_operation_id.is_some());
            let closes = || {
                tunnel
                    .commands
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|c| c.as_str() == "stop_pair")
                    .count()
            };
            assert_eq!(closes(), 1);
            // Dropping the initial UI future loses the receipt. A later
            // caller must re-confirm local cleanup even with the same journal.
            if interrupted {
                drop(waiter.take());
                waiter = Some(core.begin_foreground_stop().1);
            }
            core.stop_locally().await.unwrap();
            assert_eq!(closes(), if interrupted { 2 } else { 1 });
            drop(waiter);
            assert!(core.local_stop_pending_cleanup().await);
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
            core.retry_pending_stop_cleanup().await.unwrap().unwrap();
            assert_eq!(
                api.redundant_stop_requests.lock().unwrap()[0].operation_id,
                pending.operation_id
            );
        }
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
        assert!(store
            .value
            .lock()
            .unwrap()
            .pending_compensation_stop
            .is_none());
        assert_eq!(core.state().await.phase, Phase::Ready);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn cancelled_desktop_start_keeps_stopping_while_panel_cleanup_is_pending() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    api.async_stop_start.store(true, Ordering::SeqCst);
    tunnel.hold_primary_start.store(true, Ordering::SeqCst);
    let fixture: ConnectionStartResponse = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
    ))
    .unwrap();
    let mut pending_connection = fixture.connection;
    pending_connection.session_id = Some(fixture.redundancy.unwrap().session_id);
    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Ok(pending_connection));

    let epoch = core.begin_start_attempt();
    let (result, ()) = tokio::join!(
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        ),
        async {
            tunnel.primary_start_entered.notified().await;
            assert!(core.signal_start_cancellation());
            tunnel.release_primary_start.notify_one();
        },
    );
    core.finish_start_attempt();
    assert!(matches!(result, Err(CoreError::StartCancelled)));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(core.state().await.phase, Phase::Stopping);
    assert!(core.local_stop_pending_cleanup().await);
    let first = api.redundant_stop_requests.lock().unwrap()[0].clone();
    assert!(first.background_cleanup);

    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(
        *api.redundant_stop_requests.lock().unwrap(),
        [first.clone(), first]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_desktop_success_replays_scoped_background_stop_until_accepted() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    let core = core.with_retry_policy(RetryPolicy::new(Vec::new()));
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.accept_async_stop.store(true, Ordering::SeqCst);
    let mut coordinator = ConnectionIntentCoordinator::default();
    coordinator
        .start_or_resume(options(), 1_700_000_000)
        .unwrap();
    let generation = coordinator.generation();
    assert!(coordinator.begin_attempt(generation));
    let epoch = core.begin_start_attempt();
    let attempt = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            true,
            epoch,
            &|| true,
        )
        .await
        .unwrap();
    core.finish_start_attempt();
    assert!(coordinator.cancel_intent(generation));
    assert_eq!(
        coordinator.mark_connected(generation, attempt.connection),
        RecoveryDecision::DiscardAndCompensate
    );
    let mut compensation = attempt.compensation.unwrap();
    let scope = tunnel
        .pair
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .session
        .scope
        .clone();
    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Retryable));
    assert!(matches!(
        core.compensate_stale_connection_intent_result(&mut compensation)
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    let first = api.redundant_stop_requests.lock().unwrap()[0].clone();
    assert_eq!(first.session_id, scope.session_id);
    assert!(first.background_cleanup);
    assert!(!first.retain_active_peer);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Stopping);

    core.compensate_stale_connection_intent_result(&mut compensation)
        .await
        .unwrap();
    assert!(coordinator.complete_compensation(generation));
    assert_eq!(
        *api.redundant_stop_requests.lock().unwrap(),
        [first.clone(), first]
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    assert!(core.state().await.connection.is_none());
    let stored = store.value.lock().unwrap();
    assert!(stored.desktop_redundancy.is_none());
    assert!(stored.pending_compensation_stop.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_retry_preserves_successor_after_worker_settles_original() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    let core = core.with_retry_policy(RetryPolicy::new(Vec::new()));
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.accept_async_stop.store(true, Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    let attempt = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            true,
            epoch,
            &|| true,
        )
        .await
        .unwrap();
    core.finish_start_attempt();
    let mut compensation = attempt.compensation.unwrap();
    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Retryable));
    assert!(matches!(
        core.compensate_stale_connection_intent_result(&mut compensation)
            .await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    let original_stop = api.redundant_stop_requests.lock().unwrap()[0].clone();

    let successor = connection(&attempt.connection.lease_id);
    *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
    core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
    core.retry_pending_stop_cleanup().await.unwrap().unwrap();
    assert_eq!(core.state().await.connection, Some(successor.clone()));
    assert!(!core.has_pending_stop_cleanup().unwrap());

    let current_epoch = core.start_cancellation_epoch();
    core.compensate_stale_connection_intent_result(&mut compensation)
        .await
        .unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        *api.redundant_stop_requests.lock().unwrap(),
        [original_stop.clone(), original_stop]
    );
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.connection, Some(successor));
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
    core.check_start_cancellation(current_epoch).unwrap();
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn first_stale_compensation_preserves_a_restarted_singleton_with_the_same_lease() {
    for offline in [false, true] {
        let api = Arc::new(MockApi::new(0));
        *api.start_lease_override.lock().unwrap() = Some("reused-lease".into());
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let original = core
            .desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                false,
                core.start_cancellation_epoch(),
                &|| true,
            )
            .await
            .unwrap();
        let mut compensation = original.compensation.unwrap();
        tunnel.stop().await.unwrap();
        let successor = if offline {
            let lease_id = core.start_saved_stray_offline(1_700_000_001).await.unwrap();
            assert_eq!(lease_id, original.connection.lease_id);
            core.state().await.connection.unwrap()
        } else {
            assert_eq!(core.state().await.phase, Phase::Stopping);
            let connected = core
                .desktop_connection_intent_attempt_guarded(
                    options(),
                    1_700_000_001,
                    false,
                    core.start_cancellation_epoch(),
                    &|| true,
                )
                .await
                .unwrap();
            assert_eq!(connected, original.connection);
            connected
        };
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);

        let epoch = core.start_cancellation_epoch();
        core.compensate_stale_connection_intent_result(&mut compensation)
            .await
            .unwrap();

        assert_eq!(
            api.stop_calls.load(Ordering::SeqCst),
            usize::from(!offline),
            "offline={offline}"
        );
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        assert_eq!(core.state().await.connection, Some(successor));
        assert!(!core.has_pending_stop_cleanup().unwrap());
        core.check_start_cancellation(epoch).unwrap();
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_keeps_the_original_owner_after_panel_bootstrap_failure() {
    check_stale_compensation_after_bootstrap_failure(true).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_keeps_the_original_owner_after_helper_status_failure() {
    check_stale_compensation_after_bootstrap_failure(false).await;
}

#[cfg(not(target_os = "android"))]
async fn check_stale_compensation_after_bootstrap_failure(panel_failure: bool) {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let original = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            false,
            core.start_cancellation_epoch(),
            &|| true,
        )
        .await
        .unwrap();
    let mut compensation = original.compensation.unwrap();
    *api.bootstrap_connection.lock().unwrap() = Some(original.connection.clone());
    if panel_failure {
        api.bootstrap_fails.store(true, Ordering::SeqCst);
    } else {
        tunnel.status_failures.store(1, Ordering::SeqCst);
    }
    let bootstrap = core.bootstrap_without_refresh(1_700_000_001).await;
    assert_eq!(bootstrap.is_err(), panel_failure);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);

    core.compensate_stale_connection_intent_result(&mut compensation)
        .await
        .unwrap();

    assert_eq!(
        api.stop_calls.load(Ordering::SeqCst),
        1,
        "panel_failure={panel_failure}"
    );
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(!core.has_pending_stop_cleanup().unwrap());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_stops_the_original_panel_lease_after_native_exit() {
    check_stale_compensation_after_one_side_stops(true).await;
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_stops_the_original_native_tunnel_after_panel_release() {
    check_stale_compensation_after_one_side_stops(false).await;
}

#[cfg(not(target_os = "android"))]
async fn check_stale_compensation_after_one_side_stops(native_stopped: bool) {
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let original = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            false,
            core.start_cancellation_epoch(),
            &|| true,
        )
        .await
        .unwrap();
    let mut compensation = original.compensation.unwrap();
    let mut projected = original.connection;
    if native_stopped {
        tunnel.stop().await.unwrap();
    } else {
        projected.status = LeaseStatus::Released;
    }
    *api.bootstrap_connection.lock().unwrap() = Some(projected);
    core.bootstrap_without_refresh(1_700_000_001).await.unwrap();

    core.compensate_stale_connection_intent_result(&mut compensation)
        .await
        .unwrap();

    assert_eq!(
        api.stop_calls.load(Ordering::SeqCst),
        usize::from(native_stopped)
    );
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert!(!core.has_pending_stop_cleanup().unwrap());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_stops_the_native_tunnel_when_bootstrap_omits_the_lease() {
    for projection_returns in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let original = core
            .desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                false,
                core.start_cancellation_epoch(),
                &|| true,
            )
            .await
            .unwrap();
        let mut compensation = original.compensation.unwrap();
        api.bootstrap_binding_without_connection
            .store(true, Ordering::SeqCst);
        let bootstrap = core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
        assert!(bootstrap.connection.is_none());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);

        tunnel.fail_next_stops.store(1, Ordering::SeqCst);
        assert!(core
            .compensate_stale_connection_intent_result(&mut compensation)
            .await
            .is_err());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        let projected = projection_returns.then_some(original.connection);
        if let Some(projected) = &projected {
            // An old lease ID can be projected again while local Stop is pending.
            *api.bootstrap_connection.lock().unwrap() = Some(projected.clone());
            core.bootstrap_without_refresh(1_700_000_002).await.unwrap();
        }
        for _ in 0..2 {
            core.compensate_stale_connection_intent_result(&mut compensation)
                .await
                .unwrap();
        }

        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 2);
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        let state = core.state().await;
        assert_eq!(state.phase, Phase::Ready);
        assert_eq!(state.connection, projected);
        assert!(!core.has_pending_stop_cleanup().unwrap());
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_preserves_the_foreign_bootstrap_projection() {
    for (status, session) in [
        (LeaseStatus::Warm, None),
        (LeaseStatus::Released, None),
        (LeaseStatus::Issued, None),
        (LeaseStatus::Connected, Some("another-session")),
    ] {
        let api = Arc::new(MockApi::new(0));
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let attempt = core
            .desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                false,
                core.start_cancellation_epoch(),
                &|| true,
            )
            .await
            .unwrap();
        let mut compensation = attempt.compensation.unwrap();
        let mut foreign = connection("other-lease");
        foreign.status = status;
        foreign.session_id = session.map(str::to_owned);
        *api.bootstrap_connection.lock().unwrap() = Some(foreign.clone());
        let bootstrap = core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
        assert_eq!(bootstrap.connection.as_ref(), Some(&foreign));
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
        tunnel.native_session_owned.store(true, Ordering::SeqCst);
        assert!(matches!(
            core.compensate_stale_connection_intent_result(&mut compensation).await,
            Err(CoreError::Tunnel(code)) if code == "native_owned"
        ));
        tunnel.native_session_owned.store(false, Ordering::SeqCst);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        let mut stored = store.load().unwrap().unwrap();
        stored.pending_start = Some(pending_explicit_start());
        store.save(&stored).unwrap();
        assert!(matches!(
            core.compensate_stale_connection_intent_result(&mut compensation)
                .await,
            Err(CoreError::RecoveryDeferred)
        ));
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        assert_eq!(
            store.load().unwrap().unwrap().pending_start,
            stored.pending_start
        );
        stored.pending_start = None;
        store.save(&stored).unwrap();
        for _ in 0..2 {
            core.compensate_stale_connection_intent_result(&mut compensation)
                .await
                .unwrap();
        }
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        let state = core.state().await;
        assert_eq!(state.phase, Phase::Ready);
        assert_eq!(state.connection, Some(foreign));
        assert!(!core.has_pending_stop_cleanup().unwrap());
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_after_local_repair_uses_the_restarted_connection() {
    for (foreign_lease, foreign_session) in [(false, true), (true, false), (false, false)] {
        let api = Arc::new(MockApi::new(0));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let attempt = core
            .desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                false,
                core.start_cancellation_epoch(),
                &|| true,
            )
            .await
            .unwrap();
        let mut compensation = attempt.compensation.unwrap();
        let mut projected = if foreign_lease {
            connection("other-lease")
        } else {
            attempt.connection
        };
        projected.session_id = foreign_session.then(|| "another-session".into());
        projected.status = LeaseStatus::Connected;
        *api.bootstrap_connection.lock().unwrap() = Some(projected.clone());
        core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
        assert_eq!(
            core.recover_stalled_data_plane(
                &projected.lease_id,
                StalledDataPlaneRecovery::RestartLocalTunnel
            )
            .await
            .unwrap(),
            StalledDataPlaneRecoveryOutcome::Reconnected
        );
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
        assert_eq!(
            tunnel
                .quick_connection
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .lease_id,
            projected.lease_id
        );
        // The projection can change again after the native restart.
        let mut latest = connection("latest-projection");
        latest.status = LeaseStatus::Warm;
        *api.bootstrap_connection.lock().unwrap() = Some(latest);
        core.bootstrap_without_refresh(1_700_000_002).await.unwrap();
        core.compensate_stale_connection_intent_result(&mut compensation)
            .await
            .unwrap();
        assert_eq!(
            tunnel.status().await.unwrap(),
            if foreign_lease || foreign_session {
                TunnelStatus::Running
            } else {
                TunnelStatus::Stopped
            }
        );
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            core.state().await.connection.unwrap().lease_id,
            "latest-projection"
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_compensation_closes_the_original_pair_after_unscoped_bootstrap() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    api.async_stop_start.store(true, Ordering::SeqCst);
    api.accept_async_stop.store(true, Ordering::SeqCst);
    let original = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            true,
            core.start_cancellation_epoch(),
            &|| true,
        )
        .await
        .unwrap();
    let mut compensation = original.compensation.unwrap();
    let mut projected = original.connection.clone();
    projected.session_id = None;
    *api.bootstrap_connection.lock().unwrap() = Some(projected.clone());
    core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
    assert_eq!(core.state().await.connection, Some(projected));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);

    core.compensate_stale_connection_intent_result(&mut compensation)
        .await
        .unwrap();

    let requests = api.redundant_stop_requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        Some(requests[0].session_id.as_str()),
        original.connection.session_id.as_deref()
    );
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
    assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_pair_stop_preserves_the_new_bootstrap_connection() {
    for (stop_before_bootstrap, next_session, next_status) in [
        (
            false,
            Some("20000000-0000-4000-8000-000000000002"),
            LeaseStatus::Connected,
        ),
        (
            true,
            Some("20000000-0000-4000-8000-000000000002"),
            LeaseStatus::Connected,
        ),
        (false, None, LeaseStatus::Issued),
        (false, None, LeaseStatus::Warm),
    ] {
        let (core, api, store, tunnel) = desktop_pair_fixture();
        api.async_stop_start.store(true, Ordering::SeqCst);
        api.accept_async_stop.store(true, Ordering::SeqCst);
        let attempt = core
            .desktop_connection_intent_attempt_guarded_with_compensation(
                options(),
                1_700_000_000,
                true,
                core.start_cancellation_epoch(),
                &|| true,
            )
            .await
            .unwrap();
        let mut compensation = attempt.compensation.unwrap();
        if stop_before_bootstrap {
            tunnel.fail_pair_close.store(true, Ordering::SeqCst);
            assert!(core
                .compensate_stale_connection_intent_result(&mut compensation)
                .await
                .is_err());
            assert!(core.has_pending_stop_cleanup().unwrap());
            tunnel.fail_pair_close.store(false, Ordering::SeqCst);
        }
        let mut successor = connection("33333333-3333-4333-8333-333333333333");
        successor.session_id = next_session.map(str::to_owned);
        successor.status = next_status;
        *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
        core.bootstrap_without_refresh(1_700_000_001).await.unwrap();
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
        if stop_before_bootstrap {
            // A helper serving another native generation fences the old scope.
            let old_scope = {
                let mut pair = tunnel.pair.lock().unwrap();
                let scope = &mut pair.as_mut().unwrap().session.scope;
                let old = scope.clone();
                scope.connection_generation += 1;
                old
            };
            assert!(core.stop_locally().await.is_err());
            assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
            assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
            tunnel.pair.lock().unwrap().as_mut().unwrap().session.scope = old_scope;
            tunnel.defer_pair_close_once.store(true, Ordering::SeqCst);
            assert!(
                matches!(core.stop_locally().await, Err(CoreError::Tunnel(code)) if code == "redundancy_stop_pending")
            );
            assert_eq!(core.state().await.phase, Phase::Stopping);
            assert!(core.has_pending_stop_cleanup().unwrap());
            assert!(api.redundant_stop_requests.lock().unwrap().is_empty());
            assert_eq!(core.stop_locally().await.unwrap(), successor);
            assert_eq!(core.stop_locally().await.unwrap(), successor);
            core.retry_pending_stop_cleanup().await.unwrap();
        } else {
            core.compensate_stale_connection_intent_result(&mut compensation)
                .await
                .unwrap();
        }
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert_eq!(core.state().await.connection, Some(successor));
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(store.value.lock().unwrap().desktop_redundancy.is_none());
        assert!(!core.has_pending_stop_cleanup().unwrap());
        assert_eq!(tunnel.legacy.stops.load(Ordering::SeqCst), 0);
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            Some(requests[0].session_id.as_str()),
            attempt.connection.session_id.as_deref()
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn stale_success_compensation_reuses_durable_stop_id_after_lost_response() {
    let api = Arc::new(MockApi::new(0));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    )
    .with_retry_policy(RetryPolicy::new(Vec::new()));
    let attempt = core
        .desktop_connection_intent_attempt_guarded_with_compensation(
            options(),
            1_700_000_000,
            false,
            core.start_cancellation_epoch(),
            &|| true,
        )
        .await
        .unwrap();
    let mut compensation = attempt.compensation.unwrap();
    api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);

    assert!(core
        .compensate_stale_connection_intent_result(&mut compensation)
        .await
        .is_err());
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .expect("compensation journal must precede the first stop");
    assert_eq!(pending.lease_id, attempt.connection.lease_id);
    assert!(pending.accept_warm);

    let reconstructed = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let bootstrap = reconstructed.bootstrap(1_700_000_001).await.unwrap();
    assert!(bootstrap.connection.is_none());
    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    {
        let operation_ids = api.stop_operation_ids.lock().unwrap();
        assert_eq!(operation_ids.len(), 2);
        assert!(operation_ids
            .iter()
            .all(|operation_id| operation_id == &operation_ids[0]));
    }
    assert!(api
        .stop_failure_codes
        .lock()
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_compensation_stop
        .is_none());
    assert_eq!(
        reconstructed.state().await.connection.unwrap().status,
        LeaseStatus::Warm
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_dynamic_stall_stops_terminal_lease_before_new_attempt() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    let previous = core.start(options(), 1_700_000_000).await.unwrap();

    let replacement = core
        .replace_stalled_connection(options(), 1_700_000_100)
        .await
        .unwrap();

    assert_ne!(replacement.lease_id, previous.lease_id);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[Some("tunnel_data_plane_stalled".to_string())]
    );
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .saved_connection
            .unwrap()
            .lease_id,
        replacement.lease_id
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn cancellation_captured_before_stall_probes_blocks_replacement_side_effects() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    let cancel_epoch = core.begin_start_attempt();
    assert!(core.signal_start_cancellation());

    let error = core
        .replace_stalled_connection_with_cancellation_epoch(options(), 1_700_000_100, cancel_epoch)
        .await
        .unwrap_err();
    core.finish_start_attempt();

    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn recovery_v2_honors_cancellation_epoch_captured_before_probes() {
    let api = Arc::new(MockApi::new(0));
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    assert!(core.signal_start_cancellation());
    let error = core
        .start_recovery_v2_with_cancellation_epoch(options(), 1_700_000_000, true, epoch)
        .await
        .unwrap_err();
    core.finish_start_attempt();
    assert!(matches!(error, CoreError::StartCancelled));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_dynamic_warm_stall_is_marked_failed_before_replacement() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    api.warm_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();

    core.replace_stalled_connection(options(), 1_700_000_100)
        .await
        .unwrap();

    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        &[Some("tunnel_data_plane_stalled".to_string())]
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn stall_probe_started_after_stop_signal_cannot_rebind() {
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let core = support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let previous = core.macos_stall_epoch().unwrap();
    core.signal_start_cancellation();
    let current = core.macos_stall_epoch().unwrap();
    assert_ne!(previous, current);
    assert_eq!(core.state().await.phase, Phase::Connected);
    let outcome = core
        .recover_stalled_data_plane_guarded(
            &connection.lease_id,
            StalledDataPlaneRecovery::RebindUdp,
            &|| core.macos_stall_epoch_is_current(current),
        )
        .await
        .unwrap();
    assert_eq!(outcome, StalledDataPlaneRecoveryOutcome::Skipped);
    assert_eq!(tunnel.rebinds.load(Ordering::SeqCst), 0);
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stop_signal_cancels_stall_rebind_before_its_deadline() {
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.block_rebind.store(true, Ordering::SeqCst);
    let core = Arc::new(support::core(
        Arc::new(MockApi::new(0)),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    ));
    let connection = core.start(options(), 1_700_000_000).await.unwrap();
    let recovery = tokio::spawn({
        let core = core.clone();
        async move {
            core.recover_stalled_data_plane(
                &connection.lease_id,
                StalledDataPlaneRecovery::RebindUdp,
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while tunnel.blocked_rebinds.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();

    core.signal_start_cancellation();
    let result = tokio::time::timeout(Duration::from_millis(100), recovery)
        .await
        .expect("Stop must cancel an in-flight rebind without waiting for its deadline")
        .unwrap();
    assert!(matches!(result, Err(CoreError::StartCancelled)));
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn obsolete_stall_replacement_cannot_journal_a_stop_for_the_current_tunnel() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();

    let checks = AtomicUsize::new(0);
    let allowed = || checks.fetch_add(1, Ordering::SeqCst) == 0;
    let result = core
        .replace_stalled_connection_guarded(
            options(),
            1_700_000_001,
            core.start_cancellation_epoch(),
            &allowed,
        )
        .await;
    assert!(matches!(result, Err(CoreError::RecoveryDeferred)));
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_stalled_stop
        .is_none());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn queued_stalled_stop_and_its_retry_recheck_native_wake_before_dispatch() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let current = core.start(options(), 1_700_000_000).await.unwrap();
    let wake = nelomai_client_core::MacosStartWake::new(Some(10), || true);
    let epoch = core.begin_start_attempt();
    let native = &tunnel;
    let redeliver = |stamp| async move {
        tokio::time::timeout(
            Duration::from_secs(2),
            native.guarded_stop_entered.notified(),
        )
        .await
        .unwrap();
        *native.stall_start_wake_stamp.lock().unwrap() = Some(stamp);
        native.release_guarded_stop.notify_one();
    };
    tunnel.hold_guarded_stop.store(true, Ordering::SeqCst);
    let (initial, ()) = tokio::join!(
        core.replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &wake),
        redeliver(11)
    );
    core.finish_start_attempt();
    assert!(matches!(initial, Err(CoreError::RecoveryDeferred)));
    let journal = store.load().unwrap().unwrap().pending_stalled_stop.unwrap();
    assert_eq!(journal.lease_id, current.lease_id);
    tunnel.hold_guarded_stop.store(true, Ordering::SeqCst);
    let (retry, ()) = tokio::join!(
        core.retry_pending_stop_cleanup_guarded(Some(11), || true),
        redeliver(12)
    );
    assert!(matches!(retry, Err(CoreError::RecoveryDeferred)));
    // An automatic retry can reach this journal through binding preflight or Start.
    let wake = nelomai_client_core::MacosStartWake::new(Some(12), || true);
    tunnel.hold_guarded_stop.store(true, Ordering::SeqCst);
    let (binding, ()) = tokio::join!(core.prepare_binding_change_guarded(&wake), redeliver(13));
    assert!(matches!(binding, Err(CoreError::RecoveryDeferred)));
    let wake = nelomai_client_core::MacosStartWake::new(Some(13), || true);
    let epoch = core.begin_start_attempt();
    tunnel.hold_guarded_stop.store(true, Ordering::SeqCst);
    let (resumed, ()) = tokio::join!(
        core.desktop_connection_intent_attempt_guarded(
            options(),
            1_700_000_200,
            false,
            epoch,
            &wake
        ),
        redeliver(14)
    );
    core.finish_start_attempt();
    assert!(matches!(resumed, Err(CoreError::RecoveryDeferred)));
    assert_eq!(
        store.load().unwrap().unwrap().pending_stalled_stop.as_ref(),
        Some(&journal)
    );
    assert_eq!(core.state().await.connection.as_ref(), Some(&current));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    core.retry_pending_stop_cleanup_guarded(Some(14), || true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tunnel.guarded_stop_stamps.lock().unwrap().as_slice(),
        [Some(10), Some(11), Some(12), Some(13), Some(14)]
    );
    assert_eq!(tunnel.guarded_stops_dispatched.load(Ordering::SeqCst), 1);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [journal.operation_id]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_stalled_stop
        .is_none());
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn explicit_stop_revokes_a_queued_stalled_close_but_waits_for_an_accepted_close() {
    for accepted in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = Arc::new(support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        ));
        core.start(options(), 1_700_000_000).await.unwrap();
        tunnel.hold_guarded_stop.store(!accepted, Ordering::SeqCst);
        tunnel.hold_next_stop.store(accepted, Ordering::SeqCst);
        let worker = core.clone();
        let automatic = tokio::spawn(async move {
            let admission = nelomai_client_core::MacosStartWake::new(Some(10), || true);
            let epoch = worker.begin_start_attempt();
            let result = worker
                .replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &admission)
                .await;
            worker.finish_start_attempt();
            result
        });
        let entered = if accepted {
            &tunnel.stop_entered
        } else {
            &tunnel.guarded_stop_entered
        };
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        let journal = store.load().unwrap().unwrap().pending_stalled_stop.unwrap();
        let manual = core.stop_locally();
        tokio::pin!(manual);
        tokio::select! {
            biased;
            result = &mut manual => panic!("manual Stop overtook queued native work: {result:?}"),
            _ = tokio::task::yield_now() => {}
        }
        if accepted {
            assert!(!automatic.is_finished());
            assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
            tunnel.stop_release.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(2), manual)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            automatic.await.unwrap(),
            Err(CoreError::StartCancelled)
        ));
        assert_eq!(
            tunnel.guarded_stops_dispatched.load(Ordering::SeqCst),
            usize::from(accepted)
        );
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
        assert_eq!(
            api.stop_operation_ids.lock().unwrap().as_slice(),
            [journal.operation_id]
        );
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_stalled_stop
            .is_none());
        assert_eq!(core.state().await.phase, Phase::Ready);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn stalled_replacement_defers_panel_stop_if_sleep_arrives_during_local_stop() {
    for manual_stop in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let old = core.start(options(), 1_700_000_000).await.unwrap();
        tunnel.hold_next_stop.store(true, Ordering::SeqCst);
        let allowed = Arc::new(AtomicBool::new(true));
        let admission = allowed.clone();
        let can_recover = move || admission.load(Ordering::SeqCst);
        let epoch = core.begin_start_attempt();
        let (deferred, journal) = tokio::join!(
            core.replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &can_recover),
            async {
                tokio::time::timeout(Duration::from_secs(2), tunnel.stop_entered.notified())
                    .await
                    .unwrap();
                let journal = store.load().unwrap().unwrap().pending_stalled_stop.unwrap();
                allowed.store(false, Ordering::SeqCst);
                tunnel.stop_release.notify_one();
                journal
            }
        );
        core.finish_start_attempt();
        assert!(matches!(deferred, Err(CoreError::RecoveryDeferred)));
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(journal.lease_id, old.lease_id);
        assert_eq!(
            store.load().unwrap().unwrap().pending_stalled_stop.as_ref(),
            Some(&journal),
        );
        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(Some(10), can_recover.clone())
                .await,
            Err(CoreError::RecoveryDeferred)
        ));
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        if manual_stop {
            core.stop_locally().await.unwrap();
            assert_eq!(core.state().await.phase, Phase::Ready);
            assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        } else {
            // A replacement may already have become an ordinary Start on a new wake.
            allowed.store(true, Ordering::SeqCst);
            let epoch = core.begin_start_attempt();
            core.desktop_connection_intent_attempt_guarded(
                options(),
                1_700_000_101,
                false,
                epoch,
                &can_recover,
            )
            .await
            .unwrap();
            core.finish_start_attempt();
            assert_eq!(core.state().await.phase, Phase::Connected);
            assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
        }
        assert_eq!(
            api.stop_operation_ids.lock().unwrap().as_slice(),
            [journal.operation_id]
        );
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_stalled_stop
            .is_none());
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn stalled_stop_waits_for_a_new_wake_before_refresh_or_panel_retry() {
    for error in [CoreApiError::Unauthorized, CoreApiError::Retryable] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let tunnel = Arc::new(MemoryTunnel::default());
        tunnel.metrics_supported.store(true, Ordering::SeqCst);
        tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel,
            Arc::new(MemoryLogger::default()),
        );
        core.start(options(), 1_700_000_000).await.unwrap();
        api.hold_stop.store(true, Ordering::SeqCst);
        api.stop_errors.lock().unwrap().push_back(error);
        let allowed = Arc::new(AtomicBool::new(true));
        let epoch = core.begin_start_attempt();
        let admission = allowed.clone();
        let can_recover = move || admission.load(Ordering::SeqCst);
        let (paused, ()) = tokio::join!(
            core.replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &can_recover),
            async {
                api.stop_seen.notified().await;
                allowed.store(false, Ordering::SeqCst);
                api.hold_stop.store(false, Ordering::SeqCst);
                api.release_stop.notify_one();
            }
        );
        core.finish_start_attempt();
        assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
        assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 1);
        let journal = store.load().unwrap().unwrap().pending_stalled_stop.unwrap();
        allowed.store(true, Ordering::SeqCst);
        core.retry_pending_stop_cleanup_guarded(Some(10), can_recover.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            api.stop_operation_ids.lock().unwrap().as_slice(),
            [journal.operation_id.as_str(), journal.operation_id.as_str()]
        );
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .pending_stalled_stop
            .is_none());
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stalled_replacement_waits_if_sleep_starts_while_panel_confirms_stop() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    api.hold_stop.store(true, Ordering::SeqCst);
    let allowed = AtomicBool::new(true);
    let can_start = || allowed.load(Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    let (paused, ()) = tokio::join!(
        core.replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &can_start),
        async {
            api.stop_seen.notified().await;
            allowed.store(false, Ordering::SeqCst);
            api.release_stop.notify_one();
        }
    );
    core.finish_start_attempt();
    assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);

    api.hold_stop.store(false, Ordering::SeqCst);
    allowed.store(true, Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_guarded(
        options(),
        1_700_000_101,
        false,
        epoch,
        &can_start,
    )
    .await
    .unwrap();
    core.finish_start_attempt();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
    core.stop_locally().await.unwrap();
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn late_start_response_waits_for_wake_and_is_replayed_before_native_start() {
    for response_lost in [false, true] {
        let api = Arc::new(MockApi::new(0));
        let issued_lease_id = "late-start-issued-lease";
        *api.start_lease_override.lock().unwrap() = Some(issued_lease_id.into());
        let tunnel = Arc::new(MemoryTunnel::default());
        let mut persisted = auth();
        persisted.saved_connection = Some(cached_stray_connection(
            "earlier-warm-lease",
            StoredConnectionKind::DynamicWarm,
        ));
        let core = support::core(
            api.clone(),
            Arc::new(MemoryStore::new(persisted)),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        api.hold_start.store(true, Ordering::SeqCst);
        let allowed = AtomicBool::new(true);
        let can_start = || allowed.load(Ordering::SeqCst);
        let epoch = core.begin_start_attempt();
        let (paused, ()) = tokio::join!(
            core.desktop_connection_intent_attempt_guarded(
                options(),
                1_700_000_000,
                false,
                epoch,
                &can_start,
            ),
            async {
                api.start_seen.notified().await;
                allowed.store(false, Ordering::SeqCst);
                if response_lost {
                    api.start_errors
                        .lock()
                        .unwrap()
                        .push_back(CoreApiError::Retryable);
                }
                api.release_start.notify_one();
            }
        );
        core.finish_start_attempt();
        assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(
            matches!(
                core.start_saved_stray_offline(1_700_000_001).await,
                Err(CoreError::SavedConnectionUnavailable)
            ),
            "response_lost={response_lost}"
        );

        api.hold_start.store(false, Ordering::SeqCst);
        allowed.store(true, Ordering::SeqCst);
        *api.bootstrap_connection.lock().unwrap() = Some(Connection {
            status: LeaseStatus::Issued,
            ..connection(issued_lease_id)
        });
        core.bootstrap_guarded(1_700_000_001, &can_start)
            .await
            .unwrap();
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_guarded(
            options(),
            1_700_000_001,
            false,
            epoch,
            &can_start,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        let operation_ids = api.operation_ids.lock().unwrap();
        assert_eq!(operation_ids.len(), 2);
        assert_eq!(
            operation_ids[0], operation_ids[1],
            "response_lost={response_lost}"
        );
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_stop_cancels_a_deferred_start_even_with_an_older_connection_in_state() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    api.start_seen.notified().await;
    api.hold_start.store(true, Ordering::SeqCst);
    let allowed = AtomicBool::new(true);
    let can_start = || allowed.load(Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    let (paused, ()) = tokio::join!(
        core.replace_stalled_connection_guarded(options(), 1_700_000_100, epoch, &can_start),
        async {
            api.start_seen.notified().await;
            allowed.store(false, Ordering::SeqCst);
            api.release_start.notify_one();
        }
    );
    core.finish_start_attempt();
    assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
    assert!(core.state().await.connection.is_some());
    let deferred = api.operation_ids.lock().unwrap()[1].clone();

    core.stop_locally().await.unwrap();
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert!(core.local_stop_pending_cleanup().await);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    for status in [TunnelStatus::Starting, TunnelStatus::Running] {
        *tunnel.status.lock().unwrap() = status;
        assert!(!core.local_stop_pending_cleanup().await);
    }
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    assert!(!core.local_stop_pending_cleanup().await);
    tunnel.native_session_owned.store(false, Ordering::SeqCst);
    tunnel.status_failures.store(1, Ordering::SeqCst);
    assert!(!core.local_stop_pending_cleanup().await);
    assert!(core.local_stop_pending_cleanup().await);
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, deferred);
    assert!(requests[0].cancel_if_absent);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn offline_start_waits_for_deferred_legacy_start_cancellation() {
    let api = Arc::new(MockApi::new(0));
    api.hold_start.store(true, Ordering::SeqCst);
    let mut persisted = auth();
    let saved = cached_stray_connection("earlier-warm-lease", StoredConnectionKind::DynamicWarm);
    persisted.saved_connection = Some(saved.clone());
    let store = Arc::new(MemoryStore::new(persisted));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let allowed = AtomicBool::new(true);
    let can_start = || allowed.load(Ordering::SeqCst);
    let epoch = core.begin_start_attempt();
    let (paused, ()) = tokio::join!(
        core.start_with_cancellation_epoch_guarded(options(), 1_700_000_000, epoch, &can_start),
        async {
            api.start_seen.notified().await;
            allowed.store(false, Ordering::SeqCst);
            api.release_start.notify_one();
        }
    );
    core.finish_start_attempt();
    assert!(matches!(paused, Err(CoreError::RecoveryDeferred)));
    *tunnel.status.lock().unwrap() = TunnelStatus::Failed;
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    assert!(core.stop_locally().await.is_err());
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
    tunnel.native_session_owned.store(false, Ordering::SeqCst);
    assert!(matches!(
        core.stop_locally().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert!(core.has_pending_stop_cleanup().unwrap());
    assert_eq!(
        store.load().unwrap().unwrap().saved_connection,
        Some(saved.clone())
    );

    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_002).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    api.hold_start.store(false, Ordering::SeqCst);
    core.retry_pending_stop_cleanup().await.unwrap();
    assert!(!core.has_pending_stop_cleanup().unwrap());
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
    assert_eq!(
        api.operation_ids.lock().unwrap().as_slice(),
        [saved.lease_id.as_str(); 2]
    );
    core.start(options(), 1_700_000_003).await.unwrap();
    assert_ne!(api.operation_ids.lock().unwrap()[2], saved.lease_id);
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Running);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn lost_initial_start_journal_ack_cannot_cause_an_unsent_start_to_be_replayed_for_stop() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    api.redundant_start.store(false, Ordering::SeqCst);
    store.lose_next_save_ack.store(true, Ordering::SeqCst);

    assert!(matches!(
        core.start(options(), 1_700_000_000).await,
        Err(CoreError::Storage)
    ));
    assert!(store.value.lock().unwrap().pending_start.is_none());
    assert!(matches!(
        core.stop().await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.legacy.starts.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unsent_legacy_replacement_is_discarded_when_preparation_is_interrupted() {
    for stop in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: "connection_no_longer_active".into(),
                message: "The original lease is no longer active".into(),
                retry_after_seconds: None,
            });
        let mut persisted = auth();
        let pending = pending_explicit_start();
        let original_id = pending.operation_id.clone();
        persisted.pending_start = Some(pending);
        let store = Arc::new(MemoryStore::new(persisted));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let allowed = || {
            let replaced = store
                .load()
                .unwrap()
                .unwrap()
                .pending_start
                .is_some_and(|pending| pending.operation_id != original_id);
            if replaced && stop {
                assert!(core.signal_start_cancellation());
            }
            !replaced
        };
        let epoch = core.begin_start_attempt();
        let outcome = core
            .start_with_cancellation_epoch_guarded(options(), 1_700_000_000, epoch, &allowed)
            .await;
        core.finish_start_attempt();
        if stop {
            assert!(matches!(outcome, Err(CoreError::StartCancelled)));
        } else {
            assert!(matches!(outcome, Err(CoreError::RecoveryDeferred)));
        }
        assert!(store.load().unwrap().unwrap().pending_start.is_none());
        assert_eq!(
            api.operation_ids.lock().unwrap().as_slice(),
            [original_id.as_str()]
        );
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn deferred_legacy_start_evicts_unaccepted_replacement_lease() {
    for stop in [true, false] {
        let api = Arc::new(MockApi::new(0));
        let mut persisted = auth();
        let previous =
            cached_stray_connection("earlier-warm-lease", StoredConnectionKind::DynamicWarm);
        let unrelated =
            cached_stray_connection("another-pinned-lease", StoredConnectionKind::Pinned);
        persisted.saved_connection = Some(previous.clone());
        persisted.pinned_connection = Some(unrelated.clone());
        let store = Arc::new(MemoryStore::new(persisted));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        let replacement = "different-issued-lease";
        *api.start_lease_override.lock().unwrap() = Some(replacement.into());
        let awake = AtomicBool::new(true);
        let allowed = || {
            if store
                .load()
                .unwrap()
                .unwrap()
                .pending_start
                .is_some_and(|pending| pending.native_start_attempted == Some(true))
            {
                awake.store(false, Ordering::SeqCst);
            }
            awake.load(Ordering::SeqCst)
        };
        let epoch = core.begin_start_attempt();
        let deferred = core
            .start_with_cancellation_epoch_guarded(options(), 1_700_000_000, epoch, &allowed)
            .await;
        core.finish_start_attempt();
        assert!(matches!(deferred, Err(CoreError::RecoveryDeferred)));
        assert!(!allowed());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        let issued_id = store
            .load()
            .unwrap()
            .unwrap()
            .pending_start
            .unwrap()
            .issued_lease_id;
        assert_eq!(issued_id.as_deref(), Some(replacement));
        assert!(matches!(
            core.start_saved_stray_offline(1_700_000_001).await,
            Err(CoreError::SavedConnectionUnavailable)
        ));
        if stop {
            assert!(matches!(
                core.stop_locally().await,
                Err(CoreError::SavedConnectionUnavailable)
            ));
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "connection_no_longer_active".into(),
                    message: "The replacement lease is no longer active".into(),
                    retry_after_seconds: None,
                });
            core.retry_pending_stop_cleanup().await.unwrap();
        } else {
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::AccessExpired);
            assert!(matches!(
                core.start(options(), 1_700_000_002).await,
                Err(CoreError::AccessExpired | CoreError::Api(CoreApiError::AccessExpired))
            ));
        }
        let persisted = store.load().unwrap().unwrap();
        assert!(persisted.pending_start.is_none());
        assert!(persisted.saved_connection.is_none(), "stop={stop}");
        assert_eq!(persisted.pinned_connection, Some(unrelated));
        assert_eq!(
            api.operation_ids.lock().unwrap().as_slice(),
            [previous.lease_id.as_str(); 2]
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn deferred_stop_evicts_the_exact_terminal_stray_cache() {
    for state in [
        Some(OperationState::Applied),
        Some(OperationState::Terminal),
        Some(OperationState::Cancelled),
        Some(OperationState::NotFound),
        None,
    ] {
        let api = Arc::new(MockApi::new(0));
        let pending = if state.is_some() {
            pending_cleanup_live_lease()
        } else {
            pending_explicit_start()
        };
        let mut persisted = auth();
        let saved =
            cached_stray_connection(&pending.operation_id, StoredConnectionKind::DynamicWarm);
        let unrelated = cached_stray_connection("other-saved-stray", StoredConnectionKind::Pinned);
        persisted.saved_connection = Some(saved.clone());
        persisted.pinned_connection = Some(unrelated.clone());
        persisted.pending_start = Some(pending);
        let store = Arc::new(MemoryStore::new(persisted));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        api.bootstrap_binding_without_connection
            .store(true, Ordering::SeqCst);
        core.bootstrap(1_700_000_000).await.unwrap();
        assert_eq!(core.state().await.phase, Phase::Ready);
        match state {
            Some(OperationState::NotFound) => {
                api.reconcile_responses
                    .lock()
                    .unwrap()
                    .push_back(cleanup_reconciliation(OperationState::NotFound));
            }
            Some(state) => {
                api.reconcile_responses
                    .lock()
                    .unwrap()
                    .push_back(OperationReconcileResponse {
                        lease_id: Some(saved.lease_id.clone()),
                        lease_status: Some(LeaseStatus::Released),
                        ..cleanup_reconciliation(state)
                    });
            }
            None => {
                api.start_errors
                    .lock()
                    .unwrap()
                    .push_back(CoreApiError::Rejected {
                        code: "connection_no_longer_active".into(),
                        message: "The saved lease is no longer active".into(),
                        retry_after_seconds: None,
                    });
            }
        }
        assert!(matches!(
            core.stop_locally().await,
            Err(CoreError::SavedConnectionUnavailable)
        ));
        assert!(core.has_pending_stop_cleanup().unwrap());
        core.retry_pending_stop_cleanup().await.unwrap();
        assert!(!core.has_pending_stop_cleanup().unwrap());
        let persisted = store.load().unwrap().unwrap();
        assert_eq!(
            persisted.saved_connection,
            (state == Some(OperationState::NotFound)).then_some(saved),
            "state={state:?}"
        );
        assert_eq!(persisted.pinned_connection, Some(unrelated));
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_intent_stalled_stop_retry_reuses_its_operation_id() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: "connection_stall_recycle_rate_limited".to_string(),
        message: "Retry later".to_string(),
        retry_after_seconds: Some(120),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();

    assert!(core
        .replace_stalled_connection(options(), 1_700_000_100)
        .await
        .is_err());
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
    let first_stop_operation = api.stop_operation_ids.lock().unwrap()[0].clone();

    *api.stop_error.lock().unwrap() = None;
    core.replace_stalled_connection(options(), 1_700_000_400)
        .await
        .unwrap();
    assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [first_stop_operation.as_str(), first_stop_operation.as_str()]
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stalled_stop_identity_is_durable_before_the_first_request() {
    const LEASE_ID: &str = "11111111-1111-4111-8111-111111111111";
    const FINGERPRINT: &str = "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f";
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.start_lease_override.lock().unwrap() = Some(LEASE_ID.to_string());
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: "connection_stall_not_recyclable".to_string(),
        message: "Cannot recycle".to_string(),
        retry_after_seconds: None,
    });
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();

    assert!(core
        .replace_stalled_connection(options(), 1_700_000_100)
        .await
        .is_err());

    let stop_operation_id = api.stop_operation_ids.lock().unwrap()[0].clone();
    let stored = serde_json::to_value(store.load().unwrap().unwrap()).unwrap();
    assert_eq!(
        stored["pending_stalled_stop"]["operation_id"],
        stop_operation_id
    );
    assert_eq!(stored["pending_stalled_stop"]["lease_id"], LEASE_ID);
    assert_eq!(stored["pending_stalled_stop"]["contract_version"], 1);
    assert_eq!(
        stored["pending_stalled_stop"]["request_fingerprint"],
        FINGERPRINT
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn explicit_stop_finishes_the_durable_stalled_stop_with_the_same_operation_id() {
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: "connection_stall_verification_unavailable".to_string(),
        message: "Retry later".to_string(),
        retry_after_seconds: Some(2),
    });
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.start(options(), 1_700_000_000).await.unwrap();
    assert!(core
        .replace_stalled_connection(options(), 1_700_000_100)
        .await
        .is_err());
    let stalled_operation_id = api.stop_operation_ids.lock().unwrap()[0].clone();

    *api.stop_error.lock().unwrap() = None;
    core.stop().await.unwrap();

    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [stalled_operation_id.as_str(), stalled_operation_id.as_str()]
    );
    assert_eq!(
        api.stop_failure_codes.lock().unwrap().as_slice(),
        [
            Some("tunnel_data_plane_stalled".to_string()),
            Some("tunnel_data_plane_stalled".to_string())
        ]
    );
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_stalled_stop
        .is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stalled_stop_not_found_reconciles_and_exact_replays_after_core_reconstruction() {
    const LEASE_ID: &str = "11111111-1111-4111-8111-111111111111";
    const FINGERPRINT: &str = "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f";
    let api = Arc::new(MockApi::new(0));
    api.awg3_start.store(true, Ordering::SeqCst);
    *api.start_lease_override.lock().unwrap() = Some(LEASE_ID.to_string());
    *api.stop_error.lock().unwrap() = Some(CoreApiError::Rejected {
        code: "connection_stall_not_recyclable".to_string(),
        message: "Cannot recycle".to_string(),
        retry_after_seconds: None,
    });
    let store = Arc::new(MemoryStore::new(auth()));
    let tunnel = Arc::new(MemoryTunnel::default());
    let first_core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    let first_connection = first_core.start(options(), 1_700_000_000).await.unwrap();
    assert!(first_core
        .replace_stalled_connection(options(), 1_700_000_100)
        .await
        .is_err());
    let stop_operation_id = api.stop_operation_ids.lock().unwrap()[0].clone();

    *api.bootstrap_connection.lock().unwrap() = Some(first_connection);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            stop_acceptance: None,
            api_version: ApiVersion::V1,
            request_id: "stalled-stop-not-found".to_string(),
            state: OperationState::NotFound,
            cancel_requested: false,
            invalidated_lease_ids: None,
            previous_warm_releases_unknown: false,
            lease_id: None,
            lease_status: None,
            retry_count: 0,
            next_attempt_at: None,
        });
    let reconstructed = support::core(
        api.clone(),
        store,
        tunnel,
        Arc::new(MemoryLogger::default()),
    );
    reconstructed.bootstrap(1_700_000_101).await.unwrap();

    reconstructed
        .reconcile_pending_operation_for_retry()
        .await
        .unwrap();

    {
        let reconciliations = api.reconcile_requests.lock().unwrap();
        assert_eq!(reconciliations.len(), 1);
        assert_eq!(reconciliations[0].operation_id, stop_operation_id);
        assert_eq!(
            reconciliations[0].kind,
            nelomai_contracts::OperationKind::StalledStop
        );
        assert_eq!(reconciliations[0].contract_version, 1);
        assert_eq!(reconciliations[0].request_fingerprint, FINGERPRINT);
        assert!(!reconciliations[0].cancel_if_absent);
    }

    *api.stop_error.lock().unwrap() = None;
    reconstructed
        .replace_stalled_connection(options(), 1_700_000_102)
        .await
        .unwrap();
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [stop_operation_id.as_str(), stop_operation_id.as_str()]
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn lost_stalled_stop_reply_reconciles_an_absent_lease_before_the_next_start() {
    for use_scheduler in [false, true] {
        let api = Arc::new(MockApi::new(0));
        api.awg3_start.store(true, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new(auth()));
        let tunnel = Arc::new(MemoryTunnel::default());
        let build = || {
            support::core(
                api.clone(),
                store.clone(),
                tunnel.clone(),
                Arc::new(MemoryLogger::default()),
            )
        };
        let old = build();
        let connection = old.start(options(), 1_700_000_000).await.unwrap();
        api.stop_apply_then_fail_once.store(true, Ordering::SeqCst);
        *api.stop_error.lock().unwrap() = Some(CoreApiError::Retryable);
        assert!(old
            .replace_stalled_connection(options(), 1_700_000_010)
            .await
            .is_err());
        let mut persisted = store.load().unwrap().unwrap();
        let journal = persisted.pending_stalled_stop.clone().unwrap();
        let pinned = cached_stray_connection("different-peer", StoredConnectionKind::Pinned);
        persisted.pinned_connection = Some(pinned.clone());
        store.save(&persisted).unwrap();
        drop(old);
        let core = build();
        core.bootstrap(1_700_000_100).await.unwrap();
        assert!(core.state().await.connection.is_none());
        let stop_count = api.stop_calls.load(Ordering::SeqCst);
        assert!(core.has_pending_stop_cleanup().unwrap());
        let response = OperationReconcileResponse {
            lease_id: Some(connection.lease_id.clone()),
            lease_status: Some(LeaseStatus::Failed),
            cancel_requested: false,
            invalidated_lease_ids: None,
            ..cleanup_reconciliation(OperationState::Applied)
        };
        api.reconcile_responses.lock().unwrap().push_back(response);
        if use_scheduler {
            assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
            let stored = store.load().unwrap().unwrap();
            assert!(stored.pending_stalled_stop.is_none());
            assert!(stored.saved_connection.is_none());
            assert_eq!(stored.pinned_connection, Some(pinned.clone()));
            assert!(core.state().await.connection.is_none());
        }
        *api.start_lease_override.lock().unwrap() = Some("replacement-lease".to_string());
        api.hold_reconcile.store(!use_scheduler, Ordering::SeqCst);
        let (fresh, ()) = tokio::join!(core.start(options(), 1_700_000_110), async {
            if !use_scheduler {
                api.reconcile_seen.notified().await;
                assert_eq!(api.start_calls.load(Ordering::SeqCst), 1);
                assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
                assert_eq!(
                    store.load().unwrap().unwrap().pending_stalled_stop.as_ref(),
                    Some(&journal)
                );
                api.release_reconcile.notify_one();
            }
        });
        let fresh = fresh.unwrap();
        assert_eq!(fresh.lease_id, "replacement-lease");
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 2);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 2);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), stop_count);
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].operation_id, journal.operation_id);
        assert_eq!(requests[0].request_fingerprint, journal.request_fingerprint);
        assert_eq!(
            requests[0].kind,
            nelomai_contracts::OperationKind::StalledStop
        );
        let stored = store.load().unwrap().unwrap();
        assert!(stored.pending_stalled_stop.is_none());
        assert_eq!(stored.pinned_connection, Some(pinned));
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn passive_replay_of_an_absent_stalled_lease_yields_without_retiring_the_journal() {
    let api = Arc::new(MockApi::new(0));
    let mut stored = auth();
    let journal = StoredPendingStalledStop {
        lease_id: "11111111-1111-4111-8111-111111111111".into(),
        operation_id: "original-operation".into(),
        request_fingerprint: "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f"
            .into(),
        contract_version: 1,
    };
    stored.pending_stalled_stop = Some(journal.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    for _ in 0..2 {
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                cancel_requested: false,
                ..cleanup_reconciliation(OperationState::NotFound)
            });
    }
    api.hold_stop.store(true, Ordering::SeqCst);
    {
        let tick = core.retry_pending_stop_cleanup();
        tokio::pin!(tick);
        tokio::select! {
            result = &mut tick => panic!("missing replay: {result:?}"),
            _ = api.stop_seen.notified() => {}
        }
        core.signal_start_cancellation();
        let cancelled = tokio::time::timeout(Duration::from_secs(1), tick).await;
        assert!(matches!(cancelled, Ok(Err(CoreError::StartCancelled))));
    }
    assert_eq!(
        store.load().unwrap().unwrap().pending_stalled_stop.as_ref(),
        Some(&journal)
    );
    api.hold_stop.store(false, Ordering::SeqCst);
    core.retry_pending_stop_cleanup().await.unwrap();
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_stalled_stop
        .is_none());
    assert_eq!(
        api.stop_operation_ids.lock().unwrap().as_slice(),
        [journal.operation_id.as_str(); 2]
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn absent_lease_replays_an_unseen_stalled_stop_and_reconciles_a_terminal_rejection_once() {
    for proof in [
        None,
        Some(LeaseStatus::Released),
        Some(LeaseStatus::Connected),
    ] {
        let api = Arc::new(MockApi::new(0));
        let mut stored = auth();
        let lease = "11111111-1111-4111-8111-111111111111";
        let journal = StoredPendingStalledStop {
            lease_id: lease.into(),
            operation_id: "original-operation".into(),
            request_fingerprint: "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f"
                .into(),
            contract_version: 1,
        };
        stored.pending_stalled_stop = Some(journal.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let tunnel = Arc::new(MemoryTunnel::default());
        let core = support::core(
            api.clone(),
            store.clone(),
            tunnel.clone(),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                cancel_requested: false,
                invalidated_lease_ids: None,
                ..cleanup_reconciliation(OperationState::NotFound)
            });
        if let Some(status) = proof {
            api.stop_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "connection_stall_not_recyclable".into(),
                    message: "retired or ineligible".into(),
                    retry_after_seconds: None,
                });
            api.reconcile_responses
                .lock()
                .unwrap()
                .push_back(OperationReconcileResponse {
                    lease_id: Some(lease.into()),
                    lease_status: Some(status),
                    cancel_requested: false,
                    invalidated_lease_ids: None,
                    ..cleanup_reconciliation(OperationState::Terminal)
                });
        }
        let result = core.start(options(), 1_700_000_010).await;
        let completed = proof != Some(LeaseStatus::Connected);
        assert_eq!(result.is_ok(), completed, "proof={proof:?}");
        assert_eq!(
            api.stop_operation_ids.lock().unwrap().as_slice(),
            [journal.operation_id.as_str()]
        );
        assert_eq!(
            api.stop_failure_codes.lock().unwrap().as_slice(),
            [Some("tunnel_data_plane_stalled".into())]
        );
        assert_eq!(
            api.reconcile_requests.lock().unwrap().len(),
            if proof.is_some() { 2 } else { 1 }
        );
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            api.start_calls.load(Ordering::SeqCst),
            usize::from(completed)
        );
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_stalled_stop
                .is_none(),
            completed
        );
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn absent_stalled_lease_requires_an_exact_terminal_reply_and_confirmed_native_stop() {
    let api = Arc::new(MockApi::new(0));
    let mut stored = auth();
    let lease = "11111111-1111-4111-8111-111111111111";
    let journal = StoredPendingStalledStop {
        lease_id: lease.into(),
        operation_id: "pending-stalled-stop".into(),
        request_fingerprint: "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f"
            .into(),
        contract_version: 1,
    };
    stored.pending_stalled_stop = Some(journal.clone());
    let cached = cached_stray_connection(lease, StoredConnectionKind::DynamicWarm);
    stored.saved_connection = Some(cached.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap(1_700_000_000).await.unwrap();
    for (state, id, status, native) in [
        (OperationState::NotFound, None, None, TunnelStatus::Running),
        (
            OperationState::Applied,
            Some("other-lease"),
            Some(LeaseStatus::Failed),
            TunnelStatus::Stopped,
        ),
        (
            OperationState::Applied,
            Some(lease),
            Some(LeaseStatus::Connected),
            TunnelStatus::Stopped,
        ),
        (
            OperationState::Terminal,
            Some(lease),
            Some(LeaseStatus::Released),
            TunnelStatus::Running,
        ),
    ] {
        *tunnel.status.lock().unwrap() = native;
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                lease_id: id.map(str::to_owned),
                lease_status: status,
                cancel_requested: false,
                invalidated_lease_ids: None,
                ..cleanup_reconciliation(state)
            });
        assert!(core.start(options(), 1_700_000_100).await.is_err());
        assert!(core.start_saved_stray_offline(1_700_000_099).await.is_err());
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.starts.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        let persisted = store.load().unwrap().unwrap();
        assert_eq!(persisted.pending_stalled_stop.as_ref(), Some(&journal));
        assert_eq!(persisted.saved_connection.as_ref(), Some(&cached));
    }
    // Reject an exact but stale panel reply if another operation replaced its journal.
    *tunnel.status.lock().unwrap() = TunnelStatus::Stopped;
    let mut successor = journal.clone();
    successor.operation_id = "new-stop".into();
    api.hold_reconcile.store(true, Ordering::SeqCst);
    // Consume earlier fixture notifications before waiting for this request.
    api.reconcile_seen.notified().await;
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(OperationReconcileResponse {
            lease_id: Some(lease.into()),
            lease_status: Some(LeaseStatus::Released),
            cancel_requested: false,
            invalidated_lease_ids: None,
            ..cleanup_reconciliation(OperationState::Terminal)
        });
    let (result, ()) = tokio::join!(core.retry_pending_stop_cleanup(), async {
        api.reconcile_seen.notified().await;
        let mut changed = store.load().unwrap().unwrap();
        changed.pending_stalled_stop = Some(successor.clone());
        store.save(&changed).unwrap();
        api.release_reconcile.notify_one();
    });
    assert!(result.is_err());
    let saved = store.load().unwrap().unwrap();
    assert_eq!(saved.pending_stalled_stop, Some(successor));
    assert_eq!(saved.saved_connection, Some(cached));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn stalled_stop_reconcile_polls_nonterminal_completes_only_terminal_lease_and_blocks_active()
{
    const OPERATION_ID: &str = "22222222-2222-4222-8222-222222222222";
    const LEASE_ID: &str = "11111111-1111-4111-8111-111111111111";
    const FINGERPRINT: &str = "9808141ba59407c91cb5e3b96c4b2051387fe876297dcbacde665c5b656d179f";
    for (operation_state, lease_status, expected) in [
        (OperationState::Pending, Some(LeaseStatus::Issued), "poll"),
        (
            OperationState::Applying,
            Some(LeaseStatus::Connected),
            "poll",
        ),
        (
            OperationState::Compensating,
            Some(LeaseStatus::Connected),
            "poll",
        ),
        (OperationState::Applied, Some(LeaseStatus::Issued), "block"),
        (
            OperationState::Applied,
            Some(LeaseStatus::Failed),
            "complete",
        ),
        (
            OperationState::Terminal,
            Some(LeaseStatus::Connected),
            "block",
        ),
        (
            OperationState::Terminal,
            Some(LeaseStatus::Released),
            "complete",
        ),
        (OperationState::Cancelled, None, "block"),
        (
            OperationState::Cancelled,
            Some(LeaseStatus::Failed),
            "complete",
        ),
    ] {
        let api = Arc::new(MockApi::new(0));
        *api.bootstrap_connection.lock().unwrap() = Some(connection(LEASE_ID));
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                stop_acceptance: None,
                api_version: ApiVersion::V1,
                request_id: "stalled-stop-reconcile".to_string(),
                state: operation_state,
                cancel_requested: false,
                invalidated_lease_ids: None,
                previous_warm_releases_unknown: false,
                lease_id: lease_status.map(|_| LEASE_ID.to_string()),
                lease_status,
                retry_count: 2,
                next_attempt_at: None,
            });
        let mut stored = auth();
        stored.pending_stalled_stop = Some(StoredPendingStalledStop {
            operation_id: OPERATION_ID.to_string(),
            lease_id: LEASE_ID.to_string(),
            contract_version: 1,
            request_fingerprint: FINGERPRINT.to_string(),
        });
        let store = Arc::new(MemoryStore::new(stored));
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap(1_700_000_000).await.unwrap();

        let result = core.reconcile_pending_operation_for_retry().await;

        match expected {
            "poll" => assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Rejected {
                    ref code,
                    retry_after_seconds: Some(5),
                    ..
                })) if code == "operation_in_progress"
            )),
            "block" => assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Rejected { ref code, .. }))
                    if code == "connection_stall_not_recyclable"
            )),
            "complete" => {
                result.unwrap();
                assert_eq!(
                    core.state().await.connection.unwrap().status,
                    lease_status.unwrap()
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .pending_stalled_stop
                .is_none(),
            expected == "complete",
            "state={operation_state:?} status={lease_status:?}"
        );
        let reconciliations = api.reconcile_requests.lock().unwrap();
        assert_eq!(reconciliations.len(), 1);
        assert_eq!(reconciliations[0].operation_id, OPERATION_ID);
        assert_eq!(
            reconciliations[0].kind,
            nelomai_contracts::OperationKind::StalledStop
        );
        assert_eq!(reconciliations[0].contract_version, 1);
        assert_eq!(reconciliations[0].request_fingerprint, FINGERPRINT);
        assert!(!reconciliations[0].cancel_if_absent);
    }
}

#[async_trait]
impl support::TestAuthApi for MockApi {
    async fn refresh(&self, _refresh_token: &str) -> Result<TokenResponse, CoreApiError> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.refresh_completions.fetch_add(1, Ordering::SeqCst);
        Ok(token_response("fresh-access", "fresh-refresh"))
    }
}

// Exercise negotiated desktop Stop on supported hosts, and the already-frozen
// journal/replay path on other hosts.
async fn frozen_async_desktop_stop() -> (
    PairCore,
    Arc<MockApi>,
    Arc<PairRuntime>,
    Arc<DesktopPairTunnel>,
    serde_json::Value,
) {
    let (core, api, store, tunnel, _) = missing_desktop_reserve().await;
    core.finish_start_attempt();
    store
        .value
        .lock()
        .unwrap()
        .desktop_redundancy
        .as_mut()
        .unwrap()
        .session
        .async_stop_v1 = true;
    core.stop_locally().await.unwrap();
    let mut journal = serde_json::to_value(store.value.lock().unwrap().clone()).unwrap();
    if cfg!(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos"
    )) {
        assert_eq!(
            journal["desktop_redundancy"]["stop"]["background_cleanup"],
            true
        );
    } else {
        journal["desktop_redundancy"]["stop"]["background_cleanup"] = true.into();
    }
    *store.value.lock().unwrap() =
        serde_json::from_value(journal).expect("load negotiated Stop journal");
    let pending = store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .clone()
        .unwrap();
    let mut stopped = connection(&pending.lease_id);
    stopped.session_id = pending.redundant_session_id.clone();
    let response = serde_json::json!({
        "api_version": "1", "request_id": "accepted-stop", "connection": stopped,
        "stop_acceptance": { "operation_id": pending.operation_id, "session_id": pending.redundant_session_id,
            "lease_id": pending.lease_id, "accepted": true, "cleanup_pending": true }
    });
    (
        core.with_retry_policy(RetryPolicy::new(Vec::new())),
        api,
        store,
        tunnel,
        response,
    )
}

#[tokio::test(start_paused = true)]
async fn desktop_async_stop_acceptance_releases_local_ownership_without_faking_cleanup() {
    for (cleanup_pending, session_present) in [(true, true), (true, false), (false, false)] {
        let (core, api, store, tunnel, mut response) = frozen_async_desktop_stop().await;
        response["stop_acceptance"]["cleanup_pending"] = cleanup_pending.into();
        if !session_present {
            response["connection"]["session_id"] = serde_json::Value::Null;
        }
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(response.clone());
        let stopped = core.stop().await.unwrap();
        assert_eq!(
            stopped.session_id.as_deref(),
            response["connection"]["session_id"].as_str()
        );
        assert_eq!(stopped.status, LeaseStatus::Issued);
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(core.state().await.connection.is_none());
        assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
        assert!(!core.local_stop_pending_cleanup().await);
        let saved = store.value.lock().unwrap().clone();
        assert!(saved.pending_compensation_stop.is_none() && saved.desktop_redundancy.is_none());
        assert_eq!(
            serde_json::to_value(&api.redundant_stop_requests.lock().unwrap()[0]).unwrap()
                ["background_cleanup"],
            true
        );
        let old_operation = response["stop_acceptance"]["operation_id"]
            .as_str()
            .unwrap();
        let epoch = core.begin_start_attempt();
        core.desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_002,
            true,
            epoch,
        )
        .await
        .unwrap();
        core.finish_start_attempt();
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 1);
        assert_ne!(
            store
                .value
                .lock()
                .unwrap()
                .desktop_redundancy
                .as_ref()
                .unwrap()
                .start_operation_id,
            old_operation
        );
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_async_stop_rejects_foreign_or_missing_acceptance_and_retains_exact_journal() {
    for wrong in [
        "operation_id",
        "session_id",
        "lease_id",
        "accepted",
        "missing",
        "connection_lease",
        "malformed",
        "native_close",
    ] {
        let (core, api, store, tunnel, mut response) = frozen_async_desktop_stop().await;
        if wrong == "native_close" {
            tunnel.fail_pair_close.store(true, Ordering::SeqCst);
        } else if wrong == "malformed" {
            response["stop_acceptance"]["accepted"] = "true".into();
        } else if wrong == "connection_lease" {
            response["connection"]["lease_id"] = "cccccccc-0000-4000-8000-000000000003".into();
        } else if wrong == "missing" {
            response.as_object_mut().unwrap().remove("stop_acceptance");
        } else if wrong == "accepted" {
            response["stop_acceptance"][wrong] = false.into();
        } else {
            response["stop_acceptance"][wrong] = "cccccccc-0000-4000-8000-000000000003".into();
        }
        let before = store.value.lock().unwrap().clone();
        api.async_stop_responses.lock().unwrap().push_back(response);
        assert!(core.stop().await.is_err(), "{wrong}");
        assert_eq!(core.state().await.phase, Phase::Stopping);
        assert_eq!(*store.value.lock().unwrap(), before, "{wrong}");
        if wrong == "native_close" {
            assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn accepted_stop_replay_uses_receipt_scope_after_the_lease_is_reused() {
    let (core, api, store, _, mut response) = frozen_async_desktop_stop().await;
    let stopped_session = response["stop_acceptance"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    response["connection"]["session_id"] = "cccccccc-0000-4000-8000-000000000003".into();
    response["connection"]["status"] = "issued".into();
    api.async_stop_responses.lock().unwrap().push_back(response);

    let stopped = core.stop().await.unwrap();
    assert_eq!(
        stopped.session_id.as_deref(),
        Some(stopped_session.as_str())
    );
    assert_eq!(core.state().await.phase, Phase::Ready);
    let stored = store.value.lock().unwrap();
    assert!(stored.pending_compensation_stop.is_none());
    assert!(stored.desktop_redundancy.is_none());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn blocking_stop_accepts_only_a_completed_receipt_for_the_original_scope() {
    for (cleanup_pending, correct_session, warm_pinned) in [
        (true, true, false),
        (false, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let (core, api, store, _, mut response) = frozen_async_desktop_stop().await;
        {
            let mut stored = store.value.lock().unwrap();
            stored
                .pending_compensation_stop
                .as_mut()
                .unwrap()
                .background_cleanup = false;
            stored
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .stop
                .as_mut()
                .unwrap()
                .background_cleanup = false;
            if warm_pinned {
                stored
                    .pending_compensation_stop
                    .as_mut()
                    .unwrap()
                    .accept_warm = false;
                stored
                    .desktop_redundancy
                    .as_mut()
                    .unwrap()
                    .stop
                    .as_mut()
                    .unwrap()
                    .retain_active_peer = false;
            }
        }
        let old_session = response["stop_acceptance"]["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        response["stop_acceptance"]["cleanup_pending"] = cleanup_pending.into();
        if warm_pinned {
            response["connection"]["session_id"] = serde_json::Value::Null;
            response["connection"]["status"] = "warm".into();
            response["connection"]["pinned"] = true.into();
        } else {
            response["connection"]["session_id"] = "cccccccc-0000-4000-8000-000000000003".into();
            response["connection"]["status"] = "issued".into();
        }
        if !correct_session {
            response["stop_acceptance"]["session_id"] =
                response["connection"]["session_id"].clone();
        }
        api.async_stop_responses.lock().unwrap().push_back(response);

        let result = core.stop().await;
        let requests = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].background_cleanup);
        if warm_pinned {
            assert!(!requests[0].retain_active_peer);
        }
        assert_eq!(requests[0].session_id, old_session);
        let stored = store.value.lock().unwrap();
        if !cleanup_pending && correct_session {
            assert_eq!(
                result.unwrap().session_id.as_deref(),
                (!warm_pinned).then_some(old_session.as_str())
            );
            assert!(stored.pending_compensation_stop.is_none());
            assert!(stored.desktop_redundancy.is_none());
        } else {
            assert!(result.is_err());
            assert!(stored.pending_compensation_stop.is_some());
            assert!(stored.desktop_redundancy.is_some());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_async_stop_lost_ack_and_storage_failure_replay_frozen_request_after_reload() {
    let (core, api, store, tunnel, response) = frozen_async_desktop_stop().await;
    api.redundant_stop_responses
        .lock()
        .unwrap()
        .push_back(Err(CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "lost ACK".into(),
            retry_after_seconds: Some(1),
        }));
    assert!(core.stop().await.is_err());
    let before = store.value.lock().unwrap().clone();
    // Restart from the exact persisted journal; negotiation may no longer be advertised.
    let mut journal = serde_json::to_value(&before).unwrap();
    journal["desktop_redundancy"]["session"]["async_stop_v1"] = false.into();
    *store.value.lock().unwrap() = serde_json::from_value(journal).unwrap();
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let restarted = PairCore::new(
        api.clone(),
        store.clone(),
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    api.async_stop_responses
        .lock()
        .unwrap()
        .push_back(response.clone());
    store.reject_next_save.store(true, Ordering::SeqCst);
    assert!(restarted.stop().await.is_err());
    assert!(store
        .value
        .lock()
        .unwrap()
        .pending_compensation_stop
        .is_some());
    api.async_stop_responses.lock().unwrap().push_back(response);
    store.lose_next_save_ack.store(true, Ordering::SeqCst);
    restarted.stop().await.unwrap();
    assert_eq!(restarted.state().await.phase, Phase::Ready);
    let requests = api.redundant_stop_requests.lock().unwrap();
    assert!(requests.len() >= 3);
    assert!(requests.iter().all(|request| request == &requests[0]));
    assert_eq!(
        serde_json::to_value(&requests[0]).unwrap()["background_cleanup"],
        true
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn reconstructed_frozen_stop_does_not_clear_a_singleton_projected_by_bootstrap() {
    let (_, api, store, tunnel, mut reply) = frozen_async_desktop_stop().await;
    let pending = {
        let mut state = store.value.lock().unwrap();
        let stop = state
            .desktop_redundancy
            .as_mut()
            .unwrap()
            .stop
            .as_mut()
            .unwrap();
        stop.background_cleanup = false;
        stop.retain_active_peer = false;
        let pending = state.pending_compensation_stop.as_mut().unwrap();
        pending.accept_warm = false;
        pending.clone()
    };
    let mut successor = connection(&pending.lease_id);
    successor.pinned = true;
    reply["connection"] = serde_json::to_value(&successor).unwrap();
    reply["stop_acceptance"]["cleanup_pending"] = false.into();
    *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
    api.async_stop_responses.lock().unwrap().push_back(reply);
    tunnel.commands.lock().unwrap().clear();
    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let core = PairCore::new(
        api.clone(),
        store.clone(),
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    core.bootstrap_without_refresh(1_700_000_000).await.unwrap();
    let local = core.stop_locally().await.unwrap();
    assert_eq!(local, successor);
    core.retry_pending_stop_cleanup().await.unwrap();
    assert!(!tunnel
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|command| command == "stop_pair"));
    assert_eq!(core.state().await.connection, Some(successor));
    let state = store.value.lock().unwrap();
    assert!(state.desktop_redundancy.is_none() && state.pending_compensation_stop.is_none());
    let requests = api.redundant_stop_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert_eq!(
        Some(requests[0].session_id.as_str()),
        pending.redundant_session_id.as_deref()
    );
    assert!(!requests[0].retain_active_peer && !requests[0].background_cleanup);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn accepted_previous_stop_with_unknown_write_does_not_stop_the_bootstrap_successor() {
    use nelomai_client_storage::{
        RuntimePaths, RuntimeRecordOwner, RuntimeStateStore, RuntimeStateV1,
    };

    struct StopRecord {
        inner: Arc<PairRuntime>,
        arm: AtomicBool,
        committed: bool,
        reject_readback: AtomicBool,
    }

    impl RuntimeStateStore for StopRecord {
        fn paths(&self) -> &RuntimePaths {
            self.inner.paths()
        }

        fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
            if self.reject_readback.swap(false, Ordering::SeqCst) {
                return Err(StorageError::RecoveryRequired(
                    "stop record read unavailable",
                ));
            }
            self.inner.load()
        }

        fn save(&self, value: &RuntimeStateV1) -> Result<(), StorageError> {
            if value.pending_compensation_stop.is_none() && self.arm.swap(false, Ordering::SeqCst) {
                if self.committed {
                    self.inner.save(value)?;
                }
                self.reject_readback.store(true, Ordering::SeqCst);
                return Err(StorageError::RecoveryRequired(
                    "stop record write unconfirmed",
                ));
            }
            self.inner.save(value)
        }
    }

    for committed in [true, false] {
        let (_, api, store, tunnel, mut reply) = frozen_async_desktop_stop().await;
        {
            let mut stored = store.value.lock().unwrap();
            let stop = stored
                .desktop_redundancy
                .as_mut()
                .unwrap()
                .stop
                .as_mut()
                .unwrap();
            stop.retain_active_peer = false;
            stored
                .pending_compensation_stop
                .as_mut()
                .unwrap()
                .accept_warm = false;
        }
        let mut successor = connection(reply["stop_acceptance"]["lease_id"].as_str().unwrap());
        successor.pinned = true;
        reply["connection"] = serde_json::to_value(&successor).unwrap();
        *api.bootstrap_connection.lock().unwrap() = Some(successor.clone());
        api.async_stop_responses
            .lock()
            .unwrap()
            .push_back(reply.clone());

        let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
        let owner = Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(MemoryStore::new(auth())),
            local.clone(),
        ));
        let record = RuntimeRecordOwner::new(StopRecord {
            inner: store.clone(),
            arm: AtomicBool::new(true),
            committed,
            reject_readback: AtomicBool::new(false),
        });
        let core = nelomai_client_core::ClientCore::new(
            api.clone(),
            Arc::new(record.operational()),
            owner,
            local,
            Arc::new(MemoryLogger::default()),
        );
        core.bootstrap_without_refresh(1_700_000_000).await.unwrap();
        assert_eq!(core.stop_locally().await.unwrap(), successor);
        assert!(matches!(
            core.retry_pending_stop_cleanup_guarded(None, || true).await,
            Err(CoreError::Storage)
        ));
        assert_eq!(core.has_pending_stop_cleanup().unwrap(), !committed);
        {
            let saved = store.value.lock().unwrap();
            assert_eq!(saved.desktop_redundancy.is_none(), committed);
        }
        if !committed {
            api.async_stop_responses.lock().unwrap().push_back(reply);
        }

        // Application's desktop worker may infer a Stop in this phase if
        // the journal is absent. The old receipt supplies no such authority.
        if core.has_pending_stop_cleanup().unwrap() || core.state().await.phase == Phase::Stopping {
            let _ = core.retry_pending_stop_cleanup_guarded(None, || true).await;
        }
        assert_eq!(
            api.stop_calls.load(Ordering::SeqCst),
            0,
            "committed={committed}"
        );
        assert_eq!(core.state().await.connection, Some(successor));
        assert_eq!(core.state().await.phase, Phase::Ready);
        assert!(!core.has_pending_stop_cleanup().unwrap());
        let stops = api.redundant_stop_requests.lock().unwrap();
        assert_eq!(stops.len(), if committed { 1 } else { 2 });
        assert!(stops.iter().all(|stop| stop == &stops[0]));
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_async_stop_clears_only_saved_members_of_the_retired_pair() {
    for same_pair in [true, false] {
        let (core, api, store, _, response) = frozen_async_desktop_stop().await;
        let saved = StoredConnection {
            lease_id: if same_pair {
                response["stop_acceptance"]["lease_id"]
                    .as_str()
                    .unwrap()
                    .into()
            } else {
                "cccccccc-0000-4000-8000-000000000003".into()
            },
            pool_id: None,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probe_url: None,
            kind: StoredConnectionKind::Pinned,
            configuration: awg3_configuration("old-pinned"),
            valid_until_unix: None,
        };
        {
            let mut journal = store.value.lock().unwrap();
            journal.saved_connection = Some(saved.clone());
            journal.pinned_connection = Some(saved.clone());
        }
        api.async_stop_responses.lock().unwrap().push_back(response);
        core.stop().await.unwrap();
        let journal = store.value.lock().unwrap();
        assert_eq!(
            journal.saved_connection,
            (!same_pair).then_some(saved.clone())
        );
        assert_eq!(journal.pinned_connection, (!same_pair).then_some(saved));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unreachable_probes_retry_with_fresh_operation_and_keep_validation_terminal() {
    assert_eq!(
        classify_recovery(
            "probe_targets_unreachable",
            RecoveryPolicyContext::default()
        ),
        RecoveryDecision::RetryNewOperation,
    );
    for code in [
        "invalid_probe_results",
        "invalid_probe_result",
        "invalid_candidate",
        "request_fingerprint_mismatch",
    ] {
        assert_eq!(
            classify_recovery(code, RecoveryPolicyContext::default()),
            RecoveryDecision::Terminal
        );
    }
    let api = Arc::new(MockApi::new(0));
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::from(
            nelomai_client_api::ClientApiError::Api {
                status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                request_id: "unreachable-probes".to_string(),
                code: "probe_targets_unreachable".to_string(),
                message: "No server answered the probes".to_string(),
                retry_after_seconds: None,
            },
        ));
    let store = Arc::new(MemoryStore::new(auth()));
    let core = support::core(
        api.clone(),
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(core
        .connection_intent_attempt(options(), 1_700_000_000)
        .await
        .is_err());
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
    core.connection_intent_attempt(options(), 1_700_000_005)
        .await
        .unwrap();
    {
        let ids = api.operation_ids.lock().unwrap();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    assert_eq!(core.state().await.phase, Phase::Connected);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn cancel_replay_removes_only_proven_leases_or_uses_the_legacy_fallback() {
    for (reply_lease, status) in [
        (None, None),
        (Some("new-lease"), Some(LeaseStatus::Released)),
        (Some("new-lease"), Some(LeaseStatus::Warm)),
    ] {
        let mut stored = auth();
        let mut pending = pending_redundant_cleanup();
        pending.native_start_attempted = Some(false);
        stored.pending_start = Some(pending.clone());
        let pinned = cached_stray_connection("previous-pinned-lease", StoredConnectionKind::Pinned);
        let warm =
            cached_stray_connection("previous-warm-lease", StoredConnectionKind::DynamicWarm);
        stored.pinned_connection = Some(pinned.clone());
        stored.saved_connection = Some(warm.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.reconcile_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Retryable);
        let tunnel = Arc::new(MemoryTunnel::default());
        let make_core = || {
            support::core(
                api.clone(),
                store.clone(),
                tunnel.clone(),
                Arc::new(MemoryLogger::default()),
            )
            .with_retry_policy(RetryPolicy::new(Vec::new()))
        };
        let core = make_core();
        assert!(matches!(
            core.retry_pending_stop_cleanup().await,
            Err(CoreError::Api(CoreApiError::Retryable))
        ));
        let waiting = store.load().unwrap().unwrap();
        assert_eq!(waiting.pending_start, Some(pending.clone()));
        assert_eq!(waiting.pinned_connection, Some(pinned.clone()));
        assert_eq!(waiting.saved_connection, Some(warm));
        drop(core);
        let core = make_core();
        assert!(matches!(
            core.start_saved_stray_offline(1_700_000_001).await,
            Err(CoreError::SavedConnectionUnavailable)
        ));

        let mut cancelled: OperationReconcileResponse = serde_json::from_str(
            r#"{
                "api_version": "1",
                "request_id": "legacy-panel",
                "state": "cancelled",
                "cancel_requested": true,
                "lease_id": null,
                "lease_status": null,
                "retry_count": 0,
                "next_attempt_at": null
            }"#,
        )
        .unwrap();
        cancelled.lease_id = reply_lease.map(str::to_string);
        cancelled.lease_status = status;
        // Older panels omit the allocation proof. With an unknown remote
        // lease this response could also describe accepted detached cleanup.
        api.reconcile_responses.lock().unwrap().push_back(cancelled);
        assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
        let resolved = store.load().unwrap().unwrap();
        assert!(resolved.pending_start.is_none());
        assert!(resolved.saved_connection.is_none());
        assert_eq!(resolved.pinned_connection, reply_lease.map(|_| pinned));
        assert_eq!(api.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0].operation_id, pending.operation_id);
        assert!(requests[0].cancel_if_absent);
    }
}

#[tokio::test]
#[cfg(not(target_os = "android"))]
async fn cancelled_start_invalidates_the_released_warm_peer_and_keeps_the_other_peer() {
    let mut stored = auth();
    let mut journal = serde_json::to_value(pending_redundant_cleanup()).unwrap();
    journal
        .as_object_mut()
        .unwrap()
        .remove("native_start_attempted");
    let pending: StoredPendingStart = serde_json::from_value(journal).unwrap();
    assert_eq!(pending.native_start_attempted, None);
    assert!(!pending.refresh_probes_on_retry);
    stored.pending_start = Some(pending);
    let released =
        cached_stray_connection("released-warm-lease", StoredConnectionKind::DynamicWarm);
    let mut pinned =
        cached_stray_connection("unrelated-pinned-lease", StoredConnectionKind::Pinned);
    pinned.valid_until_unix = None;
    stored.saved_connection = Some(released);
    stored.pinned_connection = Some(pinned.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let mut reply =
        serde_json::to_value(cleanup_reconciliation(OperationState::Cancelled)).unwrap();
    reply["invalidated_lease_ids"] = serde_json::json!(["released-warm-lease"]);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(serde_json::from_value(reply).unwrap());
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api,
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    let stored = store.load().unwrap().unwrap();
    assert!(stored.pending_start.is_none());
    assert!(stored.saved_connection.is_none());
    assert_eq!(stored.pinned_connection, Some(pinned));
    assert_eq!(
        core.start_saved_stray_offline(1_700_000_001).await.unwrap(),
        "unrelated-pinned-lease"
    );
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn retired_desktop_start_replay_keeps_the_barrier_until_it_reconciles() {
    let (core, api, store, _) = desktop_pair_fixture();
    let mut pending = pending_redundant_cleanup();
    pending.native_start_attempted = Some(false);
    pending.cancel_operation_id = None;
    {
        let mut data = store.value.lock().unwrap();
        data.pending_start = Some(pending.clone());
        data.saved_connection = Some(cached_stray_connection(
            "released-warm-lease",
            StoredConnectionKind::DynamicWarm,
        ));
    }
    for _ in 0..2 {
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: "connection_no_longer_active".into(),
                message: "Start was retired on the panel".into(),
                retry_after_seconds: None,
            });
    }
    api.reconcile_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    let mut receipt = cleanup_reconciliation(OperationState::Terminal);
    receipt.cancel_requested = false;
    receipt.invalidated_lease_ids = Some(vec!["released-warm-lease".into()]);
    api.reconcile_responses.lock().unwrap().push_back(receipt);

    for failed_lookup in [true, false] {
        let epoch = core.begin_start_attempt();
        let result = core
            .desktop_connection_intent_attempt_with_cancellation_epoch(
                options(),
                1_700_000_000,
                true,
                epoch,
            )
            .await;
        core.finish_start_attempt();
        if failed_lookup {
            assert!(
                matches!(result, Err(CoreError::Api(CoreApiError::Retryable))),
                "{result:?}"
            );
            assert_eq!(
                store.value.lock().unwrap().pending_start.as_ref(),
                Some(&pending)
            );
        } else {
            assert!(
                matches!(result, Err(CoreError::Api(CoreApiError::Rejected {code, ..}))
                if code == "connection_no_longer_active")
            );
            assert!(store.value.lock().unwrap().pending_start.is_none());
            assert!(store.value.lock().unwrap().saved_connection.is_none());
        }
        assert!(matches!(
            core.start_saved_stray_offline(1_700_000_001).await,
            Err(CoreError::SavedConnectionUnavailable)
        ));
    }
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert!(!requests[0].cancel_if_absent);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn failed_auth_refresh_after_replayed_desktop_start_keeps_the_offline_barrier() {
    let (_, api, store, tunnel) = desktop_pair_fixture();
    let mut pending = pending_redundant_cleanup();
    pending.native_start_attempted = Some(false);
    pending.cancel_operation_id = None;
    {
        let mut data = store.value.lock().unwrap();
        data.pending_start = Some(pending.clone());
        data.saved_connection = Some(cached_stray_connection(
            "warm-release-with-lost-reply",
            StoredConnectionKind::DynamicWarm,
        ));
    }
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Unauthorized);
    let local = nelomai_client_core::CoreLocalStop::new(tunnel);
    let core = PairCore::new(
        api.clone(),
        store.clone(),
        Arc::new(support::TestOwner::new(
            api.clone(),
            Arc::new(FailingSaveStore::new(auth())),
            local.clone(),
        )),
        local,
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    let result = core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await;
    core.finish_start_attempt();

    assert!(matches!(result, Err(CoreError::Storage)), "{result:?}");
    assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert_eq!(
        store.value.lock().unwrap().pending_start.as_ref(),
        Some(&pending)
    );
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
}

#[cfg(not(target_os = "android"))]
fn guarded_pair_fixture() -> (
    PairCore,
    Arc<MockApi>,
    Arc<PairRuntime>,
    Arc<DesktopPairTunnel>,
) {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    tunnel
        .legacy
        .killswitch_supported
        .store(true, Ordering::SeqCst);
    tunnel
        .legacy
        .killswitch_enforced
        .store(true, Ordering::SeqCst);
    core.set_killswitch_preference(true);
    (core, api, store, tunnel)
}

#[cfg(not(target_os = "android"))]
async fn pair_attempt(
    core: &PairCore,
    probes: Vec<ProbeResult>,
    now: i64,
) -> Result<Connection, CoreError> {
    let epoch = core.begin_start_attempt();
    let result = core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            ConnectOptions {
                probes,
                ..options()
            },
            now,
            true,
            epoch,
        )
        .await;
    core.finish_start_attempt();
    result
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn pending_pair_replays_after_killswitch_timeout_without_replacing_the_operation() {
    for allocated in [false, true] {
        for (state, cancel_requested) in [
            (OperationState::Applying, false),
            (OperationState::Compensating, false),
            (OperationState::Pending, true),
            (OperationState::Pending, false),
        ] {
            let (core, api, store, tunnel) = guarded_pair_fixture();
            let mut blocked = reserve_probe("blocked");
            blocked[0].latency_ms = None;
            blocked[0].failure_code = Some(nelomai_contracts::ProbeFailureCode::Timeout);
            api.start_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Rejected {
                    code: "connection_retryable".into(),
                    message: "pending".into(),
                    retry_after_seconds: Some(2),
                });
            assert!(pair_attempt(&core, blocked.clone(), 1_700_000_000)
                .await
                .is_err());
            let original = store.value.lock().unwrap().pending_start.clone().unwrap();
            assert!(!original.refresh_probes_on_retry);
            *tunnel.legacy.killswitch_status_error.lock().unwrap() = Some("service_timeout");
            let Err(CoreError::Tunnel(code)) = pair_attempt(&core, blocked, 1_700_000_002).await
            else {
                panic!("expected a single service timeout");
            };
            assert_eq!(
                classify_recovery(&code, RecoveryPolicyContext::default()),
                RecoveryDecision::ReconcileThenRetry
            );
            *tunnel.legacy.killswitch_status_error.lock().unwrap() = None;
            api.reconcile_responses
                .lock()
                .unwrap()
                .push_back(OperationReconcileResponse {
                    cancel_requested,
                    lease_id: allocated.then(|| "primary".into()),
                    lease_status: allocated.then_some(LeaseStatus::Allocating),
                    ..cleanup_reconciliation(state)
                });
            let result = core.reconcile_pending_operation_for_retry().await;
            assert_eq!(
                result.is_ok(),
                state == OperationState::Pending && !cancel_requested,
                "{state:?} {cancel_requested} {result:?}"
            );
            assert_eq!(
                store.value.lock().unwrap().pending_start.as_ref(),
                Some(&original)
            );
            assert!(api
                .reconcile_requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| !r.cancel_if_absent));
            if result.is_err() {
                assert_eq!(api.start_requests.lock().unwrap().len(), 1);
                continue;
            }
            pair_attempt(&core, reserve_probe("fresh"), 1_700_000_010)
                .await
                .unwrap();
            let starts = api.start_requests.lock().unwrap();
            assert_eq!(starts.len(), 2);
            assert!(!starts[0].require_measured_selection);
            assert_eq!(starts[0], starts[1]);
            assert!(store.value.lock().unwrap().pending_start.is_none());
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn guarded_pair_rejection_fences_the_unseen_start_before_a_measured_retry() {
    let (core, api, store, _) = guarded_pair_fixture();
    for _ in 0..2 {
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: "request_fingerprint_mismatch".into(),
                message: "panel declined unmeasured selection".into(),
                retry_after_seconds: None,
            });
    }
    api.reconcile_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Retryable);
    api.reconcile_responses.lock().unwrap().extend([
        OperationReconcileResponse {
            cancel_requested: false,
            ..cleanup_reconciliation(OperationState::NotFound)
        },
        cleanup_reconciliation(OperationState::Cancelled),
    ]);
    let mut blocked = reserve_probe("blocked");
    blocked[0].latency_ms = None;
    blocked[0].failure_code = Some(nelomai_contracts::ProbeFailureCode::Timeout);
    assert!(matches!(
        pair_attempt(&core, blocked, 1_700_000_000).await,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    let pending = store.value.lock().unwrap().pending_start.clone().unwrap();
    core.set_killswitch_preference(false);
    let Err(CoreError::Api(CoreApiError::Rejected { code, .. })) =
        pair_attempt(&core, reserve_probe("available"), 1_700_000_003).await
    else {
        panic!("expect a scheduled retry after the confirmed cancellation");
    };
    assert_eq!(
        classify_recovery(&code, RecoveryPolicyContext::default()),
        RecoveryDecision::RetryNewOperation,
    );
    assert_eq!(core.state().await.phase, Phase::ServerUnavailable);
    assert!(store.value.lock().unwrap().pending_start.is_none());
    {
        let checks = api.reconcile_requests.lock().unwrap();
        assert_eq!(checks.len(), 3);
        assert!(checks.iter().all(|r| r.operation_id == pending.operation_id
            && Some(&r.request_fingerprint) == pending.request_fingerprint.as_ref()));
        assert!(
            !checks[0].cancel_if_absent
                && !checks[1].cancel_if_absent
                && checks[2].cancel_if_absent
        );
    }
    pair_attempt(&core, reserve_probe("available"), 1_700_000_006)
        .await
        .unwrap();
    let starts = api.start_requests.lock().unwrap();
    assert_eq!(starts.len(), 3);
    assert_eq!(starts[0], starts[1]);
    assert_ne!(starts[2].operation_id, pending.operation_id);
    assert!(starts[2].require_measured_selection);
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn measured_pair_reconciles_rejected_probes_before_reusing_an_operation() {
    for (state, legacy) in [
        (OperationState::Terminal, false),
        (OperationState::Pending, false),
        (OperationState::Pending, true),
    ] {
        let (core, api, store, tunnel) = desktop_pair_fixture();
        api.start_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Rejected {
                code: "probe_targets_unreachable".into(),
                message: "no server answered".into(),
                retry_after_seconds: None,
            });
        let Err(CoreError::Api(CoreApiError::Rejected { code, .. })) =
            pair_attempt(&core, reserve_probe("expired"), 1_700_000_000).await
        else {
            panic!("expected retryable probe rejection");
        };
        assert_eq!(
            classify_recovery(&code, RecoveryPolicyContext::default()),
            RecoveryDecision::RetryAfter(2)
        );
        if legacy {
            store
                .value
                .lock()
                .unwrap()
                .pending_start
                .as_mut()
                .unwrap()
                .native_start_attempted = None;
        }
        let original = store.value.lock().unwrap().pending_start.clone().unwrap();
        let failed = state == OperationState::Terminal;
        if failed {
            *tunnel.legacy.status.lock().unwrap() = TunnelStatus::Failed;
        }
        api.reconcile_outcomes.lock().unwrap().extend([
            Err(CoreApiError::Retryable),
            Ok(OperationReconcileResponse {
                cancel_requested: false,
                invalidated_lease_ids: Some(vec![]),
                ..cleanup_reconciliation(state)
            }),
        ]);
        assert!(pair_attempt(&core, reserve_probe("retry"), 1_700_000_004)
            .await
            .is_err());
        assert_eq!(api.reconcile_requests.lock().unwrap().len(), 1);
        assert_eq!(
            tunnel.legacy.stops.load(Ordering::SeqCst),
            usize::from(failed)
        );
        assert_eq!(api.start_requests.lock().unwrap().len(), 1);
        assert_eq!(
            store.value.lock().unwrap().pending_start.as_ref(),
            Some(&original)
        );
        pair_attempt(&core, reserve_probe("fresh"), 1_700_000_009)
            .await
            .unwrap();
        let requests = api.start_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].operation_id == requests[1].operation_id,
            state == OperationState::Pending
        );
        assert_eq!(requests[1].probes, reserve_probe("fresh"));
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn guarded_probe_refresh_requires_terminal_reconciliation_before_new_pair() {
    for state in [
        OperationState::Terminal,
        OperationState::Pending,
        OperationState::NotFound,
    ] {
        assert_guarded_probe_refresh(state, true).await;
    }
    assert_guarded_probe_refresh(OperationState::Pending, false).await;
}

#[cfg(not(target_os = "android"))]
async fn assert_guarded_probe_refresh(state: OperationState, retained: bool) {
    let (core, api, store, tunnel) = guarded_pair_fixture();
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "stale_probe_result".into(),
            message: "expired".into(),
            retry_after_seconds: None,
        });
    let measured = reserve_probe("measured");
    assert!(pair_attempt(&core, measured, 1_700_000_000).await.is_err());
    let original = store.value.lock().unwrap().pending_start.clone().unwrap();
    assert!(original.refresh_probes_on_retry);
    let mut blocked = reserve_probe("blocked");
    blocked[0].latency_ms = None;
    blocked[0].failure_code = Some(nelomai_contracts::ProbeFailureCode::Timeout);
    let Err(CoreError::Api(CoreApiError::Rejected { code, .. })) =
        pair_attempt(&core, blocked.clone(), 1_700_000_003).await
    else {
        panic!("blocked refresh must keep the original journal");
    };
    assert_eq!(
        classify_recovery(&code, RecoveryPolicyContext::default()),
        RecoveryDecision::ReconcileThenRetry
    );
    let receipt = |state| OperationReconcileResponse {
        cancel_requested: false,
        invalidated_lease_ids: Some(vec![]),
        ..cleanup_reconciliation(state)
    };
    let needs_cancel = state != OperationState::Terminal;
    api.reconcile_outcomes.lock().unwrap().extend([
        Ok(receipt(OperationState::Compensating)),
        Ok(receipt(state)),
    ]);
    assert!(core.reconcile_pending_operation_for_retry().await.is_err());
    assert_eq!(
        store.value.lock().unwrap().pending_start.as_ref(),
        Some(&original)
    );
    assert_eq!(api.start_requests.lock().unwrap().len(), 1);
    if !retained {
        tunnel
            .legacy
            .killswitch_enforced
            .store(false, Ordering::SeqCst);
        core.set_killswitch_preference(false);
        core.reconcile_pending_operation_for_retry().await.unwrap();
        assert_eq!(
            store.value.lock().unwrap().pending_start.as_ref(),
            Some(&original)
        );
        api.reconcile_outcomes
            .lock()
            .unwrap()
            .push_back(Ok(receipt(OperationState::Pending)));
        pair_attempt(&core, reserve_probe("fresh"), 1_700_000_009)
            .await
            .unwrap();
        let requests = api.start_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].operation_id, original.operation_id);
        assert!(requests[1].require_measured_selection);
        assert_eq!(requests[1].probes, reserve_probe("fresh"));
        return;
    }
    if needs_cancel {
        api.reconcile_outcomes.lock().unwrap().extend([
            Err(CoreApiError::Retryable),
            Ok(cleanup_reconciliation(OperationState::Cancelled)),
        ]);
        assert!(core.reconcile_pending_operation_for_retry().await.is_err());
        let interrupted = store.value.lock().unwrap().pending_start.clone().unwrap();
        assert_eq!(interrupted.operation_id, original.operation_id);
        assert!(interrupted.cancel_operation_id.is_some());
    }
    core.reconcile_pending_operation_for_retry().await.unwrap();
    assert!(store.value.lock().unwrap().pending_start.is_none());
    {
        let checks = api.reconcile_requests.lock().unwrap();
        assert_eq!(checks.len(), if needs_cancel { 4 } else { 2 });
        for (index, request) in checks.iter().enumerate() {
            assert_eq!(request.operation_id, original.operation_id);
            assert_eq!(
                Some(&request.request_fingerprint),
                original.request_fingerprint.as_ref()
            );
            assert_eq!(request.cancel_if_absent, index >= 2);
        }
    }
    pair_attempt(&core, blocked, 1_700_000_009).await.unwrap();
    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].require_measured_selection);
    assert_ne!(requests[1].operation_id, original.operation_id);
    assert_ne!(
        requests[1].request_fingerprint,
        original.request_fingerprint
    );
    assert!(!requests[1].require_measured_selection);
    assert!(requests[1].probes.is_empty());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn ambiguous_redundant_start_retry_replays_exact_request_after_restart() {
    let (core, api, store, tunnel) = desktop_pair_fixture();
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "connection_retryable".into(),
            message: "configuration issuance is unconfirmed".into(),
            retry_after_seconds: Some(2),
        });
    let epoch = core.begin_start_attempt();
    let result = core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            ConnectOptions {
                probes: reserve_probe("first-candidate"),
                ..options()
            },
            1_700_000_000,
            true,
            epoch,
        )
        .await;
    assert!(matches!(
        result,
        Err(CoreError::Api(CoreApiError::Rejected { ref code, .. }))
            if code == "connection_retryable"
    ));
    drop(core);

    let local = nelomai_client_core::CoreLocalStop::new(tunnel.clone());
    let owner = Arc::new(support::TestOwner::new(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        local.clone(),
    ));
    let core = PairCore::new(
        api.clone(),
        store.clone(),
        owner,
        local,
        Arc::new(MemoryLogger::default()),
    );
    let epoch = core.begin_start_attempt();
    core.desktop_connection_intent_attempt_with_cancellation_epoch(
        ConnectOptions {
            probes: reserve_probe("later-candidate"),
            ..options()
        },
        1_700_000_002,
        true,
        epoch,
    )
    .await
    .unwrap();

    let requests = api.start_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    let state = store.value.lock().unwrap();
    assert!(state.pending_start.is_none());
    assert_eq!(
        state
            .desktop_redundancy
            .as_ref()
            .unwrap()
            .start_operation_id,
        requests[0].operation_id
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn stale_probe_on_redundant_start_replay_keeps_retired_warm_peer_behind_barrier() {
    let (core, api, store, _) = desktop_pair_fixture();
    let mut pending = pending_redundant_cleanup();
    pending.cancel_operation_id = None;
    pending.native_start_attempted = Some(false);
    {
        let mut data = store.value.lock().unwrap();
        data.pending_start = Some(pending.clone());
        data.saved_connection = Some(cached_stray_connection(
            "warm-release-with-lost-reply",
            StoredConnectionKind::DynamicWarm,
        ));
    }
    api.start_errors
        .lock()
        .unwrap()
        .push_back(CoreApiError::Rejected {
            code: "stale_probe_result".into(),
            message: "The server measurement expired".into(),
            retry_after_seconds: None,
        });
    let epoch = core.begin_start_attempt();
    let result = core
        .desktop_connection_intent_attempt_with_cancellation_epoch(
            options(),
            1_700_000_000,
            true,
            epoch,
        )
        .await;
    core.finish_start_attempt();
    assert!(
        matches!(result, Err(CoreError::Api(CoreApiError::Rejected {code, ..}))
        if code == "connection_retryable")
    );
    {
        let data = store.value.lock().unwrap();
        let journal = data.pending_start.as_ref().unwrap();
        assert_eq!(journal.operation_id, pending.operation_id);
        assert!(journal.refresh_probes_on_retry);
    }
    assert!(matches!(
        core.start_saved_stray_offline(1_700_000_001).await,
        Err(CoreError::SavedConnectionUnavailable)
    ));
}

#[cfg(not(target_os = "android"))]
#[tokio::test(start_paused = true)]
async fn retired_desktop_start_requires_cleanup_confirmation_before_replacing_the_journal() {
    for (state, status, requires_confirmation, settled) in [
        (OperationState::Applied, LeaseStatus::Warm, true, true),
        (OperationState::Applied, LeaseStatus::Warm, true, false),
        (OperationState::Terminal, LeaseStatus::Released, true, false),
        (OperationState::Terminal, LeaseStatus::Warm, false, true),
        (OperationState::Applied, LeaseStatus::Issued, true, true),
        (OperationState::Applied, LeaseStatus::Issued, true, false),
        (OperationState::Cancelled, LeaseStatus::Issued, true, true),
    ] {
        let mut stored = auth();
        let mut pending = pending_redundant_cleanup();
        pending.native_start_attempted = Some(false);
        pending.cancel_operation_id = None;
        stored.pending_start = Some(pending.clone());
        stored.saved_connection = Some(cached_stray_connection(
            "old-warm-lease",
            StoredConnectionKind::DynamicWarm,
        ));
        let pinned =
            cached_stray_connection("unrelated-pinned-lease", StoredConnectionKind::Pinned);
        stored.pinned_connection = Some(pinned.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.start_errors.lock().unwrap().extend([
            CoreApiError::Rejected {
                code: "connection_no_longer_active".into(),
                message: "The exact Start is already stopped".into(),
                retry_after_seconds: None,
            },
            CoreApiError::Retryable,
        ]);
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                lease_id: Some("retained-primary-lease".into()),
                lease_status: Some(status),
                cancel_requested: state == OperationState::Cancelled,
                invalidated_lease_ids: (!requires_confirmation)
                    .then(|| vec!["old-warm-lease".into()]),
                ..cleanup_reconciliation(state)
            });
        if requires_confirmation {
            api.reconcile_responses
                .lock()
                .unwrap()
                .push_back(OperationReconcileResponse {
                    lease_id: Some("retained-primary-lease".into()),
                    lease_status: Some(status),
                    ..cleanup_reconciliation(if settled {
                        OperationState::Cancelled
                    } else {
                        OperationState::Compensating
                    })
                });
        }
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        )
        .with_retry_policy(RetryPolicy::new(Vec::new()));

        if (state == OperationState::Terminal && !settled) || state == OperationState::Cancelled {
            let projection = api.reconcile_responses.lock().unwrap()[0].clone();
            api.reconcile_responses
                .lock()
                .unwrap()
                .push_front(projection);
            core.reconcile_pending_operation_for_retry().await.unwrap();
            assert_eq!(
                store.load().unwrap().unwrap().pending_start,
                Some(pending.clone())
            );
            let mut calls = api.reconcile_requests.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert!(!calls[0].cancel_if_absent);
            calls.clear();
        }
        let result = core.start_recovery_v2(options(), 1_700_000_000, true).await;
        if settled {
            assert!(matches!(
                result,
                Err(CoreError::Api(CoreApiError::Retryable))
            ));
        } else {
            assert!(
                matches!(result, Err(CoreError::Api(CoreApiError::Rejected { ref code, .. }))
                    if code == "operation_in_progress"),
                "{result:?}"
            );
            let stored = store.load().unwrap().unwrap();
            assert_eq!(stored.pending_start, Some(pending.clone()));
            assert_eq!(stored.pinned_connection, Some(pinned.clone()));
            assert!(matches!(
                core.start_saved_stray_offline(1_700_000_001).await,
                Err(CoreError::SavedConnectionUnavailable)
            ));
        }
        let ids = api.operation_ids.lock().unwrap();
        assert_eq!(ids.len(), if settled { 2 } else { 1 });
        assert_eq!(ids[0], pending.operation_id);
        if settled {
            assert_ne!(ids[0], ids[1]);
            let stored = store.load().unwrap().unwrap();
            assert_eq!(stored.pending_start.unwrap().operation_id, ids[1]);
            assert!(stored.saved_connection.is_none());
            assert_eq!(stored.pinned_connection, Some(pinned));
        }
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), if requires_confirmation { 2 } else { 1 });
        assert_eq!(requests[0].operation_id, ids[0]);
        assert!(!requests[0].cancel_if_absent);
        if requires_confirmation {
            let exact_cancel = &requests[1];
            assert!(exact_cancel.cancel_if_absent);
            assert_eq!(exact_cancel.operation_id, requests[0].operation_id);
            assert_eq!(
                exact_cancel.request_fingerprint,
                requests[0].request_fingerprint
            );
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn legacy_cancel_replay_retires_the_original_pinned_configuration_only() {
    for (projected, completed) in [
        ("reused-pinned-lease", true),
        ("different-live-lease", false),
    ] {
        let mut pending = pending_redundant_cleanup();
        pending.issued_lease_id = Some("reused-pinned-lease".into());
        let mut stored = auth();
        stored.pending_start = Some(pending.clone());
        stored.pinned_connection = Some(cached_stray_connection(
            "reused-pinned-lease",
            StoredConnectionKind::Pinned,
        ));
        let fixed = cached_stray_connection("unrelated-fixed-lease", StoredConnectionKind::Fixed);
        stored.saved_connection = Some(fixed.clone());
        let store = Arc::new(MemoryStore::new(stored));
        let api = Arc::new(MockApi::new(0));
        api.reconcile_responses
            .lock()
            .unwrap()
            .push_back(OperationReconcileResponse {
                lease_id: Some(projected.into()),
                lease_status: Some(LeaseStatus::Issued),
                ..cleanup_reconciliation(OperationState::Cancelled)
            });
        let core = support::core(
            api.clone(),
            store.clone(),
            Arc::new(MemoryTunnel::default()),
            Arc::new(MemoryLogger::default()),
        );

        let result = core.retry_pending_stop_cleanup().await;
        assert_eq!(result.is_ok(), completed, "{result:?}");
        let durable = store.load().unwrap().unwrap();
        assert_eq!(
            durable.pending_start,
            (!completed).then_some(pending.clone())
        );
        assert_eq!(durable.saved_connection, Some(fixed));
        if completed {
            assert!(durable.pinned_connection.is_none());
        }
        let requests = api.reconcile_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].cancel_if_absent);
        assert_eq!(requests[0].operation_id, pending.operation_id);
        assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
        assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn cancellation_of_legacy_panel_record_keeps_pinned_and_retires_untracked_warm_peer() {
    let mut stored = auth();
    stored.pending_start = Some(pending_redundant_cleanup());
    stored.saved_connection = Some(cached_stray_connection(
        "previous-warm-lease",
        StoredConnectionKind::DynamicWarm,
    ));
    let mut pinned =
        cached_stray_connection("unrelated-pinned-lease", StoredConnectionKind::Pinned);
    pinned.valid_until_unix = None;
    stored.pinned_connection = Some(pinned.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let mut reply =
        serde_json::to_value(cleanup_reconciliation(OperationState::Cancelled)).unwrap();
    reply["invalidated_lease_ids"] = serde_json::json!([]);
    reply["previous_warm_releases_unknown"] = serde_json::json!(true);
    api.reconcile_responses
        .lock()
        .unwrap()
        .push_back(serde_json::from_value(reply).unwrap());

    let core = support::core(
        api,
        store.clone(),
        Arc::new(MemoryTunnel::default()),
        Arc::new(MemoryLogger::default()),
    );
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    let resolved = store.load().unwrap().unwrap();
    assert!(resolved.pending_start.is_none());
    assert!(resolved.saved_connection.is_none());
    assert_eq!(resolved.pinned_connection, Some(pinned));
    assert_eq!(
        core.start_saved_stray_offline(1_700_000_001).await.unwrap(),
        "unrelated-pinned-lease"
    );
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn cancelled_start_with_legacy_journal_recovers_failed_ipc_and_native_stop() {
    let mut stored = auth();
    let pending = pending_redundant_cleanup();
    assert!(pending.native_start_attempted.is_none());
    stored.pending_start = Some(pending.clone());
    let store = Arc::new(MemoryStore::new(stored));
    let api = Arc::new(MockApi::new(0));
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.status_failures.store(1, Ordering::SeqCst);
    *tunnel.status.lock().unwrap() = TunnelStatus::Failed;
    let core = support::core(
        api.clone(),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    assert!(matches!(
        core.retry_pending_stop_cleanup().await,
        Err(CoreError::Tunnel(_))
    ));
    assert!(api.reconcile_requests.lock().unwrap().is_empty());
    assert_eq!(
        store.load().unwrap().unwrap().pending_start,
        Some(pending.clone())
    );
    assert!(core.retry_pending_stop_cleanup().await.unwrap().is_none());
    assert_eq!(tunnel.status().await.unwrap(), TunnelStatus::Stopped);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    assert!(store.load().unwrap().unwrap().pending_start.is_none());
    let requests = api.reconcile_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, pending.operation_id);
    assert!(requests[0].cancel_if_absent);
}

#[tokio::test(flavor = "current_thread")]
async fn negotiated_async_stop_reaches_native_owner_and_core_does_not_take_its_stop() {
    let api = Arc::new(MockApi::new(0));
    api.redundant_start.store(true, Ordering::SeqCst);
    api.async_stop_start.store(true, Ordering::SeqCst);
    let tunnel = Arc::new(MemoryTunnel::default());
    let core = support::core(
        api.clone(),
        Arc::new(MemoryStore::new(auth())),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );
    core.start_recovery_v2(options(), 1_700_000_000, true)
        .await
        .unwrap();
    assert!(tunnel.async_stop_supported.load(Ordering::SeqCst));
    tunnel.native_session_owned.store(true, Ordering::SeqCst);
    assert!(core.stop().await.is_err());
    assert_eq!(api.stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(api.redundant_stop_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn offline_reconnect_failure_must_remain_scoped() {
    let mut stored = auth();
    stored.saved_connection = Some(StoredConnection {
        lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
        pool_id: None,
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probe_url: Some("https://5a.example.test/probe".to_string()),
        kind: StoredConnectionKind::DynamicWarm,
        configuration: awg3_configuration("offline-secret"),
        valid_until_unix: Some(1_700_000_100),
    });
    let tunnel = Arc::new(MemoryTunnel::default());
    tunnel.metrics_supported.store(true, Ordering::SeqCst);
    tunnel.rebind_supported.store(true, Ordering::SeqCst);
    let store = Arc::new(MemoryStore::new(stored));
    let core = support::core(
        Arc::new(MockApi::new(0)),
        store.clone(),
        tunnel.clone(),
        Arc::new(MemoryLogger::default()),
    );

    tunnel.handshake_before_rebind.store(true, Ordering::SeqCst);
    core.start_saved_stray_offline(1_700_000_000).await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Connected);
    tunnel
        .handshake_before_rebind
        .store(false, Ordering::SeqCst);
    let error = core
        .start_saved_stray_offline(1_700_000_000)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        CoreError::Tunnel(code) if code == "tunnel_handshake_timeout"
    ));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    let state = core.state().await;
    assert_eq!(state.phase, Phase::Ready);
    assert!(state.connection.is_none());
    assert!(store.load().unwrap().unwrap().saved_connection.is_none());
    let attempts = tunnel.start_operations.lock().unwrap();
    assert_eq!(attempts.len(), 2);
    assert_ne!(attempts[0], attempts[1]);
    #[cfg(target_os = "android")]
    assert_eq!(
        *tunnel.rejected_start_operations.lock().unwrap(),
        vec![attempts[1].clone()]
    );
    #[cfg(not(target_os = "android"))]
    assert!(tunnel.rejected_start_operations.lock().unwrap().is_empty());
}

#[cfg(not(target_os = "android"))]
#[tokio::test(flavor = "current_thread")]
async fn desktop_single_replaces_only_a_rejected_warm_operation_once() {
    for rejections in 0..=2 {
        for (layer, route_mode) in [
            (Layer::Stray, RouteMode::Standalone),
            (Layer::Tic, RouteMode::ViaTak),
        ] {
            let old = "11111111-1111-4111-8111-111111111111";
            let mut state = auth();
            state.saved_connection = Some(StoredConnection {
                layer,
                route_mode,
                ..cached_stray_connection(old, StoredConnectionKind::DynamicWarm)
            });
            let api = Arc::new(MockApi::new(0));
            api.reject_stale_start.store(true, Ordering::SeqCst);
            for _ in 0..rejections {
                api.start_errors
                    .lock()
                    .unwrap()
                    .push_back(CoreApiError::Rejected {
                        code: "connection_no_longer_active".into(),
                        message: "retired".into(),
                        retry_after_seconds: None,
                    });
            }
            let store = Arc::new(MemoryStore::new(state));
            let core = support::core(
                api.clone(),
                store.clone(),
                Arc::new(MemoryTunnel::default()),
                Arc::new(MemoryLogger::default()),
            );
            let epoch = core.begin_start_attempt();
            let connection = core
                .desktop_connection_intent_attempt_with_cancellation_epoch(
                    ConnectOptions {
                        layer,
                        route_mode,
                        ..options()
                    },
                    1_700_000_001,
                    false,
                    epoch,
                )
                .await;
            core.finish_start_attempt();

            let requests = api.start_requests.lock().unwrap();
            assert_eq!(requests.len(), if rejections == 0 { 2 } else { 3 });
            assert_eq!(requests[0].recovery_contract_version, Some(1));
            assert_eq!(requests[0].operation_id, old);
            assert_eq!(requests[0].operation_id, requests[1].operation_id);
            if rejections > 0 {
                assert_ne!(requests[2].operation_id, old);
                assert_eq!(
                    requests[2].request_fingerprint,
                    requests[0].request_fingerprint
                );
            }
            if rejections == 2 {
                assert!(
                    matches!(connection, Err(CoreError::Api(CoreApiError::Rejected { code,.. })) if code=="connection_no_longer_active")
                );
            } else {
                assert_eq!(
                    connection.unwrap().lease_id,
                    requests.last().unwrap().operation_id
                );
                assert!(store.load().unwrap().unwrap().pending_start.is_none());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_acquire_refreshes_once_and_keeps_the_pending_operation() {
    for repeat in [false, true] {
        let (core, api, _, tunnel, member) = missing_desktop_reserve().await;
        api.desktop_acquire_errors
            .lock()
            .unwrap()
            .push_back(CoreApiError::Unauthorized);
        if repeat {
            api.desktop_acquire_errors
                .lock()
                .unwrap()
                .push_back(CoreApiError::Unauthorized);
        }
        queue_test_candidate(&api, &tunnel, member);
        let result = core.desktop_redundancy_tick(reserve_probe("token")).await;
        assert_eq!(api.refresh_calls.load(Ordering::SeqCst), 1);
        let requests = api.desktop_acquire_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        if repeat {
            assert!(matches!(result, Err(CoreError::SignedOut)));
        } else {
            assert!(result.unwrap().is_some());
        }
    }
}
