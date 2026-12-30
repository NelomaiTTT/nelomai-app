use crate::{
    commands::{CommandError, StartCommandResponse},
    diagnostics::{
        AppDiagnostics, ConnectionIntentDiagnosticActions, ConnectionIntentDiagnosticEvent,
        ConnectionIntentDiagnosticsEpisode, ConnectionIntentReasonClass,
        ConnectionIntentReportTrigger,
    },
    preferences::{connection_egress_mode, AppPreferenceStore},
    NativeApplication,
};
use nelomai_client_application::ApplicationError;
#[cfg(any(target_os = "macos", test))]
use nelomai_client_core::StallRecoveryPlan;
use nelomai_client_core::{
    classify_recovery, ConnectOptions, ConnectionIntentAttemptResult, ConnectionIntentCoordinator,
    ConnectionIntentStatus, CoreApiError, CoreError, CoreState, IntentGeneration, Phase,
    RecoveryDecision, RecoveryPolicyContext, RecoveryTransport, StaleStartCompensation,
    StallTrigger, StartCancellationEpoch, StartDisposition,
};
#[cfg(target_os = "macos")]
use nelomai_client_core::{StalledDataPlaneRecovery, StalledDataPlaneRecoveryOutcome};
use nelomai_client_tunnel::redundancy::{
    protocol::Snapshot as PairSnapshot, session::SessionPhase,
};
use nelomai_contracts::{
    allows_new_connection_intent_operation, BindPeerRequest, Connection,
    ConnectionIntentCapability, LeaseStatus, PeerBinding,
};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::{Mutex, Notify};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConnectionIntentSnapshot {
    pub status: ConnectionIntentStatus,
    pub next_retry_at_unix: Option<i64>,
}

impl Default for ConnectionIntentSnapshot {
    fn default() -> Self {
        Self {
            status: ConnectionIntentStatus::None,
            next_retry_at_unix: None,
        }
    }
}

struct RuntimeState {
    coordinator: ConnectionIntentCoordinator,
    reserve_requested: bool,
    cancel_epoch: Option<StartCancellationEpoch>,
    options: Option<ConnectOptions>,
    policy: RecoveryPolicyContext,
    next_retry_at_unix: Option<i64>,
    retry_not_before_unix: Option<i64>,
    reconcile_before_attempt: bool,
    repair_before_attempt: bool,
    refresh_capability_before_attempt: bool,
    armed: bool,
    diagnostics_episode: ConnectionIntentDiagnosticsEpisode,
    attempt_kind: AttemptKind,
    retry_count: u32,
    owned_lease_id: Option<String>,
    initial_preflight: Option<InitialDesktopPreflight>,
    pending_redundant_recovery: Option<PendingRedundantRecovery>,
    // A cold Stop may be durable while WFP still owns the old pair.
    #[cfg(any(windows, test))]
    recovery_cleanup: Option<nelomai_client_tunnel::redundancy::SessionScope>,
    #[cfg(target_os = "macos")]
    stall_scope: Option<crate::MacosStallScope>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingRedundantRecovery {
    generation: IntentGeneration,
    lease_id: String,
    snapshot: PairSnapshot,
    // A failed save can follow a successful native freeze/close. Only a frozen
    // snapshot of this exact scope can refresh the fences for that retry.
    retry_frozen: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InitialDesktopPreflight {
    expected_device_id: Option<String>,
    binding_request: Option<BindPeerRequest>,
    quick_toggle_skip_probe_refresh: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InitialDesktopStartMode {
    Recovery,
    Legacy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InitialDesktopPreflightAction {
    ContinueRecovery,
    RetryIntent,
    RunLegacy,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum AttemptKind {
    #[default]
    Start,
    Legacy {
        skip_probe_refresh: bool,
    },
    StallReplacement,
}

#[derive(Debug, Eq, PartialEq)]
enum StartRuntimeAction {
    Run(IntentGeneration),
    Wait(Option<i64>),
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            coordinator: ConnectionIntentCoordinator::default(),
            reserve_requested: false,
            cancel_epoch: None,
            options: None,
            policy: RecoveryPolicyContext::default(),
            next_retry_at_unix: None,
            retry_not_before_unix: None,
            reconcile_before_attempt: false,
            repair_before_attempt: false,
            refresh_capability_before_attempt: false,
            armed: false,
            diagnostics_episode: ConnectionIntentDiagnosticsEpisode::default(),
            attempt_kind: AttemptKind::Start,
            retry_count: 0,
            owned_lease_id: None,
            initial_preflight: None,
            pending_redundant_recovery: None,
            #[cfg(any(windows, test))]
            recovery_cleanup: None,
            #[cfg(target_os = "macos")]
            stall_scope: None,
        }
    }
}

pub(crate) struct DesktopConnectionIntent {
    app: AppHandle,
    application: Arc<NativeApplication>,
    diagnostics: Arc<AppDiagnostics>,
    state: Mutex<RuntimeState>,
    wake: Notify,
    notifier: Arc<dyn SlowRecoveryNotifier>,
}

trait SlowRecoveryNotifier: Send + Sync {
    fn show(&self, title: &str, body: &str) -> Result<(), String>;
}

fn show_slow_recovery_notification(notifier: &dyn SlowRecoveryNotifier) -> Result<(), String> {
    notifier.show(
        "Проверяем подключение",
        "Приложение проверяет стабильность подключения и при необходимости повторит попытку автоматически.",
    )
}

struct SystemSlowRecoveryNotifier {
    app: AppHandle,
}

impl SlowRecoveryNotifier for SystemSlowRecoveryNotifier {
    fn show(&self, title: &str, body: &str) -> Result<(), String> {
        self.app
            .notification()
            .builder()
            .title(title)
            .body(body)
            .show()
            .map_err(|error| error.to_string())
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeConnectionChangedEvent {
    error: Option<CommandError>,
    action: &'static str,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeConnectionIntentNotificationEvent {
    kind: &'static str,
    title: &'static str,
    body: &'static str,
}

impl DesktopConnectionIntent {
    pub(crate) fn new(
        app: AppHandle,
        application: Arc<NativeApplication>,
        diagnostics: Arc<AppDiagnostics>,
    ) -> Self {
        let notifier = Arc::new(SystemSlowRecoveryNotifier { app: app.clone() });
        Self {
            app,
            application,
            diagnostics,
            state: Mutex::new(RuntimeState::default()),
            wake: Notify::new(),
            notifier,
        }
    }

    pub(crate) fn spawn(self: &Arc<Self>) {
        let runtime = self.clone();
        tauri::async_runtime::spawn(async move {
            runtime.scheduler_loop().await;
        });
    }

    pub(crate) async fn snapshot(&self) -> ConnectionIntentSnapshot {
        let state = self.state.lock().await;
        ConnectionIntentSnapshot {
            status: state.coordinator.status(),
            next_retry_at_unix: state.next_retry_at_unix,
        }
    }

    pub(crate) async fn start_or_resume_with_initial_preflight(
        &self,
        options: ConnectOptions,
        expected_device_id: String,
        binding_request: Option<BindPeerRequest>,
        now_unix: i64,
    ) -> Result<StartCommandResponse, CommandError> {
        self.start_or_resume_internal(
            options,
            now_unix,
            Some(InitialDesktopPreflight {
                expected_device_id: Some(expected_device_id),
                binding_request,
                quick_toggle_skip_probe_refresh: None,
            }),
        )
        .await
    }

    pub(crate) async fn start_or_resume_quick_toggle(
        &self,
        skip_probe_refresh: bool,
        now_unix: i64,
    ) -> Result<StartCommandResponse, CommandError> {
        self.start_or_resume_internal(
            quick_toggle_placeholder_options(),
            now_unix,
            Some(InitialDesktopPreflight {
                expected_device_id: None,
                binding_request: None,
                quick_toggle_skip_probe_refresh: Some(skip_probe_refresh),
            }),
        )
        .await
    }

    async fn start_or_resume_internal(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        initial_preflight: Option<InitialDesktopPreflight>,
    ) -> Result<StartCommandResponse, CommandError> {
        let cancel_epoch = self.application.start_cancellation_epoch();
        let observed = {
            let state = self.state.lock().await;
            state
                .coordinator
                .completed_connection()
                .map(|connection| (state.coordinator.generation(), connection.clone()))
        };
        let core_state = self.application.state().await;
        let reserve_requested = self
            .app
            .state::<Arc<AppPreferenceStore>>()
            .get()
            .use_reserve_connection;
        let action = {
            let mut state = self.state.lock().await;
            let previous_generation = state.coordinator.generation();
            let disposition = start_after_core_observation(
                &mut state,
                observed.as_ref(),
                &core_state,
                self.application.has_pending_stop_cleanup().unwrap_or(true),
                options.clone(),
                now_unix,
            )
            .map_err(|error| CommandError::new("connection_busy", error.to_string()))?;
            match disposition {
                StartDisposition::Connected(connection) => {
                    if connection_matches_core_state(&core_state, &connection) {
                        self.diagnostics.accept_desktop_session(
                            &connection.lease_id,
                            crate::current_unix_time(),
                        );
                        drop(state);
                        self.flush_accepted_sessions();
                        return Ok(StartCommandResponse::connected(connection));
                    }
                    if !state.coordinator.cancel_intent(previous_generation) {
                        return Err(CommandError::new(
                            "connection_busy",
                            "Предыдущее подключение ещё завершается",
                        ));
                    }
                    state.armed = false;
                    state.owned_lease_id = None;
                    state.attempt_kind = AttemptKind::Start;
                    let StartDisposition::Recovering { generation, .. } = state
                        .coordinator
                        .start_or_resume(options.clone(), now_unix)
                        .map_err(|error| CommandError::new("connection_busy", error.to_string()))?
                    else {
                        return Err(CommandError::new(
                            "connection_busy",
                            "Не удалось начать новое подключение",
                        ));
                    };
                    initialize_episode(
                        &mut state,
                        options,
                        generation,
                        now_unix,
                        reserve_requested,
                    );
                    state.cancel_epoch = Some(cancel_epoch);
                    state.initial_preflight = initial_preflight;
                    StartRuntimeAction::Run(generation)
                }
                StartDisposition::Recovering {
                    generation,
                    next_retry_at_unix: _,
                } => {
                    let action = recovering_action(
                        previous_generation,
                        generation,
                        state.next_retry_at_unix,
                    );
                    if action == StartRuntimeAction::Run(generation) {
                        initialize_episode(
                            &mut state,
                            options,
                            generation,
                            now_unix,
                            reserve_requested,
                        );
                        state.cancel_epoch = Some(cancel_epoch);
                        state.initial_preflight = initial_preflight;
                    }
                    action
                }
            }
        };
        let generation = match action {
            StartRuntimeAction::Run(generation) => generation,
            StartRuntimeAction::Wait(next_retry_at_unix) => {
                return Ok(StartCommandResponse::recovering(next_retry_at_unix));
            }
        };
        self.diagnostics
            .record_connection_intent(ConnectionIntentDiagnosticEvent::Started);
        self.run_attempt(generation, false).await
    }

    pub(crate) async fn cancel(&self) -> bool {
        let cancelled = {
            let mut state = self.state.lock().await;
            let generation = state.coordinator.generation();
            let cancelled = state.coordinator.cancel_intent(generation);
            if cancelled {
                state.cancel_epoch = None;
                state.options = None;
                state.reserve_requested = false;
                state.policy = RecoveryPolicyContext::default();
                state.next_retry_at_unix = None;
                state.retry_not_before_unix = None;
                state.reconcile_before_attempt = false;
                state.repair_before_attempt = false;
                state.refresh_capability_before_attempt = false;
                state.armed = false;
                state.diagnostics_episode.reset();
                state.attempt_kind = AttemptKind::Start;
                state.retry_count = 0;
                state.owned_lease_id = None;
                state.initial_preflight = None;
                #[cfg(any(windows, test))]
                {
                    state.recovery_cleanup = None;
                }
                state.pending_redundant_recovery = None;
                #[cfg(target_os = "macos")]
                {
                    state.stall_scope = None;
                }
            }
            cancelled
        };
        if cancelled {
            self.diagnostics
                .record_connection_intent(ConnectionIntentDiagnosticEvent::Cancelled);
            self.wake.notify_one();
        }
        cancelled
    }

    pub(crate) async fn retry_pending_stop(&self) -> Option<Duration> {
        #[cfg(target_os = "macos")]
        let panel_epoch = crate::macos_power::panel_work_epoch();
        #[cfg(target_os = "macos")]
        let wake_stamp = panel_epoch.and_then(|epoch| epoch.wake_stamp());
        #[cfg(not(target_os = "macos"))]
        let wake_stamp = None;
        let inferred_stop_allowed = move || {
            #[cfg(target_os = "macos")]
            {
                panel_epoch.is_some_and(|epoch| epoch.is_current())
            }
            #[cfg(not(target_os = "macos"))]
            {
                true
            }
        };
        crate::retry_pending_stop_once(
            self.application.retry_pending_stop_observed_guarded(
                pending_stop_generation(&self.state),
                wake_stamp,
                inferred_stop_allowed,
            ),
            |(generation, completion)| self.pending_stop_completed(completion, generation),
        )
        .await
    }

    async fn pending_stop_completed(
        &self,
        completion: nelomai_client_application::PendingStopCompletion,
        generation: IntentGeneration,
    ) {
        let action = {
            let mut state = self.state.lock().await;
            pending_stop_action(
                &mut state,
                generation,
                &completion,
                self.application
                    .check_start_cancellation(completion.cancel_epoch)
                    .is_ok(),
                crate::current_unix_time(),
            )
        };
        match action {
            Some(StopCompletionAction::Recover) => {
                self.diagnostics.record_named(
                    "connection.intent.engine_cleanup_complete",
                    None,
                    None,
                    None,
                );
                self.emit_change(None);
                self.wake.notify_one();
            }
            #[cfg(any(target_os = "macos", windows))]
            Some(StopCompletionAction::Refresh) => {
                let _ = self.app.emit(
                    "native-connection-changed",
                    NativeConnectionChangedEvent {
                        error: None,
                        action: "stop_cleanup",
                    },
                );
            }
            None => {}
        }
    }

    pub(crate) async fn wake_for_network_change(&self) -> bool {
        let woke = {
            let mut state = self.state.lock().await;
            state.coordinator.wake_for_network_change()
        };
        if woke {
            self.diagnostics
                .record_connection_intent(ConnectionIntentDiagnosticEvent::NetworkWakeup);
            self.wake.notify_one();
        }
        woke
    }

    /// Queue only local work here: the metrics loop never waits for panel cleanup.
    pub(crate) async fn handle_redundant_stall(&self, snapshot: PairSnapshot) -> bool {
        let generation = self.state.lock().await.coordinator.generation();
        let Some(current) = self.application.state().await.connection else {
            return false;
        };
        let queued = queue_redundant_recovery(
            &mut *self.state.lock().await,
            generation,
            &current,
            snapshot,
            crate::current_unix_time(),
        );
        if queued {
            self.wake.notify_one();
        }
        queued
    }

    #[cfg(target_os = "macos")]
    pub(crate) async fn handle_stall(
        &self,
        lease_id: &str,
        scope: crate::MacosStallScope,
        observed_path: Option<&nelomai_unix_service::MacosProbePath>,
    ) -> Option<crate::MacosStallRecoveryResult> {
        use crate::MacosStallRecoveryResult;

        // A confirmed native failure can enter the queue across a power
        // transition. The queued proof still carries its original wake and
        // cannot authorize Stop after another wake.
        let can_queue = || {
            self.application
                .macos_stall_epoch_is_current(scope.execution)
                && (observed_path.is_none() || scope.power.is_current())
        };
        if !can_queue() {
            return Some(MacosStallRecoveryResult::Retry);
        }
        let (options, generation) = {
            let state = self.state.lock().await;
            let options = state.options.clone()?;
            if !can_begin_stall_recovery(state.coordinator.status(), state.armed) {
                return Some(MacosStallRecoveryResult::Complete);
            }
            if state.owned_lease_id.as_deref() != Some(lease_id) {
                return None;
            }
            (options, state.coordinator.generation())
        };
        let current = self
            .application
            .state()
            .await
            .connection
            .filter(|connection| connection.lease_id == lease_id)?;
        let pinned = current.pinned;
        let transport = self
            .application
            .connection_recovery_transport(lease_id)
            .unwrap_or(RecoveryTransport::Other);
        let plan = nelomai_client_core::stall_recovery_plan(&options, pinned, transport);

        if let Some(observed_path) = observed_path {
            match self
                .recover_current_connection_locally(generation, lease_id, scope, observed_path)
                .await
            {
                crate::MacosTunnelCheck::Responsive => {
                    return Some(MacosStallRecoveryResult::Verified)
                }
                crate::MacosTunnelCheck::Inconclusive => {
                    return Some(MacosStallRecoveryResult::Retry)
                }
                crate::MacosTunnelCheck::NoReply => {}
            }
            if !crate::macos_power::readiness().allows_panel_work() {
                return Some(MacosStallRecoveryResult::Retry);
            }
        }

        {
            let mut state = self.state.lock().await;
            if !can_queue() {
                return Some(MacosStallRecoveryResult::Retry);
            }
            if state
                .coordinator
                .handle_stall(
                    generation,
                    StallTrigger {
                        options: options.clone(),
                        pinned,
                        transport,
                    },
                )
                .is_err()
            {
                return Some(MacosStallRecoveryResult::Complete);
            }
            let generation = state.coordinator.generation();
            let now = crate::current_unix_time();
            state.attempt_kind = attempt_kind_for_stall_plan(plan);
            state.stall_scope = Some(scope);
            state.refresh_capability_before_attempt = true;
            state.next_retry_at_unix = Some(now);
            state.retry_not_before_unix = None;
            consume_immediate_retry_slot(&mut state.coordinator, generation, now);
        }
        self.diagnostics
            .record_connection_intent(ConnectionIntentDiagnosticEvent::LeaseReplacementStarted);
        self.wake.notify_one();
        Some(MacosStallRecoveryResult::Complete)
    }

    #[cfg(target_os = "macos")]
    async fn recover_current_connection_locally(
        &self,
        generation: IntentGeneration,
        lease_id: &str,
        scope: crate::MacosStallScope,
        observed_path: &nelomai_unix_service::MacosProbePath,
    ) -> crate::MacosTunnelCheck {
        use crate::MacosTunnelCheck;
        if !scope.is_current(&self.application) {
            return MacosTunnelCheck::Inconclusive;
        }
        let application = Arc::clone(&self.application);
        let rebind = self
            .application
            .recover_stalled_data_plane_guarded_for_wake(
                lease_id,
                StalledDataPlaneRecovery::RebindUdp,
                scope.power.wake_stamp(),
                move || scope.is_current(&application),
            )
            .await;
        match rebind {
            Ok(StalledDataPlaneRecoveryOutcome::Rebound) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let check = crate::verify_macos_local_repair(
                    &self.app,
                    &self.application,
                    scope,
                    Some(observed_path),
                )
                .await;
                match check {
                    MacosTunnelCheck::Responsive => {
                        let recovered = self
                            .accept_local_recovery(
                                generation,
                                lease_id,
                                scope,
                                "connection.intent.stall_recovered_after_rebind",
                            )
                            .await;
                        return if recovered.is_some() {
                            check
                        } else {
                            MacosTunnelCheck::Inconclusive
                        };
                    }
                    MacosTunnelCheck::Inconclusive => return check,
                    MacosTunnelCheck::NoReply => {}
                }
            }
            Ok(
                StalledDataPlaneRecoveryOutcome::Busy | StalledDataPlaneRecoveryOutcome::Skipped,
            ) => {
                return MacosTunnelCheck::Inconclusive;
            }
            _ => {}
        }

        if !scope.is_current(&self.application) {
            return MacosTunnelCheck::Inconclusive;
        }
        let application = Arc::clone(&self.application);
        match self
            .application
            .recover_stalled_data_plane_guarded_for_wake(
                lease_id,
                StalledDataPlaneRecovery::RestartLocalTunnel,
                scope.power.wake_stamp(),
                move || scope.is_current(&application),
            )
            .await
        {
            Ok(StalledDataPlaneRecoveryOutcome::Reconnected) => {
                let check =
                    crate::verify_macos_local_repair(&self.app, &self.application, scope, None)
                        .await;
                if check == MacosTunnelCheck::Responsive
                    && self
                        .accept_local_recovery(
                            generation,
                            lease_id,
                            scope,
                            "connection.intent.stall_recovered_after_local_restart",
                        )
                        .await
                        .is_none()
                {
                    return MacosTunnelCheck::Inconclusive;
                }
                check
            }
            Ok(
                StalledDataPlaneRecoveryOutcome::Busy | StalledDataPlaneRecoveryOutcome::Skipped,
            ) => MacosTunnelCheck::Inconclusive,
            _ => MacosTunnelCheck::NoReply,
        }
    }

    #[cfg(target_os = "macos")]
    async fn accept_local_recovery(
        &self,
        generation: IntentGeneration,
        lease_id: &str,
        scope: crate::MacosStallScope,
        event: &str,
    ) -> Option<Connection> {
        let core_state = self.application.state().await;
        let state = self.state.lock().await;
        if !scope.is_current(&self.application) {
            return None;
        }
        let connection = local_recovery_connection(
            &core_state,
            generation,
            state.coordinator.generation(),
            state.armed,
            state.owned_lease_id.as_deref(),
            lease_id,
        );
        if connection.is_some() {
            record_recovery_success(&self.diagnostics, lease_id, Some(event));
        }
        connection
    }

    async fn scheduler_loop(self: Arc<Self>) {
        loop {
            let sleep_seconds = {
                let mut state = self.state.lock().await;
                if state.coordinator.take_network_wakeup() {
                    let now = crate::current_unix_time();
                    state.next_retry_at_unix =
                        Some(retry_at_after_wakeup(state.retry_not_before_unix, now));
                }
                match (state.coordinator.status(), state.next_retry_at_unix) {
                    (status, Some(next))
                        if status == ConnectionIntentStatus::Recovering
                            || state.pending_redundant_recovery.is_some() =>
                    {
                        Some(next.saturating_sub(crate::current_unix_time()).max(0) as u64)
                    }
                    _ => None,
                }
            };
            let Some(sleep_seconds) = sleep_seconds else {
                self.wake.notified().await;
                continue;
            };
            if sleep_seconds > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(sleep_seconds)) => {}
                    _ = self.wake.notified() => { continue; }
                }
            }
            #[cfg(target_os = "macos")]
            if !crate::macos_power::check_recovery_network(&self.application)
                .await
                .allows_panel_work()
            {
                // Preserve the retry budget and a pending pair's exact owner.
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                    _ = self.wake.notified() => {},
                }
                continue;
            }
            let pending_redundant = self.state.lock().await.pending_redundant_recovery.is_some();
            if pending_redundant {
                #[cfg(target_os = "macos")]
                let panel_epoch = crate::macos_power::panel_work_epoch();
                let application = &self.application;
                let generation = advance_redundant_recovery(
                    &self.state,
                    crate::current_unix_time(),
                    || self.application.desktop_redundancy_status(),
                    |snapshot| async move {
                        #[cfg(target_os = "macos")]
                        let wake_stamp = panel_epoch.and_then(|epoch| epoch.wake_stamp());
                        #[cfg(not(target_os = "macos"))]
                        let wake_stamp = None;
                        application
                            .prepare_desktop_recovery_guarded(&snapshot, wake_stamp, move || {
                                #[cfg(target_os = "macos")]
                                {
                                    panel_epoch.is_some_and(|epoch| epoch.is_current())
                                }
                                #[cfg(not(target_os = "macos"))]
                                {
                                    true
                                }
                            })
                            .await
                    },
                )
                .await;
                if let Some(generation) = generation {
                    let _ = self.run_attempt(generation, true).await;
                }
                continue;
            }
            let generation = {
                let state = self.state.lock().await;
                (state.coordinator.status() == ConnectionIntentStatus::Recovering
                    && state
                        .next_retry_at_unix
                        .is_some_and(|next| next <= crate::current_unix_time()))
                .then(|| state.coordinator.generation())
            };
            if let Some(generation) = generation {
                let _ = self.run_attempt(generation, true).await;
            }
        }
    }

    async fn run_attempt(
        &self,
        generation: IntentGeneration,
        automatic: bool,
    ) -> Result<StartCommandResponse, CommandError> {
        let (
            mut options,
            reconcile_before_attempt,
            repair_before_attempt,
            mut attempt_kind,
            refresh_capability_before_attempt,
            initial_preflight,
            reserve_requested,
            cancel_epoch,
        ) = {
            let mut state = self.state.lock().await;
            let options = state.options.clone().ok_or_else(|| {
                if state.coordinator.generation() != generation
                    || state.coordinator.status() == ConnectionIntentStatus::None
                {
                    CommandError::new("connection_intent_cancelled", "Подключение отменено")
                } else {
                    CommandError::new(
                        "connection_intent_unavailable",
                        "Параметры восстановления недоступны",
                    )
                }
            })?;
            if !state.coordinator.begin_attempt(generation) {
                return Ok(StartCommandResponse::recovering(state.next_retry_at_unix));
            }
            state.next_retry_at_unix = None;
            state.retry_not_before_unix = None;
            (
                options,
                // Keep this obligation through capability/preflight failures.
                // Only successful reconciliation may consume a cold-stop receipt.
                state.reconcile_before_attempt,
                state.repair_before_attempt,
                state.attempt_kind,
                state.refresh_capability_before_attempt,
                state.initial_preflight.clone(),
                state.reserve_requested,
                state.cancel_epoch.ok_or_else(|| {
                    CommandError::new("connection_intent_cancelled", "Подключение отменено")
                })?,
            )
        };
        if let Err(error) = self.application.check_start_cancellation(cancel_epoch) {
            return self.complete_error(generation, error).await;
        }
        #[cfg(target_os = "macos")]
        let is_stall_replacement = attempt_kind == AttemptKind::StallReplacement;
        #[cfg(target_os = "macos")]
        let stall_scope = if is_stall_replacement {
            self.state.lock().await.stall_scope
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let stall_is_current = {
            let application = self.application.clone();
            move || {
                !is_stall_replacement
                    || stall_scope.is_some_and(|scope| scope.is_current(&application))
            }
        };
        #[cfg(not(target_os = "macos"))]
        let stall_is_current = || true;
        if !stall_is_current() {
            return self
                .finish_obsolete_stall_attempt(generation, cancel_epoch)
                .await;
        }
        self.wait_for_recovery_power(generation, automatic).await?;
        if !stall_is_current() {
            return self
                .finish_obsolete_stall_attempt(generation, cancel_epoch)
                .await;
        }
        #[cfg(target_os = "macos")]
        let panel_epoch = automatic
            .then(crate::macos_power::panel_work_epoch)
            .flatten();
        let recovery_allowed = move || {
            #[cfg(target_os = "macos")]
            {
                !automatic || panel_epoch.is_some_and(|epoch| epoch.is_current())
            }
            #[cfg(not(target_os = "macos"))]
            {
                true
            }
        };
        let stall_recovery_allowed = {
            #[cfg(target_os = "macos")]
            let stall_is_current = stall_is_current.clone();
            move || recovery_allowed() && stall_is_current()
        };
        #[cfg(target_os = "macos")]
        let start_wake = automatic.then(|| {
            let application = self.application.clone();
            let allowed = stall_recovery_allowed.clone();
            nelomai_client_core::MacosStartWake::new(
                panel_epoch.and_then(|epoch| epoch.wake_stamp()),
                move || allowed() && application.check_start_cancellation(cancel_epoch).is_ok(),
            )
            .with_handshake_wake(|| {
                let wake = crate::macos_power::local_repair_epoch()?;
                Some(nelomai_client_core::MacosStartWake::new(
                    wake.wake_stamp(),
                    move || wake.is_current(),
                ))
            })
        });
        let start_admission: &dyn nelomai_client_core::StartAdmission = {
            #[cfg(target_os = "macos")]
            if let Some(wake) = &start_wake {
                wake
            } else {
                &stall_recovery_allowed
            }
            #[cfg(not(target_os = "macos"))]
            {
                &stall_recovery_allowed
            }
        };
        if let Some(initial_preflight) = initial_preflight {
            let resolve_started = Instant::now();
            let resolved = self
                .resolve_initial_desktop_start(&initial_preflight, &recovery_allowed)
                .await;
            self.diagnostics.record_timed_named(
                "connection.initial_desktop_resolve",
                None,
                None,
                None,
                resolve_started.elapsed(),
            );
            if !recovery_allowed() {
                return self
                    .complete_error(generation, ApplicationError::RecoveryDeferred)
                    .await;
            }
            let (start_mode, resolved_options, fresh_binding) = match resolved {
                Ok(resolved) => resolved,
                Err(error) => return self.complete_error(generation, error).await,
            };
            {
                let mut state = self.state.lock().await;
                if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation) {
                    return Err(CommandError::new(
                        "connection_intent_cancelled",
                        "Подключение отменено",
                    ));
                }
                if let Some(resolved_options) = resolved_options {
                    if !state
                        .coordinator
                        .replace_active_options(generation, resolved_options.clone())
                    {
                        return Err(CommandError::new(
                            "connection_intent_cancelled",
                            "Подключение отменено",
                        ));
                    }
                    state.options = Some(resolved_options.clone());
                    options = resolved_options;
                }
            }
            let preflight_started = Instant::now();
            let preflight = self
                .run_initial_desktop_preflight(
                    &options,
                    &initial_preflight,
                    fresh_binding.as_ref(),
                    reserve_requested,
                    start_admission,
                )
                .await;
            self.diagnostics.record_timed_named(
                "connection.initial_desktop_preflight",
                None,
                None,
                None,
                preflight_started.elapsed(),
            );
            if !recovery_allowed() {
                return self
                    .complete_error(generation, ApplicationError::RecoveryDeferred)
                    .await;
            }
            // An explicit eligible reserve request cannot fall through to an
            // ordinary Start merely because an old capability chose Legacy.
            let start_mode = if desktop_reserve_eligible(&options, reserve_requested) {
                InitialDesktopStartMode::Recovery
            } else {
                start_mode
            };
            let action = initial_desktop_preflight_action(start_mode, preflight.is_ok());
            match action {
                InitialDesktopPreflightAction::RetryIntent => {
                    return self
                        .complete_error(
                            generation,
                            preflight.expect_err("retry requires a failed preflight"),
                        )
                        .await;
                }
                InitialDesktopPreflightAction::ContinueRecovery
                | InitialDesktopPreflightAction::RunLegacy => {
                    let mut state = self.state.lock().await;
                    if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation)
                    {
                        return Err(CommandError::new(
                            "connection_intent_cancelled",
                            "Подключение отменено",
                        ));
                    }
                    state.initial_preflight = None;
                    if action == InitialDesktopPreflightAction::RunLegacy {
                        attempt_kind = AttemptKind::Legacy {
                            skip_probe_refresh: initial_preflight
                                .quick_toggle_skip_probe_refresh
                                .unwrap_or(false),
                        };
                        state.attempt_kind = attempt_kind;
                    }
                }
            }
        }
        if !recovery_allowed() {
            return self
                .complete_error(generation, ApplicationError::RecoveryDeferred)
                .await;
        }
        if let AttemptKind::Legacy { skip_probe_refresh } = attempt_kind {
            let result = self
                .application
                .start_legacy_intent_guarded(
                    options,
                    crate::current_unix_time(),
                    cancel_epoch,
                    skip_probe_refresh,
                    start_admission,
                )
                .await;
            if matches!(result, Err(ApplicationError::RecoveryDeferred)) {
                return self
                    .complete_error(generation, ApplicationError::RecoveryDeferred)
                    .await;
            }
            self.abandon_initial_intent_for_legacy(generation).await?;
            return result
                .map(StartCommandResponse::connected)
                .map_err(CommandError::from);
        }
        if refresh_capability_before_attempt {
            let capability = self
                .refresh_recovery_capability(&stall_recovery_allowed)
                .await;
            if !stall_is_current() {
                return self
                    .finish_obsolete_stall_attempt(generation, cancel_epoch)
                    .await;
            }
            if !recovery_allowed() {
                return self
                    .complete_error(generation, ApplicationError::RecoveryDeferred)
                    .await;
            }
            if let Err(error) = capability {
                let error = if recovery_allowed() {
                    error
                } else {
                    ApplicationError::RecoveryDeferred
                };
                return self.complete_error(generation, error).await;
            }
            let mut state = self.state.lock().await;
            if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation) {
                return Err(CommandError::new(
                    "connection_intent_cancelled",
                    "Подключение отменено",
                ));
            }
            if recovery_allowed() {
                state.refresh_capability_before_attempt = false;
            }
        }
        if !recovery_allowed() {
            return self
                .complete_error(generation, ApplicationError::RecoveryDeferred)
                .await;
        }
        if reconcile_before_attempt {
            let reconciled = self
                .application
                .reconcile_pending_operation_for_retry_guarded(&stall_recovery_allowed)
                .await;
            if !stall_is_current() {
                return self
                    .finish_obsolete_stall_attempt(generation, cancel_epoch)
                    .await;
            }
            if let Err(error) = reconciled {
                let mut state = self.state.lock().await;
                if state.coordinator.generation() == generation {
                    state.reconcile_before_attempt = true;
                }
                drop(state);
                let error = if recovery_allowed() {
                    error
                } else {
                    ApplicationError::RecoveryDeferred
                };
                return self.complete_error(generation, error).await;
            }
            let mut state = self.state.lock().await;
            if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation) {
                return Err(CommandError::new(
                    "connection_intent_cancelled",
                    "Подключение отменено",
                ));
            }
            #[cfg(any(windows, test))]
            {
                state.recovery_cleanup = None;
            }
            state.reconcile_before_attempt = false;
        }
        if repair_before_attempt && stall_recovery_allowed() {
            let _ = crate::platform::prepare_tunnel(self.app.clone()).await;
            let mut state = self.state.lock().await;
            if state.coordinator.generation() == generation && recovery_allowed() {
                state.repair_before_attempt = false;
            }
        }
        if !stall_is_current() {
            return self
                .finish_obsolete_stall_attempt(generation, cancel_epoch)
                .await;
        }
        if !recovery_allowed() {
            return self
                .complete_error(generation, ApplicationError::RecoveryDeferred)
                .await;
        }
        let result = if attempt_kind == AttemptKind::StallReplacement {
            self.application
                .replace_stalled_connection_at_epoch_with_compensation(
                    options,
                    crate::current_unix_time(),
                    cancel_epoch,
                    start_admission,
                )
                .await
        } else {
            self.application
                .desktop_connection_intent_attempt_at_epoch_with_compensation(
                    options,
                    crate::current_unix_time(),
                    reserve_requested,
                    cancel_epoch,
                    start_admission,
                )
                .await
        };
        if result.is_err() && !stall_is_current() {
            return self
                .finish_obsolete_stall_attempt(generation, cancel_epoch)
                .await;
        }
        if let (AttemptKind::StallReplacement, Err(error)) = (attempt_kind, &result) {
            let current = self.application.state().await;
            let mut state = self.state.lock().await;
            advance_stall_retry(&mut state, generation, &current, error);
        }
        match result {
            Ok(attempt) => self.complete_success(generation, attempt).await,
            Err(error) => self.complete_error(generation, error).await,
        }
    }

    async fn wait_for_recovery_power(
        &self,
        generation: IntentGeneration,
        _automatic: bool,
    ) -> Result<(), CommandError> {
        #[cfg(target_os = "macos")]
        while _automatic
            && !crate::macos_power::check_recovery_network(&self.application)
                .await
                .allows_panel_work()
        {
            {
                let mut state = self.state.lock().await;
                if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation) {
                    return Err(CommandError::new(
                        "connection_intent_cancelled",
                        "Подключение отменено",
                    ));
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let mut state = self.state.lock().await;
        if !attempt_is_current_after_async_boundary(&mut state.coordinator, generation) {
            return Err(CommandError::new(
                "connection_intent_cancelled",
                "Подключение отменено",
            ));
        }
        Ok(())
    }

    async fn refresh_recovery_capability(
        &self,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<(), ApplicationError> {
        let now_unix = crate::current_unix_time();
        let bootstrap = self
            .application
            .bootstrap_guarded(now_unix, allowed)
            .await?;
        recovery_capability_result(bootstrap.capabilities.as_ref(), now_unix)
    }

    async fn resolve_initial_desktop_start(
        &self,
        preflight: &InitialDesktopPreflight,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<
        (
            InitialDesktopStartMode,
            Option<ConnectOptions>,
            Option<PeerBinding>,
        ),
        ApplicationError,
    > {
        let now_unix = crate::current_unix_time();
        let bootstrap = self
            .application
            .bootstrap_guarded(now_unix, allowed)
            .await?;
        if let Some(expected_device_id) = preflight.expected_device_id.as_ref() {
            if bootstrap.device.id != *expected_device_id {
                return Err(ApplicationError::Core(CoreError::Api(
                    CoreApiError::Rejected {
                        code: "device_mismatch".to_string(),
                        message: "Подключение запрошено для другого устройства".to_string(),
                        retry_after_seconds: None,
                    },
                )));
            }
        }
        let resolved_options = if preflight.quick_toggle_skip_probe_refresh.is_some() {
            if !bootstrap.access.can_connect {
                return Err(ApplicationError::Core(CoreError::AccessExpired));
            }
            let binding_egress_mode = bootstrap
                .binding
                .as_ref()
                .map(|binding| binding.egress_mode)
                .ok_or_else(|| {
                    ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                        code: "peer_binding_required".to_string(),
                        message: "Сначала выберите пир в приложении".to_string(),
                        retry_after_seconds: None,
                    }))
                })?;
            Some(ConnectOptions {
                layer: bootstrap.defaults.layer,
                tic_connection_mode: bootstrap.defaults.tic_connection_mode,
                route_mode: bootstrap.defaults.route_mode,
                egress_mode: connection_egress_mode(
                    bootstrap.defaults.layer,
                    bootstrap.defaults.route_mode,
                    bootstrap.defaults.tic_connection_mode,
                    self.app.state::<Arc<AppPreferenceStore>>().get(),
                    binding_egress_mode,
                ),
                probes: Vec::new(),
                allow_alternate: true,
            })
        } else {
            None
        };
        Ok((
            initial_desktop_start_mode(bootstrap.capabilities.as_ref(), now_unix),
            resolved_options,
            bootstrap.binding,
        ))
    }

    async fn run_initial_desktop_preflight(
        &self,
        options: &ConnectOptions,
        preflight: &InitialDesktopPreflight,
        fresh_binding: Option<&PeerBinding>,
        reserve_requested: bool,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<(), ApplicationError> {
        let allowed = || admission.allows_start();
        #[cfg(not(windows))]
        let _ = reserve_requested;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        if let Some(binding_request) = preflight.binding_request.as_ref() {
            self.application
                .ensure_desktop_start_binding(binding_request.clone(), fresh_binding, admission)
                .await?;
        }
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        match crate::platform::prepare_tunnel(self.app.clone()).await {
            Ok(()) => self
                .diagnostics
                .record_named("tunnel.prepare_succeeded", None, None, None),
            Err(error) => {
                let error = CoreError::from(error);
                let error = ApplicationError::Core(error);
                let code = stable_error_code(&error);
                self.diagnostics
                    .record_named("tunnel.prepare_failed", None, None, Some(&code));
                return Err(error);
            }
        }
        #[cfg(windows)]
        if options.layer == nelomai_contracts::Layer::Stray
            && !desktop_reserve_eligible(options, reserve_requested)
        {
            crate::commands::ensure_defender_ready_for_awg(&self.diagnostics).await?;
        }
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        crate::commands::refresh_installed_applications_before_start(
            &self.app,
            &self.application,
            options.layer,
            options.route_mode,
        )
        .await
    }

    async fn abandon_initial_intent_for_legacy(
        &self,
        generation: IntentGeneration,
    ) -> Result<(), CommandError> {
        let mut state = self.state.lock().await;
        if !state.coordinator.cancel_intent(generation) {
            return Err(CommandError::new(
                "connection_intent_cancelled",
                "Подключение отменено",
            ));
        }
        state.coordinator.complete_compensation(generation);
        state.cancel_epoch = None;
        state.options = None;
        state.policy = RecoveryPolicyContext::default();
        state.next_retry_at_unix = None;
        state.retry_not_before_unix = None;
        state.reconcile_before_attempt = false;
        state.repair_before_attempt = false;
        state.refresh_capability_before_attempt = false;
        state.initial_preflight = None;
        state.diagnostics_episode.reset();
        state.attempt_kind = AttemptKind::Start;
        state.retry_count = 0;
        state.owned_lease_id = None;
        #[cfg(any(windows, test))]
        {
            state.recovery_cleanup = None;
        }
        state.pending_redundant_recovery = None;
        Ok(())
    }

    async fn complete_success(
        &self,
        generation: IntentGeneration,
        attempt: ConnectionIntentAttemptResult,
    ) -> Result<StartCommandResponse, CommandError> {
        self.finish_connected(generation, attempt.connection, attempt.compensation, || {
            true
        })
        .await
    }

    async fn finish_obsolete_stall_attempt(
        &self,
        generation: IntentGeneration,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<StartCommandResponse, CommandError> {
        if let Err(error) = self.application.check_start_cancellation(cancel_epoch) {
            return self.complete_error(generation, error).await;
        }
        #[cfg(target_os = "macos")]
        let current_scope = crate::macos_power::local_repair_epoch()
            .zip(self.application.macos_stall_epoch())
            .map(|(power, execution)| crate::MacosStallScope { power, execution });
        let still_current = || {
            #[cfg(target_os = "macos")]
            if !current_scope.is_some_and(|scope| scope.is_current(&self.application)) {
                return false;
            }
            self.application
                .check_start_cancellation(cancel_epoch)
                .is_ok()
        };
        if !still_current() {
            return self
                .complete_error(generation, ApplicationError::RecoveryDeferred)
                .await;
        }
        let current = self.application.state().await;
        if current.phase == Phase::Connecting || !still_current() {
            return self
                .complete_error(generation, ApplicationError::RecoveryDeferred)
                .await;
        }
        if current.phase == Phase::Connected {
            if let Some(connection) = current.connection {
                // Another restart already owns this lease. Restore the live
                // intent without logging success or compensating a new owner.
                return self
                    .finish_connected(generation, connection, None, still_current)
                    .await;
            }
        }
        {
            let mut state = self.state.lock().await;
            if state.coordinator.generation() == generation {
                state.attempt_kind = AttemptKind::Start;
                state.reconcile_before_attempt = true;
                #[cfg(target_os = "macos")]
                {
                    state.stall_scope = None;
                }
            }
        }
        self.complete_error(generation, ApplicationError::RecoveryDeferred)
            .await
    }

    fn flush_accepted_sessions(&self) {
        let diagnostics = self.diagnostics.clone();
        tauri::async_runtime::spawn_blocking(move || diagnostics.flush_desktop_sessions());
    }

    async fn finish_connected(
        &self,
        generation: IntentGeneration,
        connection: Connection,
        compensation: Option<StaleStartCompensation>,
        allowed: impl FnOnce() -> bool,
    ) -> Result<StartCommandResponse, CommandError> {
        let (decision, recovered) = {
            let mut state = self.state.lock().await;
            if !allowed() {
                drop(state);
                return self
                    .complete_error(generation, ApplicationError::RecoveryDeferred)
                    .await;
            }
            let recovered = compensation.is_some()
                && attempt_reports_recovery(state.attempt_kind, state.retry_count);
            let decision = state
                .coordinator
                .mark_connected(generation, connection.clone());
            if decision == RecoveryDecision::Accept {
                state.next_retry_at_unix = None;
                state.retry_not_before_unix = None;
                state.policy = RecoveryPolicyContext::default();
                state.refresh_capability_before_attempt = false;
                state.armed = true;
                state.diagnostics_episode.reset();
                state.attempt_kind = AttemptKind::Start;
                state.retry_count = 0;
                state.owned_lease_id = Some(connection.lease_id.clone());
                // Both the initial command and a later retry can win here. Publish
                // the interval before cancel() can let Stop seal this connection.
                self.diagnostics
                    .accept_desktop_session(&connection.lease_id, crate::current_unix_time());
                state.initial_preflight = None;
                #[cfg(any(windows, test))]
                {
                    state.recovery_cleanup = None;
                }
                state.pending_redundant_recovery = None;
                #[cfg(target_os = "macos")]
                {
                    state.stall_scope = None;
                }
            }
            (decision, recovered)
        };
        if decision == RecoveryDecision::Accept {
            self.flush_accepted_sessions();
            if recovered {
                record_recovery_success(&self.diagnostics, &connection.lease_id, None);
            }
            self.emit_change(None);
            return Ok(StartCommandResponse::connected(connection));
        }

        if let Some(scope) = compensation {
            self.compensate_stale_success(generation, scope).await?;
        } else {
            self.state
                .lock()
                .await
                .coordinator
                .complete_compensation(generation);
        }
        Err(CommandError::new(
            "connection_intent_cancelled",
            "Подключение отменено",
        ))
    }

    async fn compensate_stale_success(
        &self,
        generation: IntentGeneration,
        mut scope: StaleStartCompensation,
    ) -> Result<(), CommandError> {
        let delays = [0_u64, 2, 5, 15, 30, 60, 300];
        let mut retry = 0_usize;
        loop {
            match self
                .application
                .compensate_stale_connection_intent_result(&mut scope)
                .await
            {
                Ok(()) => {
                    let mut state = self.state.lock().await;
                    state.coordinator.complete_compensation(generation);
                    return Ok(());
                }
                Err(error) => {
                    retry = retry.saturating_add(1);
                    let delay = delays[retry.min(delays.len() - 1)];
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                    }
                    if retry == 1 {
                        self.diagnostics.record_named(
                            "connection.intent.compensation_retry",
                            None,
                            None,
                            Some(&stable_error_code(&error)),
                        );
                    }
                }
            }
        }
    }

    async fn complete_error(
        &self,
        generation: IntentGeneration,
        error: ApplicationError,
    ) -> Result<StartCommandResponse, CommandError> {
        if matches!(error, ApplicationError::RecoveryDeferred) {
            let mut state = self.state.lock().await;
            if state.coordinator.accept_result(generation) != RecoveryDecision::Accept {
                state.coordinator.complete_compensation(generation);
                return Err(CommandError::new(
                    "connection_intent_cancelled",
                    "Подключение отменено",
                ));
            }
            let next = crate::current_unix_time().saturating_add(1);
            state.next_retry_at_unix = Some(next);
            // This is a power pause, not a failed attempt: retain the intent and
            // its retry budget. The scheduler waits for full wake and panel readiness.
            drop(state);
            self.emit_change(None);
            self.wake.notify_one();
            return Ok(StartCommandResponse::recovering(Some(next)));
        }
        let code = stable_error_code(&error);
        let auth_refresh_pending =
            matches!(error, ApplicationError::Core(CoreError::AuthRefreshPending));
        let retry_after_seconds = error_retry_after_seconds(&error);
        let command_error = CommandError::from(error);
        let reason_class = ConnectionIntentReasonClass::from_code(&code);
        let (decision, next_retry_at_unix, diagnostic_actions, retry_count, delay_seconds) = {
            let mut state = self.state.lock().await;
            state.policy.retry_after_seconds = retry_after_seconds;
            let decision = classify_recovery(&code, state.policy);
            state.refresh_capability_before_attempt = next_capability_refresh_requirement(
                state.refresh_capability_before_attempt,
                decision,
            );
            if decision == RecoveryDecision::Terminal {
                let armed = state.armed;
                if !state.coordinator.mark_terminal(generation, armed) {
                    state.coordinator.complete_compensation(generation);
                    return Err(CommandError::new(
                        "connection_intent_cancelled",
                        "Подключение отменено",
                    ));
                }
                state.next_retry_at_unix = None;
                state.retry_not_before_unix = None;
                if !armed {
                    state.options = None;
                    state.initial_preflight = None;
                }
                let actions = state.diagnostics_episode.observe_terminal();
                (decision, None, actions, state.retry_count, 0)
            } else {
                if state.coordinator.accept_result(generation)
                    == RecoveryDecision::DiscardAndCompensate
                {
                    state.coordinator.complete_compensation(generation);
                    return Err(CommandError::new(
                        "connection_intent_cancelled",
                        "Подключение отменено",
                    ));
                }
                update_policy_context(&mut state.policy, &code, decision);
                state.reconcile_before_attempt =
                    next_reconcile_requirement(state.reconcile_before_attempt, decision);
                // A cleanly retired Wintun adapter needs a fresh Start, not a
                // repair of the installed service.
                state.repair_before_attempt |= code != "tunnel_adapter_lost"
                    && matches!(
                        decision,
                        RecoveryDecision::RetryOnce | RecoveryDecision::RestartLocalTunnel
                    );
                let now = crate::current_unix_time();
                let next = match decision {
                    RecoveryDecision::RetryAfter(delay) => {
                        Some(now.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX)))
                    }
                    _ => state.coordinator.schedule_retry(generation, now),
                };
                state.next_retry_at_unix = next;
                state.retry_not_before_unix = match decision {
                    RecoveryDecision::RetryAfter(_) => next,
                    _ => None,
                };
                state.retry_count = state.retry_count.saturating_add(1);
                let delay_seconds = next
                    .map(|next| next.saturating_sub(now).max(0) as u64)
                    .unwrap_or_default();
                let actions = if auth_refresh_pending {
                    state.diagnostics_episode.observe_auth_retry(Instant::now())
                } else {
                    state.diagnostics_episode.observe_retry(delay_seconds)
                };
                (decision, next, actions, state.retry_count, delay_seconds)
            }
        };
        if decision == RecoveryDecision::Terminal {
            self.diagnostics.record_connection_intent(
                ConnectionIntentDiagnosticEvent::TerminalFailure { reason_class },
            );
            self.queue_connection_intent_report(
                diagnostic_actions,
                ConnectionIntentReportTrigger::TerminalFailure,
            )
            .await;
            self.emit_change(Some(command_error.clone()));
            return Err(command_error);
        }
        self.diagnostics.record_connection_intent(
            ConnectionIntentDiagnosticEvent::RetryScheduled {
                attempt: retry_count,
                reason_class,
                delay_seconds,
            },
        );
        self.queue_connection_intent_report(
            diagnostic_actions,
            ConnectionIntentReportTrigger::SlowRecovery,
        )
        .await;
        if diagnostic_actions.notify_user {
            self.diagnostics.record_connection_intent(
                ConnectionIntentDiagnosticEvent::SlowRecoveryNotified { reason_class },
            );
            self.emit_slow_recovery_notification();
        }
        self.emit_change(None);
        self.wake.notify_one();
        Ok(StartCommandResponse::recovering(next_retry_at_unix))
    }

    fn emit_change(&self, error: Option<CommandError>) {
        let _ = self.app.emit(
            "native-connection-changed",
            NativeConnectionChangedEvent {
                error,
                action: "start",
            },
        );
    }

    async fn queue_connection_intent_report(
        &self,
        actions: ConnectionIntentDiagnosticActions,
        trigger: ConnectionIntentReportTrigger,
    ) {
        if !actions.queue_report {
            return;
        }
        let identity_before = crate::diagnostics::diagnostic_runtime_snapshot(&self.app).await;
        let identity_after = crate::diagnostics::diagnostic_runtime_snapshot(&self.app).await;
        if let Err(error) = self
            .diagnostics
            .queue_connection_intent_report_with_identity(
                trigger,
                crate::current_unix_time(),
                crate::diagnostics::coherent_diagnostic_identity(
                    identity_before.as_ref(),
                    identity_after.as_ref(),
                ),
            )
        {
            self.state
                .lock()
                .await
                .diagnostics_episode
                .report_queue_failed();
            self.diagnostics.record_named(
                "diagnostics.connection_intent_report_queue_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
    }

    fn emit_slow_recovery_notification(&self) {
        const TITLE: &str = "Проверяем подключение";
        const BODY: &str = "Приложение проверяет стабильность подключения и при необходимости повторит попытку автоматически.";
        if show_slow_recovery_notification(self.notifier.as_ref()).is_err() {
            self.diagnostics.record_named(
                "diagnostics.connection_intent_notification_failed",
                None,
                None,
                Some("notification_unavailable"),
            );
        }
        let _ = self.app.emit(
            "native-connection-intent-notification",
            NativeConnectionIntentNotificationEvent {
                kind: "slow_recovery",
                title: TITLE,
                body: BODY,
            },
        );
    }
}

fn stalled_pair(snapshot: &PairSnapshot) -> bool {
    snapshot.stalled
        && !snapshot.primary_ready
        && matches!(
            snapshot.session.phase,
            SessionPhase::Running | SessionPhase::Stopping | SessionPhase::Stopped
        )
}

fn queue_redundant_recovery(
    state: &mut RuntimeState,
    generation: IntentGeneration,
    current: &Connection,
    snapshot: PairSnapshot,
    now: i64,
) -> bool {
    if state.coordinator.generation() != generation
        || !can_begin_stall_recovery(state.coordinator.status(), state.armed)
        || state.options.is_none()
        || state.pending_redundant_recovery.is_some()
        || state.owned_lease_id.as_deref() != Some(current.lease_id.as_str())
        || current.session_id.as_deref() != Some(snapshot.session.scope.session_id.as_str())
        || !stalled_pair(&snapshot)
    {
        return false;
    }
    state.pending_redundant_recovery = Some(PendingRedundantRecovery {
        generation,
        lease_id: current.lease_id.clone(),
        snapshot,
        retry_frozen: false,
    });
    state.next_retry_at_unix = Some(now);
    true
}

fn redundant_recovery_is_current(state: &RuntimeState, pending: &PendingRedundantRecovery) -> bool {
    state.coordinator.generation() == pending.generation
        && can_begin_stall_recovery(state.coordinator.status(), state.armed)
        && state.options.is_some()
        && state.owned_lease_id.as_deref() == Some(pending.lease_id.as_str())
        && state.pending_redundant_recovery.as_ref() == Some(pending)
}

/// The scheduler owns this step. Injected boundaries are helper Status and Core's
/// exact cold-stop preparation, not a second native/server lifecycle implementation.
async fn advance_redundant_recovery<S, SF, P, PF>(
    state: &Mutex<RuntimeState>,
    now: i64,
    status: S,
    prepare: P,
) -> Option<IntentGeneration>
where
    S: FnOnce() -> SF,
    SF: std::future::Future<Output = Result<Option<PairSnapshot>, ApplicationError>>,
    P: FnOnce(PairSnapshot) -> PF,
    PF: std::future::Future<Output = Result<bool, ApplicationError>>,
{
    let pending = {
        let mut state = state.lock().await;
        let pending = state.pending_redundant_recovery.clone()?;
        if !redundant_recovery_is_current(&state, &pending) {
            state.pending_redundant_recovery = None;
            return None;
        }
        if state.next_retry_at_unix.is_some_and(|next| next > now) {
            return None;
        }
        pending
    };
    let fresh = status().await;
    let snapshot = {
        let mut state = state.lock().await;
        if !redundant_recovery_is_current(&state, &pending) {
            return None;
        }
        let snapshot = match fresh {
            Ok(Some(snapshot)) => snapshot,
            // Unknown/absent is not authority to restart. Retain the same intent.
            _ => {
                state.next_retry_at_unix = Some(now.saturating_add(15));
                return None;
            }
        };
        let frozen_retry = pending.retry_frozen
            && matches!(
                snapshot.session.phase,
                SessionPhase::Stopping | SessionPhase::Stopped
            );
        if snapshot.session.scope != pending.snapshot.session.scope
            || !stalled_pair(&snapshot)
            || (!frozen_retry
                && (snapshot.session.local_revision != pending.snapshot.session.local_revision
                    || snapshot.session.network_epoch != pending.snapshot.session.network_epoch))
        {
            state.pending_redundant_recovery = None;
            state.next_retry_at_unix = None;
            return None;
        }
        snapshot
    };
    let result = prepare(snapshot).await;
    let mut state = state.lock().await;
    if !redundant_recovery_is_current(&state, &pending) {
        return None;
    }
    match result {
        Err(ApplicationError::RecoveryDeferred) => {
            state.next_retry_at_unix = Some(now.saturating_add(1));
            None
        }
        Err(_) => {
            // Freeze may already have closed traffic. Never arm Start on a lost
            // protected-store ACK: retry the same scope via a fresh frozen status.
            state.pending_redundant_recovery.as_mut()?.retry_frozen = true;
            state.next_retry_at_unix = Some(now.saturating_add(15));
            None
        }
        Ok(false) => {
            state.pending_redundant_recovery = None;
            state.next_retry_at_unix = None;
            None
        }
        Ok(true) => {
            let options = state.options.clone()?;
            state
                .coordinator
                .handle_stall(
                    pending.generation,
                    StallTrigger {
                        options,
                        pinned: false,
                        transport: RecoveryTransport::Other,
                    },
                )
                .ok()?;
            #[cfg(any(windows, test))]
            {
                state.recovery_cleanup = Some(pending.snapshot.session.scope);
            }
            state.pending_redundant_recovery = None;
            state.attempt_kind = AttemptKind::Start;
            state.reconcile_before_attempt = true;
            state.repair_before_attempt = false;
            state.refresh_capability_before_attempt = true;
            state.initial_preflight = None;
            state.next_retry_at_unix = None;
            state.retry_not_before_unix = None;
            consume_immediate_retry_slot(&mut state.coordinator, pending.generation, now);
            Some(pending.generation)
        }
    }
}

async fn pending_stop_generation(state: &Mutex<RuntimeState>) -> Option<IntentGeneration> {
    let state = state.lock().await;
    (!state.coordinator.attempt_in_progress()).then(|| state.coordinator.generation())
}

#[derive(Debug, PartialEq, Eq)]
enum StopCompletionAction {
    Recover,
    #[cfg(any(target_os = "macos", windows))]
    Refresh,
}

fn pending_stop_action(
    state: &mut RuntimeState,
    generation: IntentGeneration,
    completion: &nelomai_client_application::PendingStopCompletion,
    epoch_current: bool,
    now: i64,
) -> Option<StopCompletionAction> {
    if !epoch_current || state.coordinator.generation() != generation {
        return None;
    }
    // The worker sets these receipts only after retiring the exact journal
    // entry. A cancelled intent may invalidate the UI's last observation,
    // but must never wake recovery or declare that a new Start is allowed.
    #[cfg(any(target_os = "macos", windows))]
    if !state.armed
        && state.cancel_epoch.is_none()
        && state.coordinator.status() == ConnectionIntentStatus::None
        && !state.coordinator.attempt_in_progress()
        && state.coordinator.completed_connection().is_none()
        && (completion.cleaned_pair.is_some()
            || completion.cleaned_singleton
            || completion.cleaned_base.is_some())
    {
        return Some(StopCompletionAction::Refresh);
    }
    queue_engine_recovery(state, generation, completion, now)
        .then_some(StopCompletionAction::Recover)
}

/// Only a completed cleanup of the connected intent can arm a new Start.
/// An explicit Stop/Logout invalidates its saved epoch before waiting on gates.
fn queue_engine_recovery(
    state: &mut RuntimeState,
    generation: IntentGeneration,
    completion: &nelomai_client_application::PendingStopCompletion,
    now: i64,
) -> bool {
    if !state.armed
        || state.coordinator.generation() != generation
        || state.cancel_epoch != Some(completion.cancel_epoch)
    {
        return false;
    }
    // handle_stall has already retired completed_connection(). Wake its
    // existing retry only once, without rearming a cancelled intent, resetting
    // the retry budget or bypassing reconciliation or a server Retry-After.
    #[cfg(any(windows, test))]
    if state.coordinator.status() == ConnectionIntentStatus::Recovering
        && state.reconcile_before_attempt
        && !state.coordinator.attempt_in_progress()
        && state.recovery_cleanup.is_some()
        && state.recovery_cleanup == completion.cleaned_pair
    {
        state.recovery_cleanup = None;
        let next = retry_at_after_wakeup(state.retry_not_before_unix, now);
        if state
            .next_retry_at_unix
            .is_some_and(|scheduled| next < scheduled)
        {
            state.next_retry_at_unix = Some(next);
            return true;
        }
        return false;
    }
    let Some(owned) = state.coordinator.completed_connection() else {
        return false;
    };
    // Failover and member replacement can change the lease projected by the
    // UI. The worker receipt identifies the protected pair that Core retired.
    let matches_connection = match (&completion.cleaned_pair, &completion.cleaned_base) {
        (Some(cleaned), None) => {
            !owned.pinned && owned.session_id.as_deref() == Some(cleaned.session_id.as_str())
        }
        (None, Some(cleaned)) => {
            cleaned.can_recover
                && owned.session_id.as_ref() == Some(&cleaned.session_id)
                && owned.lease_id == cleaned.lease_id
                && completion.connection.lease_id == cleaned.lease_id
        }
        (None, None) => {
            completion.cleaned_singleton
                && owned.session_id.is_none()
                && owned.lease_id == completion.connection.lease_id
                && (!completion.connection.pinned
                    || completion.connection.status == LeaseStatus::Warm)
        }
        (Some(_), Some(_)) => false,
    };
    if !matches_connection {
        return false;
    }
    let Some(options) = state.options.clone() else {
        return false;
    };
    let pinned = if completion.cleaned_base.is_some() {
        owned.pinned
    } else {
        completion.connection.pinned
    };
    if state
        .coordinator
        .handle_stall(
            generation,
            StallTrigger {
                options,
                pinned,
                transport: RecoveryTransport::Other,
            },
        )
        .is_err()
    {
        return false;
    }
    state.pending_redundant_recovery = None;
    state.attempt_kind = AttemptKind::Start;
    state.reconcile_before_attempt = true;
    state.repair_before_attempt = false;
    state.refresh_capability_before_attempt = true;
    state.initial_preflight = None;
    state.retry_not_before_unix = None;
    state.next_retry_at_unix = Some(now);
    true
}

fn initialize_episode(
    state: &mut RuntimeState,
    options: ConnectOptions,
    generation: IntentGeneration,
    now_unix: i64,
    reserve_requested: bool,
) {
    state.pending_redundant_recovery = None;
    #[cfg(target_os = "macos")]
    {
        state.stall_scope = None;
    }
    #[cfg(any(windows, test))]
    {
        state.recovery_cleanup = None;
    }
    state.reserve_requested = reserve_requested;
    state.options = Some(options.normalized_for_layer());
    state.policy = RecoveryPolicyContext::default();
    state.next_retry_at_unix = None;
    state.retry_not_before_unix = None;
    state.reconcile_before_attempt = false;
    state.repair_before_attempt = false;
    state.diagnostics_episode.reset();
    state.retry_count = 0;
    if !state.armed {
        state.attempt_kind = AttemptKind::Start;
    }
    consume_immediate_retry_slot(&mut state.coordinator, generation, now_unix);
}

fn desktop_reserve_eligible(options: &ConnectOptions, requested: bool) -> bool {
    requested
        && options.clone().normalized_for_layer().tic_connection_mode
            == nelomai_contracts::TicConnectionMode::Dynamic
}

fn retry_at_after_wakeup(retry_not_before_unix: Option<i64>, now_unix: i64) -> i64 {
    retry_not_before_unix.unwrap_or(now_unix).max(now_unix)
}

fn recovering_action(
    previous_generation: IntentGeneration,
    generation: IntentGeneration,
    next_retry_at_unix: Option<i64>,
) -> StartRuntimeAction {
    if generation == previous_generation {
        StartRuntimeAction::Wait(next_retry_at_unix)
    } else {
        StartRuntimeAction::Run(generation)
    }
}

fn consume_immediate_retry_slot(
    coordinator: &mut ConnectionIntentCoordinator,
    generation: IntentGeneration,
    now_unix: i64,
) {
    // The active attempt consumes the zero-second schedule entry so its first
    // failure waits two seconds instead of launching a duplicate immediately.
    let _ = coordinator.schedule_retry(generation, now_unix);
}

fn connection_matches_core_state(state: &CoreState, connection: &Connection) -> bool {
    state.phase == Phase::Connected
        && state.connection.as_ref().is_some_and(|current| {
            current.lease_id == connection.lease_id && current.session_id == connection.session_id
        })
}

fn start_after_core_observation(
    state: &mut RuntimeState,
    observed: Option<&(IntentGeneration, Connection)>,
    core: &CoreState,
    cleanup_pending: bool,
    options: ConnectOptions,
    now: i64,
) -> Result<StartDisposition, nelomai_client_core::ConnectionIntentError> {
    // Read the completed identity before awaiting core state; revalidate it here
    // so an old Ready observation cannot retire a newer or in-flight intent.
    if !cleanup_pending
        && core.phase == Phase::Ready
        && state.pending_redundant_recovery.is_none()
        && observed.is_some_and(|(generation, connection)| {
            *generation == state.coordinator.generation()
                && state.coordinator.completed_connection() == Some(connection)
                // Core retains the confirmed Stop response for UI/lease metadata.
                // A fully retired session is omitted by the panel Stop view.
                // Require this same lease and reject any explicit foreign session
                // before retiring the completed intent observed before the await.
                && core.connection.as_ref().is_none_or(|stopped| {
                    stopped.lease_id == connection.lease_id
                        && (stopped.session_id.is_none()
                            || stopped.session_id == connection.session_id)
                        && matches!(
                            stopped.status,
                            LeaseStatus::Released | LeaseStatus::Failed | LeaseStatus::Warm
                        )
                })
        })
    {
        let generation = state.coordinator.generation();
        if state.coordinator.cancel_intent(generation) {
            state.armed = false;
            state.owned_lease_id = None;
            state.attempt_kind = AttemptKind::Start;
        }
    }
    state.coordinator.start_or_resume(options, now)
}

fn can_begin_stall_recovery(status: ConnectionIntentStatus, armed: bool) -> bool {
    armed && status == ConnectionIntentStatus::None
}

fn attempt_is_current_after_async_boundary(
    coordinator: &mut ConnectionIntentCoordinator,
    generation: IntentGeneration,
) -> bool {
    if coordinator.generation() == generation
        && coordinator.status() != ConnectionIntentStatus::None
    {
        return true;
    }
    coordinator.complete_compensation(generation);
    false
}

#[cfg(any(target_os = "macos", test))]
fn attempt_kind_for_stall_plan(plan: StallRecoveryPlan) -> AttemptKind {
    match plan {
        StallRecoveryPlan::ReplaceDynamic { .. } | StallRecoveryPlan::PreservePeer => {
            AttemptKind::StallReplacement
        }
    }
}

fn advance_stall_retry(
    state: &mut RuntimeState,
    generation: IntentGeneration,
    current: &CoreState,
    error: &ApplicationError,
) {
    // An accepted V2 Stop removes the old connection. A failed replacement
    // Start can then leave only its journal, which ordinary Start replays.
    if state.coordinator.generation() == generation
        && current.connection.as_ref().is_none_or(|connection| {
            matches!(
                connection.status,
                LeaseStatus::Released | LeaseStatus::Failed
            ) || (matches!(error, ApplicationError::RecoveryDeferred)
                && connection.status == LeaseStatus::Warm)
        })
    {
        state.attempt_kind = AttemptKind::Start;
    }
}

fn attempt_reports_recovery(attempt_kind: AttemptKind, retry_count: u32) -> bool {
    retry_count > 0 || attempt_kind != AttemptKind::Start
}

fn next_capability_refresh_requirement(current: bool, decision: RecoveryDecision) -> bool {
    current || decision == RecoveryDecision::RetryNewOperation
}

fn next_reconcile_requirement(current: bool, decision: RecoveryDecision) -> bool {
    current
        || matches!(
            decision,
            RecoveryDecision::ReconcileThenRetry | RecoveryDecision::ReconcileOnce
        )
}

fn recovery_capability_result(
    capability: Option<&ConnectionIntentCapability>,
    now_unix: i64,
) -> Result<(), ApplicationError> {
    if allows_new_connection_intent_operation(capability, now_unix) {
        return Ok(());
    }
    Err(ApplicationError::Core(CoreError::Api(
        CoreApiError::Rejected {
            code: "recovery_contract_unavailable".to_string(),
            message: "Автоматическое восстановление временно недоступно".to_string(),
            retry_after_seconds: None,
        },
    )))
}

fn initial_desktop_start_mode(
    capability: Option<&ConnectionIntentCapability>,
    now_unix: i64,
) -> InitialDesktopStartMode {
    if allows_new_connection_intent_operation(capability, now_unix) {
        InitialDesktopStartMode::Recovery
    } else {
        InitialDesktopStartMode::Legacy
    }
}

fn quick_toggle_placeholder_options() -> ConnectOptions {
    ConnectOptions {
        layer: nelomai_contracts::Layer::Stray,
        tic_connection_mode: nelomai_contracts::TicConnectionMode::Dynamic,
        route_mode: nelomai_contracts::RouteMode::Standalone,
        egress_mode: nelomai_contracts::EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: true,
    }
}

fn initial_desktop_preflight_action(
    start_mode: InitialDesktopStartMode,
    preflight_succeeded: bool,
) -> InitialDesktopPreflightAction {
    match (start_mode, preflight_succeeded) {
        (_, false) => InitialDesktopPreflightAction::RetryIntent,
        (InitialDesktopStartMode::Recovery, true) => {
            InitialDesktopPreflightAction::ContinueRecovery
        }
        (InitialDesktopStartMode::Legacy, true) => InitialDesktopPreflightAction::RunLegacy,
    }
}

#[cfg(any(target_os = "macos", test))]
fn local_recovery_connection(
    core_state: &CoreState,
    expected_generation: IntentGeneration,
    current_generation: IntentGeneration,
    armed: bool,
    owned_lease_id: Option<&str>,
    lease_id: &str,
) -> Option<Connection> {
    if expected_generation != current_generation
        || !armed
        || owned_lease_id != Some(lease_id)
        || core_state.phase != Phase::Connected
    {
        return None;
    }
    core_state
        .connection
        .clone()
        .filter(|connection| connection.lease_id == lease_id)
}

fn record_recovery_success(
    diagnostics: &AppDiagnostics,
    lease_id: &str,
    specialized_event: Option<&str>,
) {
    if let Some(event) = specialized_event {
        diagnostics.record_named(event, Some(lease_id), None, None);
    }
    diagnostics.record_connection_intent(ConnectionIntentDiagnosticEvent::Recovered);
}

fn update_policy_context(
    context: &mut RecoveryPolicyContext,
    code: &str,
    decision: RecoveryDecision,
) {
    if decision == RecoveryDecision::ReconcileOnce {
        context.stalled_reconcile_attempted = true;
        return;
    }
    if decision != RecoveryDecision::RetryOnce {
        return;
    }
    match code {
        "service_unavailable" | "tunnel_adapter_lost" => context.service_recovery_attempted = true,
        "amneziawg_profile_mismatch"
        | "awg3_profile_apply_failed"
        | "awg3_profile_transform_mismatch" => context.profile_reissue_attempted = true,
        _ => {}
    }
}

fn stable_error_code(error: &ApplicationError) -> String {
    fn api_code(error: &CoreApiError) -> String {
        match error {
            CoreApiError::Unauthorized => "signed_out".to_string(),
            CoreApiError::AccessExpired => "access_expired".to_string(),
            CoreApiError::Retryable => "transport_error".to_string(),
            CoreApiError::Rejected { code, .. } => code.clone(),
        }
    }

    match error {
        ApplicationError::Storage => "storage_unavailable".to_string(),
        ApplicationError::RecoveryDeferred => "recovery_power_deferred".to_string(),
        ApplicationError::Clock => "clock_unavailable".to_string(),
        ApplicationError::Api(error) => api_code(error),
        ApplicationError::Core(error) => match error {
            CoreError::AuthenticationOutcomeUnknown => "authentication_outcome_unknown".to_string(),
            CoreError::AuthRecoveryRequired => "auth_recovery_required".to_string(),
            CoreError::AuthRefreshPending => "auth_refresh_pending".to_string(),
            CoreError::SignedOut => "signed_out".to_string(),
            CoreError::AccessExpired => "access_expired".to_string(),
            CoreError::UpdateRequired => "update_required".to_string(),
            CoreError::SavedConnectionUnavailable => "saved_connection_unavailable".to_string(),
            CoreError::StartCancelled => "connection_intent_cancelled".to_string(),
            CoreError::RecoveryDeferred => "recovery_power_deferred".to_string(),
            CoreError::Storage => "storage_unavailable".to_string(),
            CoreError::Api(error) => api_code(error),
            CoreError::Tunnel(code) | CoreError::SplitTunnel(code) => code.clone(),
        },
    }
}

fn error_retry_after_seconds(error: &ApplicationError) -> Option<u64> {
    fn core(error: &CoreApiError) -> Option<u64> {
        match error {
            CoreApiError::Rejected {
                retry_after_seconds,
                ..
            } => *retry_after_seconds,
            _ => None,
        }
    }

    match error {
        ApplicationError::Api(error) => core(error),
        ApplicationError::Core(CoreError::Api(error)) => core(error),
        _ => None,
    }
}

#[cfg(test)]
#[path = "connection_intent_recovery_tests.rs"]
mod recovery_integration;

#[cfg(test)]
mod tests {
    use super::{advance_redundant_recovery, queue_redundant_recovery};
    use super::{
        attempt_is_current_after_async_boundary, attempt_kind_for_stall_plan,
        attempt_reports_recovery, can_begin_stall_recovery, connection_matches_core_state,
        consume_immediate_retry_slot, error_retry_after_seconds, initial_desktop_preflight_action,
        initial_desktop_start_mode, local_recovery_connection, next_capability_refresh_requirement,
        next_reconcile_requirement, quick_toggle_placeholder_options, record_recovery_success,
        recovering_action, recovery_capability_result, retry_at_after_wakeup,
        show_slow_recovery_notification, stable_error_code, update_policy_context, AttemptKind,
        InitialDesktopPreflightAction, InitialDesktopStartMode, SlowRecoveryNotifier,
        StartRuntimeAction,
    };
    use super::{desktop_reserve_eligible, initialize_episode, RuntimeState};
    use crate::{diagnostics::AppDiagnostics, resource_usage::ResourceSnapshot};
    use nelomai_client_application::ApplicationError;
    use nelomai_client_core::{
        classify_recovery, ConnectOptions, ConnectionIntentCoordinator, CoreApiError, CoreError,
        CoreState, IntentGeneration, Phase, RecoveryDecision, RecoveryPolicyContext,
        StartDisposition,
    };
    use nelomai_client_tunnel::redundancy::{
        protocol::Snapshot as PairSnapshot,
        session::{SessionPhase, SessionState},
        SessionScope, Slot,
    };
    use nelomai_contracts::{
        Connection, ConnectionIntentCapability, EgressMode, Layer, LeaseStatus, RouteMode,
        TicConnectionMode,
    };
    use tokio::sync::Mutex;

    struct CountingNotifier(std::sync::atomic::AtomicUsize);

    fn redundant_fixture() -> (RuntimeState, Connection, PairSnapshot) {
        let mut state = RuntimeState::default();
        let options = quick_toggle_placeholder_options();
        let StartDisposition::Recovering { generation, .. } = state
            .coordinator
            .start_or_resume(options.clone(), 10)
            .unwrap()
        else {
            panic!("new intent")
        };
        initialize_episode(&mut state, options, generation, 10, true);
        let mut current = connection("lease-a");
        current.session_id = Some("11111111-1111-4111-8111-111111111111".into());
        assert!(state.coordinator.begin_attempt(generation));
        assert_eq!(
            state
                .coordinator
                .mark_connected(generation, current.clone()),
            RecoveryDecision::Accept
        );
        state.armed = true;
        state.owned_lease_id = Some(current.lease_id.clone());
        let scope = SessionScope {
            runtime: nelomai_contracts::RuntimeSlot::Latest,
            runtime_generation: 1,
            connection_generation: 1,
            session_id: current.session_id.clone().unwrap(),
        };
        let mut session = SessionState::new(scope.clone(), Slot::A, 0, 0).unwrap();
        session.primary_started(&scope).unwrap();
        session
            .standby_installed(session.install_ticket(&scope, Slot::B).unwrap(), 0)
            .unwrap();
        let snapshot = PairSnapshot {
            session: session.snapshot(),
            leases: [Some("lease-a".into()), Some("lease-b".into())],
            current_leases: [Some("lease-a".into()), Some("lease-b".into())],
            primary_ready: false,
            standby_ready: false,
            standby_failed: true,
            stalled: true,
            cleanup_pending: false,
            retirement_pending: false,
            warm_stop_v1: true,
        };
        (state, current, snapshot)
    }

    #[tokio::test]
    async fn redundant_stall_cold_cleanup_arms_reserve_v2_start_not_single_replacement() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        let options = state.options.clone();
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        assert_eq!(
            state.coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
        let state = Mutex::new(state);
        let expected = snapshot.clone();
        let run = advance_redundant_recovery(
            &state,
            20,
            || async { Ok(Some(snapshot.clone())) },
            |observed| async move {
                assert_eq!(observed, expected);
                Ok(true)
            },
        )
        .await;
        assert_eq!(run, Some(generation));
        let mut state = state.lock().await;
        assert_eq!(state.attempt_kind, AttemptKind::Start);
        assert!(state.reconcile_before_attempt);
        assert!(state.reserve_requested);
        assert_eq!(state.options, options);
        assert!(state.coordinator.begin_attempt(generation));
        assert!(desktop_reserve_eligible(
            state.options.as_ref().unwrap(),
            state.reserve_requested
        ));
    }

    #[tokio::test]
    async fn redundant_stall_save_error_retains_intent_and_retries_frozen_stopped_snapshot() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async { Ok(Some(snapshot.clone())) },
                |_| async { Err(ApplicationError::Storage) }
            )
            .await,
            None
        );
        {
            let state = state.lock().await;
            assert!(state.pending_redundant_recovery.is_some());
            assert_eq!(
                state.coordinator.status(),
                nelomai_client_core::ConnectionIntentStatus::None
            );
            assert!(!state.reconcile_before_attempt);
            assert_eq!(state.next_retry_at_unix, Some(35));
        }
        let mut frozen = snapshot;
        frozen.session.phase = SessionPhase::Stopped;
        frozen.session.local_revision += 2;
        let expected = frozen.clone();
        assert_eq!(
            advance_redundant_recovery(
                &state,
                35,
                || async { Ok(Some(frozen)) },
                |observed| async move {
                    assert_eq!(observed, expected);
                    Ok(true)
                }
            )
            .await,
            Some(generation)
        );
        assert!(state.lock().await.reconcile_before_attempt);
    }

    #[tokio::test]
    async fn redundant_stall_cancel_during_cold_prepare_never_restarts() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async { Ok(Some(snapshot)) },
                |_| async {
                    assert!(state.lock().await.coordinator.cancel_intent(generation));
                    Ok(true)
                }
            )
            .await,
            None
        );
        assert!(!state.lock().await.reconcile_before_attempt);
    }

    #[tokio::test]
    async fn redundant_stall_fresh_health_foreign_scope_or_revision_prevents_cold_prepare() {
        for change in 0..4 {
            let (mut state, current, snapshot) = redundant_fixture();
            let generation = state.coordinator.generation();
            assert!(queue_redundant_recovery(
                &mut state,
                generation,
                &current,
                snapshot.clone(),
                20
            ));
            let mut fresh = snapshot;
            match change {
                0 => fresh.primary_ready = true,
                1 => fresh.session.scope.connection_generation += 1,
                2 => fresh.session.local_revision += 1,
                _ => fresh.session.network_epoch += 1,
            }
            assert_eq!(
                advance_redundant_recovery(
                    &Mutex::new(state),
                    20,
                    || async { Ok(Some(fresh)) },
                    |_| async { panic!("stale observation cannot authorize a stop") }
                )
                .await,
                None
            );
        }
    }

    #[tokio::test]
    async fn redundant_stall_cancel_while_reading_status_prevents_prepare() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async {
                    state.lock().await.coordinator.cancel_intent(generation);
                    Ok(Some(snapshot))
                },
                |_| async { panic!("cancelled intent") }
            )
            .await,
            None
        );
    }

    #[tokio::test]
    async fn redundant_stall_unknown_status_retains_retry_without_start_authority() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        assert!(queue_redundant_recovery(
            &mut state, generation, &current, snapshot, 20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async { Err(ApplicationError::Storage) },
                |_| async { panic!("unknown cannot stop") }
            )
            .await,
            None
        );
        assert!(state.lock().await.pending_redundant_recovery.is_some());
        assert_eq!(
            advance_redundant_recovery(
                &state,
                21,
                || async { panic!("retry delay") },
                |_| async { panic!("retry delay") }
            )
            .await,
            None
        );
        assert_eq!(
            advance_redundant_recovery(
                &state,
                35,
                || async { Ok(None) },
                |_| async { panic!("absence cannot stop") }
            )
            .await,
            None
        );
        assert!(!state.lock().await.reconcile_before_attempt);
    }

    #[tokio::test]
    async fn redundant_stall_atomic_rejection_never_arms_start() {
        let (mut state, current, snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async { Ok(Some(snapshot)) },
                |_| async { Ok(false) }
            )
            .await,
            None
        );
        let state = state.lock().await;
        assert!(state.pending_redundant_recovery.is_none());
        assert!(!state.reconcile_before_attempt);
        assert_eq!(
            state.coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
    }

    #[tokio::test]
    async fn redundant_stall_native_active_b_keeps_original_intent_lease_and_options() {
        let (mut state, current, mut snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        snapshot.session.active = Slot::B;
        snapshot.session.role_confirmed = false;
        snapshot.session.local_revision += 1;
        // CURRENT A may have been replaced while the intent's original lease
        // still identifies its UI connection. Core validates the canonical map.
        snapshot.leases[0] = Some("replacement-a".into());
        snapshot.current_leases[0] = Some("replacement-a".into());
        snapshot.session.membership_generation += 1;
        assert!(queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        let state = Mutex::new(state);
        assert_eq!(
            advance_redundant_recovery(
                &state,
                20,
                || async { Ok(Some(snapshot)) },
                |observed| async move {
                    assert_eq!(observed.session.active, Slot::B);
                    Ok(true)
                }
            )
            .await,
            Some(generation)
        );
        assert_eq!(
            state.lock().await.owned_lease_id.as_deref(),
            Some("lease-a")
        );
    }

    #[test]
    fn redundant_stall_queue_rejects_late_owner_and_accepts_frozen_retry() {
        let (mut state, mut current, mut snapshot) = redundant_fixture();
        let generation = state.coordinator.generation();
        current.session_id = Some("different-session".into());
        assert!(!queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        current.session_id = Some(snapshot.session.scope.session_id.clone());
        current.lease_id = "old-lease".into();
        assert!(!queue_redundant_recovery(
            &mut state,
            generation,
            &current,
            snapshot.clone(),
            20
        ));
        current.lease_id = "lease-a".into();
        snapshot.session.phase = SessionPhase::Stopping;
        assert!(queue_redundant_recovery(
            &mut state, generation, &current, snapshot, 20
        ));
    }

    impl SlowRecoveryNotifier for CountingNotifier {
        fn show(&self, title: &str, body: &str) -> Result<(), String> {
            assert_eq!(title, "Проверяем подключение");
            assert!(body.contains("автоматически"));
            assert!(!body.contains("недоступна"));
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn slow_recovery_system_notification_uses_injectable_notifier() {
        let notifier = CountingNotifier(std::sync::atomic::AtomicUsize::new(0));
        show_slow_recovery_notification(&notifier).unwrap();
        assert_eq!(notifier.0.load(std::sync::atomic::Ordering::SeqCst), 1,);
    }

    #[test]
    fn desktop_reserve_is_frozen_for_an_episode_and_changes_only_on_new_intent() {
        let mut state = RuntimeState::default();
        let options = quick_toggle_placeholder_options();
        let StartDisposition::Recovering { generation, .. } = state
            .coordinator
            .start_or_resume(options.clone(), 10)
            .unwrap()
        else {
            panic!("new intent");
        };
        initialize_episode(&mut state, options.clone(), generation, 10, true);
        assert!(state.reserve_requested);
        let StartDisposition::Recovering {
            generation: retry, ..
        } = state
            .coordinator
            .start_or_resume(options.clone(), 11)
            .unwrap()
        else {
            panic!("same intent");
        };
        assert_eq!(
            recovering_action(generation, retry, Some(20)),
            StartRuntimeAction::Wait(Some(20))
        );
        assert!(
            state.reserve_requested,
            "retry must not re-read an off preference"
        );
        assert!(state.coordinator.cancel_intent(generation));
        let StartDisposition::Recovering {
            generation: next, ..
        } = state
            .coordinator
            .start_or_resume(options.clone(), 30)
            .unwrap()
        else {
            panic!("new intent");
        };
        initialize_episode(&mut state, options, next, 30, false);
        assert!(!state.reserve_requested);
    }

    #[test]
    fn desktop_reserve_uses_dynamic_only_after_quick_toggle_options_resolve() {
        let options = quick_toggle_placeholder_options();
        assert!(desktop_reserve_eligible(&options, true));
        assert!(!desktop_reserve_eligible(&options, false));
        assert!(!desktop_reserve_eligible(
            &ConnectOptions::android_default(),
            true
        ));
    }

    fn connection(lease_id: &str) -> Connection {
        Connection {
            lease_id: lease_id.to_string(),
            session_id: None,
            async_stop_v1: false,
            pool_id: Some("pool".to_string()),
            layer: Layer::Stray,
            transport_protocol: Default::default(),
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probe_url: None,
            status: LeaseStatus::Connected,
            pinned: false,
            stopped_at: None,
        }
    }

    #[test]
    fn retryable_transport_and_stable_backend_codes_feed_the_shared_classifier() {
        assert_eq!(
            stable_error_code(&ApplicationError::Core(CoreError::Api(
                CoreApiError::Retryable,
            ))),
            "transport_error"
        );
        assert_eq!(
            stable_error_code(&ApplicationError::Core(CoreError::Tunnel(
                "service_unavailable".to_string(),
            ))),
            "service_unavailable"
        );
    }

    #[test]
    fn lost_start_adapter_gets_one_retry_per_intent() {
        let error = ApplicationError::Core(CoreError::Tunnel("tunnel_adapter_lost".into()));
        let code = stable_error_code(&error);
        let mut policy = RecoveryPolicyContext::default();
        let first = classify_recovery(&code, policy);
        assert_eq!(first, RecoveryDecision::RetryOnce);
        update_policy_context(&mut policy, &code, first);
        assert_eq!(classify_recovery(&code, policy), RecoveryDecision::Terminal);
        assert_eq!(
            classify_recovery("redundant_actor_failed", RecoveryPolicyContext::default()),
            RecoveryDecision::Terminal
        );
    }

    #[test]
    fn bounded_retry_after_reaches_the_runtime_policy() {
        let error = ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
            code: "connection_stall_recycle_rate_limited".to_string(),
            message: "retry later".to_string(),
            retry_after_seconds: Some(120),
        }));

        assert_eq!(error_retry_after_seconds(&error), Some(120));
    }

    #[test]
    fn reconcile_once_is_bounded_after_the_first_attempt() {
        let mut context = RecoveryPolicyContext::default();
        let first = classify_recovery("connection_stall_not_recyclable", context);
        assert_eq!(first, RecoveryDecision::ReconcileOnce);
        update_policy_context(&mut context, "connection_stall_not_recyclable", first);
        assert_eq!(
            classify_recovery("connection_stall_not_recyclable", context),
            RecoveryDecision::Terminal
        );
    }

    #[test]
    fn nonterminal_server_reconcile_result_keeps_reconcile_as_the_next_action() {
        assert!(next_reconcile_requirement(
            true,
            RecoveryDecision::RetryAfter(1)
        ));
        assert!(next_reconcile_requirement(
            true,
            RecoveryDecision::RetrySameOperation
        ));
        assert!(next_reconcile_requirement(
            false,
            RecoveryDecision::ReconcileThenRetry
        ));
        assert!(!next_reconcile_requirement(
            false,
            RecoveryDecision::RetryAfter(1)
        ));
    }

    #[test]
    fn immediate_attempt_consumes_zero_delay_for_initial_and_stall_recovery() {
        let mut coordinator = ConnectionIntentCoordinator::default();
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        };
        let StartDisposition::Recovering { generation, .. } =
            coordinator.start_or_resume(options, 100).unwrap()
        else {
            panic!("expected recovering intent");
        };

        consume_immediate_retry_slot(&mut coordinator, generation, 100);

        assert_eq!(coordinator.schedule_retry(generation, 100), Some(102));
    }

    #[test]
    fn repeated_start_waits_for_the_existing_generation_instead_of_bypassing_backoff() {
        let mut coordinator = ConnectionIntentCoordinator::default();
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        };
        let StartDisposition::Recovering { generation, .. } =
            coordinator.start_or_resume(options, 100).unwrap()
        else {
            panic!("expected recovering intent");
        };

        assert_eq!(
            recovering_action(generation, generation, Some(102)),
            StartRuntimeAction::Wait(Some(102)),
        );
    }

    #[test]
    fn network_wakeup_never_shortens_a_server_retry_deadline() {
        assert_eq!(retry_at_after_wakeup(Some(130), 100), 130);
        assert_eq!(retry_at_after_wakeup(Some(90), 100), 100);
        assert_eq!(retry_at_after_wakeup(None, 100), 100);
    }

    #[test]
    fn cached_connected_result_must_match_the_current_core_lease() {
        let cached = connection("lease-old");
        assert!(connection_matches_core_state(
            &CoreState {
                phase: Phase::Connected,
                connection: Some(cached.clone()),
            },
            &cached,
        ));
        assert!(!connection_matches_core_state(
            &CoreState {
                phase: Phase::Ready,
                connection: Some(cached.clone()),
            },
            &cached,
        ));
        assert!(!connection_matches_core_state(
            &CoreState {
                phase: Phase::Connected,
                connection: Some(connection("lease-new")),
            },
            &cached,
        ));
        let mut old = cached.clone();
        old.session_id = Some("old-session".into());
        let mut successor = cached;
        successor.session_id = Some("new-session".into());
        assert!(!connection_matches_core_state(
            &CoreState {
                phase: Phase::Connected,
                connection: Some(successor),
            },
            &old,
        ));
    }

    fn completed_ordinary_intent() -> (super::RuntimeState, Connection) {
        let mut state = super::RuntimeState::default();
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        };
        let StartDisposition::Recovering { generation, .. } = state
            .coordinator
            .start_or_resume(options.clone(), 10)
            .unwrap()
        else {
            panic!("initial attempt")
        };
        assert!(state.coordinator.begin_attempt(generation));
        let current = connection("completed-ordinary-lease");
        assert_eq!(
            state
                .coordinator
                .mark_connected(generation, current.clone()),
            RecoveryDecision::Accept
        );
        state.options = Some(options);
        state.armed = true;
        state.owned_lease_id = Some(current.lease_id.clone());
        state.attempt_kind = AttemptKind::StallReplacement;
        (state, current)
    }

    #[test]
    fn completed_ordinary_stop_allows_protocol_switch_with_retained_or_absent_record() {
        for status in [
            None,
            Some(LeaseStatus::Released),
            Some(LeaseStatus::Failed),
            Some(LeaseStatus::Warm),
        ] {
            let (mut state, current) = completed_ordinary_intent();
            let generation = state.coordinator.generation();
            let observed = (generation, current.clone());
            let retained = status.map(|status| Connection { status, ..current });
            let mut options = state.options.clone().unwrap();
            options.layer = Layer::Tic;
            let result = super::start_after_core_observation(
                &mut state,
                Some(&observed),
                &CoreState {
                    phase: Phase::Ready,
                    connection: retained,
                },
                false,
                options,
                20,
            )
            .expect("confirmed ordinary Stop must allow switching protocol");
            assert!(
                matches!(result, StartDisposition::Recovering { generation: next, .. } if next.value() > generation.value())
            );
            assert!(!state.armed);
            assert!(state.owned_lease_id.is_none());
            assert_eq!(state.attempt_kind, AttemptKind::Start);
        }
    }

    #[test]
    fn completed_intent_retirement_accepts_only_absent_or_matching_retired_session() {
        for session in [None, Some("owned-session")] {
            let (mut state, mut current) = completed_ordinary_intent();
            let generation = state.coordinator.generation();
            current.session_id = Some("owned-session".into());
            assert!(state.coordinator.begin_attempt(generation));
            assert_eq!(
                state
                    .coordinator
                    .mark_connected(generation, current.clone()),
                RecoveryDecision::Accept
            );
            let observed = (generation, current.clone());
            let mut stopped = current;
            stopped.status = LeaseStatus::Released;
            stopped.session_id = session.map(str::to_owned);
            let mut options = state.options.clone().unwrap();
            options.layer = Layer::Tic;
            assert!(matches!(
                super::start_after_core_observation(
                    &mut state,
                    Some(&observed),
                    &CoreState {
                        phase: Phase::Ready,
                        connection: Some(stopped)
                    },
                    false,
                    options,
                    20,
                ),
                Ok(StartDisposition::Recovering { .. })
            ));
        }
    }

    #[test]
    fn retired_record_cannot_release_foreign_live_or_pending_ordinary_intent() {
        for case in [
            "foreign_lease",
            "foreign_session",
            "connected",
            "issued",
            "allocating",
            "stopping",
            "connecting",
            "pending_cleanup",
        ] {
            let (mut state, current) = completed_ordinary_intent();
            let generation = state.coordinator.generation();
            let observed = (generation, current.clone());
            let mut stopped = current.clone();
            stopped.status = LeaseStatus::Released;
            let mut phase = Phase::Ready;
            match case {
                "foreign_lease" => stopped.lease_id = "foreign".into(),
                "foreign_session" => stopped.session_id = Some("foreign".into()),
                "connected" => stopped.status = LeaseStatus::Connected,
                "issued" => stopped.status = LeaseStatus::Issued,
                "allocating" => stopped.status = LeaseStatus::Allocating,
                "stopping" => phase = Phase::Stopping,
                "connecting" => phase = Phase::Connecting,
                _ => {}
            }
            let mut options = state.options.clone().unwrap();
            options.layer = Layer::Tic;
            assert_eq!(
                super::start_after_core_observation(
                    &mut state,
                    Some(&observed),
                    &CoreState {
                        phase,
                        connection: Some(stopped)
                    },
                    case == "pending_cleanup",
                    options,
                    20,
                ),
                Err(nelomai_client_core::ConnectionIntentError::DifferentIntentActive),
                "{case}"
            );
            assert_eq!(state.coordinator.generation(), generation, "{case}");
            assert!(state.armed, "{case}");
            assert_eq!(
                state.owned_lease_id.as_deref(),
                Some(current.lease_id.as_str()),
                "{case}"
            );
        }
    }

    #[test]
    fn idle_core_observation_never_retires_new_or_inflight_ordinary_intent() {
        for case in [
            "no_observation",
            "old_generation",
            "wrong_identity",
            "attempt",
            "retry",
            "new_generation",
        ] {
            let (mut state, current) = completed_ordinary_intent();
            let generation = state.coordinator.generation();
            let mut observed = Some((generation, current.clone()));
            match case {
                "no_observation" => observed = None,
                "old_generation" => {
                    observed.as_mut().unwrap().0 =
                        ConnectionIntentCoordinator::default().generation()
                }
                "wrong_identity" => observed.as_mut().unwrap().1 = connection("foreign"),
                "attempt" => assert!(state.coordinator.begin_attempt(generation)),
                "retry" => assert!(state.coordinator.schedule_retry(generation, 20).is_some()),
                "new_generation" => {
                    assert!(state.coordinator.cancel_intent(generation));
                    let StartDisposition::Recovering {
                        generation: next, ..
                    } = state
                        .coordinator
                        .start_or_resume(state.options.clone().unwrap(), 20)
                        .unwrap()
                    else {
                        panic!("new attempt")
                    };
                    assert!(state.coordinator.begin_attempt(next));
                    assert_eq!(
                        state.coordinator.mark_connected(next, current.clone()),
                        RecoveryDecision::Accept
                    );
                }
                _ => unreachable!(),
            }
            let expected_generation = state.coordinator.generation();
            let mut options = state.options.clone().unwrap();
            options.layer = Layer::Tic;
            assert_eq!(
                super::start_after_core_observation(
                    &mut state,
                    observed.as_ref(),
                    &CoreState {
                        phase: Phase::Ready,
                        connection: None
                    },
                    false,
                    options,
                    21,
                ),
                Err(nelomai_client_core::ConnectionIntentError::DifferentIntentActive),
                "{case}"
            );
            assert_eq!(
                state.coordinator.generation(),
                expected_generation,
                "{case}"
            );
            assert!(state.armed, "{case}");
            assert_eq!(
                state.owned_lease_id.as_deref(),
                Some(current.lease_id.as_str()),
                "{case}"
            );
        }
    }

    #[test]
    fn stopped_pair_allows_a_different_protocol_after_core_cleanup() {
        let (mut state, current, _) = redundant_fixture();
        let old_generation = state.coordinator.generation();
        let observed = (old_generation, current);
        let mut options = state.options.clone().unwrap();
        options.layer = if options.layer == Layer::Stray {
            Layer::Tic
        } else {
            Layer::Stray
        };
        let result = super::start_after_core_observation(
            &mut state,
            Some(&observed),
            &CoreState {
                phase: Phase::Ready,
                connection: None,
            },
            false,
            options,
            20,
        )
        .expect("completed local/server cleanup must not retain an old protocol intent");
        let StartDisposition::Recovering { generation, .. } = result else {
            panic!("a new protocol needs a new attempt")
        };
        assert!(generation.value() > old_generation.value());
        assert!(!state.armed);
        assert!(state.owned_lease_id.is_none());
        assert_eq!(state.attempt_kind, AttemptKind::Start);
    }

    #[test]
    fn completed_stop_record_allows_protocol_switch_without_losing_identity_guards() {
        for status in [
            LeaseStatus::Released,
            LeaseStatus::Failed,
            LeaseStatus::Warm,
        ] {
            for keep_session_metadata in [false, true] {
                let (mut state, current, _) = redundant_fixture();
                let generation = state.coordinator.generation();
                let observed = (generation, current.clone());
                let mut stopped = current;
                stopped.status = status;
                if !keep_session_metadata {
                    stopped.session_id = None;
                }
                let mut options = state.options.clone().unwrap();
                options.layer = Layer::Tic;
                assert_ne!(options.layer, state.options.as_ref().unwrap().layer);
                let result = super::start_after_core_observation(
                    &mut state,
                    Some(&observed),
                    &CoreState {
                        phase: Phase::Ready,
                        connection: Some(stopped),
                    },
                    false,
                    options,
                    20,
                )
                .expect("Core retains the confirmed Stop response, not an empty connection");
                assert!(
                    matches!(result, StartDisposition::Recovering { generation: next, .. } if next.value() > generation.value())
                );
            }
        }
    }

    #[test]
    fn stopped_record_does_not_authorize_retiring_another_or_live_intent() {
        for case in 0..7 {
            let (mut state, current, _) = redundant_fixture();
            let generation = state.coordinator.generation();
            let observed = (generation, current.clone());
            let mut stopped = current.clone();
            stopped.status = LeaseStatus::Released;
            let mut phase = Phase::Ready;
            match case {
                0 => stopped.lease_id = "foreign".into(),
                1 => stopped.session_id = Some("foreign-session".into()),
                2 => {
                    stopped.lease_id = "foreign".into();
                    stopped.session_id = None;
                }
                3 => stopped.status = LeaseStatus::Connected,
                4 => stopped.status = LeaseStatus::Issued,
                5 => stopped.status = LeaseStatus::Allocating,
                6 => phase = Phase::Stopping,
                _ => unreachable!(),
            }
            let mut options = state.options.clone().unwrap();
            options.layer = Layer::Tic;
            assert_eq!(
                super::start_after_core_observation(
                    &mut state,
                    Some(&observed),
                    &CoreState {
                        phase,
                        connection: Some(stopped)
                    },
                    false,
                    options,
                    20,
                ),
                Err(nelomai_client_core::ConnectionIntentError::DifferentIntentActive),
                "case {case}"
            );
            assert_eq!(state.coordinator.generation(), generation);
            assert!(state.armed);
            assert_eq!(
                state.owned_lease_id.as_deref(),
                Some(current.lease_id.as_str())
            );
        }
    }

    #[test]
    fn idle_observation_never_retires_live_pending_or_changed_intent() {
        for case in 0..9 {
            let (mut state, current, snapshot) = redundant_fixture();
            let generation = state.coordinator.generation();
            let mut observed = Some((generation, current.clone()));
            let mut core = CoreState {
                phase: Phase::Ready,
                connection: None,
            };
            match case {
                0 => core.phase = Phase::Stopping,
                1 => core.phase = Phase::Connecting,
                2 => core.connection = Some(connection("foreign-live-lease")),
                3 => observed = None,
                4 => {
                    observed.as_mut().unwrap().0 =
                        ConnectionIntentCoordinator::default().generation()
                }
                5 => observed.as_mut().unwrap().1 = connection("different-cached-lease"),
                6 => {
                    assert!(state.coordinator.begin_attempt(generation));
                }
                7 => {
                    assert!(state.coordinator.schedule_retry(generation, 20).is_some());
                }
                8 => {
                    state.pending_redundant_recovery = Some(super::PendingRedundantRecovery {
                        generation,
                        lease_id: current.lease_id.clone(),
                        snapshot,
                        retry_frozen: false,
                    })
                }
                _ => unreachable!(),
            }
            let mut options = state.options.clone().unwrap();
            options.layer = if options.layer == Layer::Stray {
                Layer::Tic
            } else {
                Layer::Stray
            };
            assert_eq!(
                super::start_after_core_observation(
                    &mut state,
                    observed.as_ref(),
                    &core,
                    false,
                    options,
                    21,
                ),
                Err(nelomai_client_core::ConnectionIntentError::DifferentIntentActive),
                "case {case}"
            );
            assert_eq!(state.coordinator.generation(), generation, "case {case}");
            assert!(state.armed, "case {case}");
            assert_eq!(
                state.owned_lease_id.as_deref(),
                Some(current.lease_id.as_str()),
                "case {case}"
            );
        }
    }

    #[test]
    fn blocked_or_active_recovery_cannot_be_rearmed_by_metrics() {
        assert!(can_begin_stall_recovery(
            nelomai_client_core::ConnectionIntentStatus::None,
            true,
        ));
        assert!(!can_begin_stall_recovery(
            nelomai_client_core::ConnectionIntentStatus::Recovering,
            true,
        ));
        assert!(!can_begin_stall_recovery(
            nelomai_client_core::ConnectionIntentStatus::BlockedTerminal,
            true,
        ));
    }

    #[test]
    fn preserved_peer_plan_uses_the_atomic_replacement_transaction() {
        assert_eq!(
            attempt_kind_for_stall_plan(nelomai_client_core::StallRecoveryPlan::PreservePeer),
            AttemptKind::StallReplacement,
        );
    }

    #[test]
    fn stall_replacement_reports_a_successful_recovery() {
        assert!(attempt_reports_recovery(AttemptKind::StallReplacement, 0));
    }

    #[test]
    fn capability_refresh_distinguishes_new_work_from_exact_replay() {
        assert!(next_capability_refresh_requirement(
            false,
            RecoveryDecision::RetryNewOperation,
        ));
        assert!(!next_capability_refresh_requirement(
            false,
            RecoveryDecision::RetrySameOperation,
        ));
        assert!(next_capability_refresh_requirement(
            true,
            RecoveryDecision::RetrySameOperation,
        ));
    }

    #[test]
    fn cancelled_capability_refresh_releases_the_attempt_for_the_next_start() {
        let mut coordinator = ConnectionIntentCoordinator::default();
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        };
        let StartDisposition::Recovering { generation, .. } =
            coordinator.start_or_resume(options.clone(), 100).unwrap()
        else {
            panic!("expected recovering intent");
        };
        assert!(coordinator.begin_attempt(generation));
        assert!(coordinator.cancel_intent(generation));

        assert!(!attempt_is_current_after_async_boundary(
            &mut coordinator,
            generation,
        ));
        assert!(matches!(
            coordinator.start_or_resume(options, 101).unwrap(),
            StartDisposition::Recovering { .. },
        ));
    }

    #[test]
    fn capability_refresh_accepts_only_a_present_enabled_unexpired_snapshot() {
        let enabled = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 7,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };
        assert!(recovery_capability_result(Some(&enabled), 100).is_ok());

        let disabled = ConnectionIntentCapability {
            connection_intent_recovery_v1: false,
            ..enabled
        };
        assert_eq!(
            stable_error_code(&recovery_capability_result(Some(&disabled), 100).unwrap_err()),
            "recovery_contract_unavailable",
        );
        assert_eq!(
            stable_error_code(&recovery_capability_result(None, 100).unwrap_err()),
            "recovery_contract_unavailable",
        );
    }

    #[test]
    fn initial_desktop_preflight_falls_back_to_legacy_only_after_authoritative_capability_check() {
        let enabled = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 7,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };
        assert_eq!(
            initial_desktop_start_mode(Some(&enabled), 100),
            InitialDesktopStartMode::Recovery,
        );

        let disabled = ConnectionIntentCapability {
            connection_intent_recovery_v1: false,
            ..enabled
        };
        assert_eq!(
            initial_desktop_start_mode(Some(&disabled), 100),
            InitialDesktopStartMode::Legacy,
        );
        assert_eq!(
            initial_desktop_start_mode(None, 100),
            InitialDesktopStartMode::Legacy,
        );
    }

    #[test]
    fn legacy_preflight_failure_retries_the_intent_before_one_successful_legacy_start() {
        assert_eq!(
            initial_desktop_preflight_action(InitialDesktopStartMode::Legacy, false),
            InitialDesktopPreflightAction::RetryIntent,
        );
        assert_eq!(
            initial_desktop_preflight_action(InitialDesktopStartMode::Legacy, true),
            InitialDesktopPreflightAction::RunLegacy,
        );

        let mut coordinator = ConnectionIntentCoordinator::default();
        let StartDisposition::Recovering { generation, .. } = coordinator
            .start_or_resume(
                ConnectOptions {
                    layer: Layer::Stray,
                    tic_connection_mode: TicConnectionMode::Dynamic,
                    route_mode: RouteMode::Standalone,
                    egress_mode: EgressMode::Ipv4,
                    probes: Vec::new(),
                    allow_alternate: true,
                },
                100,
            )
            .unwrap()
        else {
            panic!("expected recovering intent");
        };
        consume_immediate_retry_slot(&mut coordinator, generation, 100);
        assert!(coordinator.begin_attempt(generation));
        assert_eq!(
            coordinator.accept_result(generation),
            RecoveryDecision::Accept
        );
        assert_eq!(coordinator.schedule_retry(generation, 100), Some(102));
        assert_eq!(
            coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::Recovering
        );

        assert!(coordinator.begin_attempt(generation));
        let mut legacy_start_count = 0;
        if initial_desktop_preflight_action(InitialDesktopStartMode::Legacy, true)
            == InitialDesktopPreflightAction::RunLegacy
        {
            assert!(coordinator.cancel_intent(generation));
            legacy_start_count += 1;
        }
        assert_eq!(legacy_start_count, 1);
        assert_eq!(
            coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
    }

    #[test]
    fn stop_cancels_legacy_fallback_while_transient_preflight_waits_for_retry() {
        let mut coordinator = ConnectionIntentCoordinator::default();
        let StartDisposition::Recovering { generation, .. } = coordinator
            .start_or_resume(
                ConnectOptions {
                    layer: Layer::Stray,
                    tic_connection_mode: TicConnectionMode::Dynamic,
                    route_mode: RouteMode::Standalone,
                    egress_mode: EgressMode::Ipv4,
                    probes: Vec::new(),
                    allow_alternate: true,
                },
                100,
            )
            .unwrap()
        else {
            panic!("expected recovering intent");
        };
        consume_immediate_retry_slot(&mut coordinator, generation, 100);
        assert!(coordinator.begin_attempt(generation));
        assert_eq!(
            initial_desktop_preflight_action(InitialDesktopStartMode::Legacy, false),
            InitialDesktopPreflightAction::RetryIntent,
        );
        assert_eq!(
            coordinator.accept_result(generation),
            RecoveryDecision::Accept
        );
        assert_eq!(coordinator.schedule_retry(generation, 100), Some(102));

        assert!(coordinator.cancel_intent(generation));
        assert_eq!(
            coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
        assert!(!coordinator.begin_attempt(generation));
    }

    #[test]
    fn tray_preflight_failure_stays_owned_until_retry_resolves_real_options_once() {
        let mut coordinator = ConnectionIntentCoordinator::default();
        let StartDisposition::Recovering { generation, .. } = coordinator
            .start_or_resume(quick_toggle_placeholder_options(), 100)
            .unwrap()
        else {
            panic!("expected recovering tray intent");
        };
        consume_immediate_retry_slot(&mut coordinator, generation, 100);
        assert!(coordinator.begin_attempt(generation));
        assert_eq!(
            coordinator.accept_result(generation),
            RecoveryDecision::Accept
        );
        assert_eq!(coordinator.schedule_retry(generation, 100), Some(102));

        assert!(coordinator.begin_attempt(generation));
        let mut resolved = quick_toggle_placeholder_options();
        resolved.egress_mode = EgressMode::PreferIpv6;
        assert!(coordinator.replace_active_options(generation, resolved));
        assert!(coordinator.cancel_intent(generation));
        assert_eq!(
            coordinator.status(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
    }

    #[test]
    fn installed_application_preflight_failure_is_retried_by_the_intent_policy() {
        assert_eq!(
            classify_recovery(
                "installed_applications_unavailable",
                RecoveryPolicyContext::default(),
            ),
            RecoveryDecision::RetrySameOperation,
        );
    }

    #[test]
    fn late_local_recovery_is_rejected_after_cancellation_or_core_stop() {
        let connected = CoreState {
            phase: Phase::Connected,
            connection: Some(connection("lease-1")),
        };
        assert!(local_recovery_connection(
            &connected,
            IntentGeneration::default(),
            IntentGeneration::default(),
            true,
            Some("lease-1"),
            "lease-1",
        )
        .is_some());

        let stopped = CoreState {
            phase: Phase::Ready,
            connection: Some(Connection {
                status: LeaseStatus::Released,
                ..connection("lease-1")
            }),
        };
        assert_eq!(
            local_recovery_connection(
                &stopped,
                IntentGeneration::default(),
                IntentGeneration::default(),
                true,
                Some("lease-1"),
                "lease-1",
            ),
            None,
        );
        assert_eq!(
            local_recovery_connection(
                &connected,
                IntentGeneration::default(),
                IntentGeneration::default(),
                false,
                None,
                "lease-1",
            ),
            None,
        );
    }

    #[test]
    fn immediate_stop_claims_accepted_session_before_late_flush() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.accept_desktop_session("lease", 10);
        d.accept_desktop_session("lease", 11);
        assert!(
            d.observe_automatic_tunnel(None, false, 12)
                .unwrap()
                .seal_pending
        );
        d.flush_desktop_sessions();
        let stop = d.pending_automatic_seal().unwrap().unwrap();
        assert_eq!((stop.started_at, stop.ended_at), (10, 12));
        assert!(d
            .materialize_automatic_report(&stop, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        assert!(
            !d.observe_automatic_tunnel(None, false, 13)
                .unwrap()
                .seal_pending
        );
    }

    #[test]
    fn short_recovery_while_previous_stop_is_pending() {
        for stop_before_write in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let diagnostics = AppDiagnostics::new(
                directory.path().to_path_buf(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            diagnostics.set_automatic_device("device");
            diagnostics.begin_desktop_session("first", 10, ResourceSnapshot::capture_for_test);
            diagnostics
                .observe_automatic_tunnel(None, false, 20)
                .unwrap();
            let first = diagnostics.pending_automatic_seal().unwrap().unwrap();
            diagnostics.begin_desktop_session("second", 21, ResourceSnapshot::capture_for_test);
            if stop_before_write {
                diagnostics
                    .observe_automatic_tunnel(None, false, 22)
                    .unwrap();
            }
            assert!(diagnostics
                .materialize_automatic_report(&first, ResourceSnapshot::capture_for_test(), None)
                .unwrap());
            diagnostics
                .observe_automatic_tunnel(None, false, 23)
                .unwrap();
            let candidate = diagnostics.automatic_upload_candidate(24).unwrap().unwrap();
            assert!(candidate.report.resource_usage.is_some());
            let second = diagnostics.pending_automatic_seal().unwrap().unwrap();
            assert_eq!(second.connection_id.as_deref(), Some("second"));
            assert_eq!(second.started_at, 21);
            assert_eq!(second.ended_at, if stop_before_write { 22 } else { 23 });
            assert_ne!(first.session_id, second.session_id);
        }
    }

    #[test]
    fn short_recovery_is_sealed_without_a_scheduler_tick() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device");
        diagnostics.begin_desktop_session("lease", 10, ResourceSnapshot::capture_for_test);
        diagnostics.begin_desktop_session("lease", 11, || panic!("duplicate interval"));
        assert!(
            diagnostics
                .observe_automatic_tunnel(None, false, 11)
                .unwrap()
                .seal_pending
        );
        assert!(diagnostics.pending_automatic_seal().unwrap().is_some());
    }

    #[test]
    fn immediate_stall_success_records_specialized_and_generic_recovery_events() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();

        record_recovery_success(
            &diagnostics,
            "lease-1",
            Some("connection.intent.stall_recovered_after_rebind"),
        );

        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        assert_eq!(
            report
                .application_log
                .lines()
                .filter(|line| line.contains("connection.intent.stall_recovered_after_rebind"))
                .count(),
            1,
        );
        assert_eq!(
            report
                .application_log
                .lines()
                .filter(|line| line.contains("connection.intent.recovered"))
                .count(),
            1,
        );
    }
}
