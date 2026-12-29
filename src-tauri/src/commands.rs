use crate::connection_metrics::{ConnectionMetricsResponse, ConnectionMetricsTracker};
use crate::diagnostics::{AppDiagnostics, RuntimeActionSource};
#[cfg(desktop)]
use crate::preferences::{KillSwitchCommit, KillSwitchPreference, KillSwitchStore};
use crate::runtime_control::RuntimeControls;
use crate::updates::{NativeUpdater, UpdateStatusResponse};
use crate::{
    preferences::{AppPreferenceStore, DnsProvider},
    NativeApplication, PushRegistrationScheduler, SplitTunnelScheduler,
};
use nelomai_client_api::DiagnosticUploadResponse;
use nelomai_client_application::{ApplicationError, LoginParameters};
use nelomai_client_container::RuntimeSwitchStatusV1;
use nelomai_client_core::{
    split_tunnel_active, ConnectOptions, CoreApiError, CoreError, CoreState, Phase,
    SavedSplitTunnelAddressRules, SplitTunnelContext, DESKTOP_KILLSWITCH_RESTORE_UNCONFIRMED,
};
use nelomai_client_tunnel::{TunnelCapabilities, TunnelPlatform};
#[cfg(any(target_os = "android", test))]
use nelomai_contracts::ConnectionIntentCapability;
use nelomai_contracts::{
    AppNotificationList, AppNotificationReadResponse, BindPeerRequest, Bootstrap, Connection,
    EgressMode, Layer, PeerBinding, PeerBindingResponse, PeerOptions, Platform, ProbeResults,
    RouteMode, RuntimeSlot, SplitTunnelAddressRule, SplitTunnelAddressRuleScope,
    SplitTunnelAddressRuleUpdate, SplitTunnelMode, SplitTunnelPolicy, SplitTunnelSelectedPackage,
    SplitTunnelSettingsUpdate, TicConnectionMode,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "android")]
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_tunnel_android::TunnelAndroidExt;

#[cfg(any(target_os = "android", test))]
static ANDROID_BACKGROUND_PROVISION_GATE: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(target_os = "android")]
static ANDROID_QUICK_RECONCILE_RETRY_AFTER_UNIX: AtomicI64 = AtomicI64::new(0);
#[cfg(target_os = "android")]
static ANDROID_FOREGROUND_ENRICHMENT_GATE: std::sync::LazyLock<Arc<tokio::sync::Mutex<()>>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Mutex::new(())));
#[cfg(target_os = "android")]
static ANDROID_UI_START_STOP_COORDINATOR: AndroidUiStartStopCoordinator =
    AndroidUiStartStopCoordinator::new();
#[cfg(any(target_os = "android", test))]
static ANDROID_DESIRED_ACTIVE_PROJECTION: AndroidDesiredActiveProjection =
    AndroidDesiredActiveProjection::new();

#[cfg(any(target_os = "android", test))]
struct AndroidDesiredActiveProjection {
    value: std::sync::atomic::AtomicU8,
}

#[cfg(any(target_os = "android", test))]
impl AndroidDesiredActiveProjection {
    const UNKNOWN: u8 = 0;
    const STOPPED: u8 = 1;
    const ACTIVE: u8 = 2;

    const fn new() -> Self {
        Self {
            value: std::sync::atomic::AtomicU8::new(Self::UNKNOWN),
        }
    }

    fn observe_confirmed(&self, desired_active: bool) {
        self.value.store(
            if desired_active {
                Self::ACTIVE
            } else {
                Self::STOPPED
            },
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    fn observe_snapshot(&self, changed: bool, desired_active: Option<bool>) {
        if !changed {
            return;
        }
        if let Some(desired_active) = desired_active {
            self.observe_confirmed(desired_active);
        } else {
            self.value
                .store(Self::UNKNOWN, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn status_unavailable_fallback(&self) -> nelomai_client_core::ConnectionIntentStatus {
        if self.value.load(std::sync::atomic::Ordering::SeqCst) == Self::STOPPED {
            nelomai_client_core::ConnectionIntentStatus::None
        } else {
            nelomai_client_core::ConnectionIntentStatus::Recovering
        }
    }
}

#[cfg(any(target_os = "android", test))]
fn android_status_unavailable_fallback() -> nelomai_client_core::ConnectionIntentStatus {
    ANDROID_DESIRED_ACTIVE_PROJECTION.status_unavailable_fallback()
}

#[cfg(not(any(target_os = "android", test)))]
fn android_status_unavailable_fallback() -> nelomai_client_core::ConnectionIntentStatus {
    nelomai_client_core::ConnectionIntentStatus::Recovering
}

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy)]
struct AndroidUiStartTicket(u64);

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy)]
struct AndroidProjectionTicket(u64);

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy)]
struct AndroidProjectionObservationTicket {
    projection_epoch: u64,
    observation_sequence: u64,
}

#[cfg(any(target_os = "android", test))]
struct AndroidStartProvision {
    projection: AndroidProjectionTicket,
    device_id: String,
    lease_hash: String,
    completed: Instant,
}

#[cfg(any(target_os = "android", test))]
struct AndroidUiStartStopCoordinator {
    ui_provision: std::sync::Mutex<Option<AndroidStartProvision>>,
    epoch: std::sync::atomic::AtomicU64,
    projection_epoch: std::sync::atomic::AtomicU64,
    observation_sequence: std::sync::atomic::AtomicU64,
    applied_observation_sequence: std::sync::atomic::AtomicU64,
    pending_projection: std::sync::atomic::AtomicU8,
    start_gate: tokio::sync::Mutex<()>,
    side_effect_gate: std::sync::Mutex<()>,
}

#[cfg(any(target_os = "android", test))]
impl AndroidUiStartStopCoordinator {
    const fn new() -> Self {
        Self {
            ui_provision: std::sync::Mutex::new(None),
            epoch: std::sync::atomic::AtomicU64::new(0),
            projection_epoch: std::sync::atomic::AtomicU64::new(0),
            observation_sequence: std::sync::atomic::AtomicU64::new(0),
            applied_observation_sequence: std::sync::atomic::AtomicU64::new(0),
            pending_projection: std::sync::atomic::AtomicU8::new(Self::PROJECTION_STABLE),
            start_gate: tokio::sync::Mutex::const_new(()),
            side_effect_gate: std::sync::Mutex::new(()),
        }
    }

    const PROJECTION_STABLE: u8 = 0;
    const PROJECTION_STOPPING: u8 = 1;
    const PROJECTION_STARTING: u8 = 2;
    const PROJECTION_TOGGLING: u8 = 3;

    // Common has already provisioned this UI Start. Its own native ready
    // notification must not reopen the credential transaction while the
    // foreground is confirming Running. Only the first matching notification
    // is eligible. A tile Start, a replacement lease or a restart is not.
    fn remember_ui_provision(
        &self,
        projection: AndroidProjectionTicket,
        device_id: String,
        lease_id: &str,
    ) {
        use sha2::{Digest, Sha256};
        if let Ok(mut recent) = self.ui_provision.lock() {
            if self.projection_is_current(projection) && !lease_id.is_empty() {
                *recent = Some(AndroidStartProvision {
                    projection,
                    device_id,
                    lease_hash: format!("{:x}", Sha256::digest(lease_id.as_bytes())),
                    completed: Instant::now(),
                });
            }
        }
    }

    fn consume_ui_provision(&self, fence: &AndroidEnrichmentFence, device_id: &str) -> bool {
        let Ok(mut recent) = self.ui_provision.lock() else {
            return false;
        };
        if !self.projection_is_current(fence.projection) {
            return false;
        }
        recent.take().is_some_and(|start| {
            fence.desired_active
                && fence.quick_revision > 0
                && fence.projection.0 == start.projection.0
                && start.device_id == device_id
                && fence.lease_hash.as_ref() == Some(&start.lease_hash)
                && start.completed.elapsed() < STARTUP_BOOTSTRAP_TIMEOUT
        })
    }

    fn start_ticket(&self) -> AndroidUiStartTicket {
        AndroidUiStartTicket(self.epoch.load(std::sync::atomic::Ordering::SeqCst))
    }

    async fn bootstrap_with_ticket<T>(
        &self,
        read: impl std::future::Future<Output = T>,
    ) -> (AndroidUiStartTicket, T) {
        // A delayed bootstrap must not prepare an old binding under a newer login.
        let ticket = self.start_ticket();
        (ticket, read.await)
    }

    fn projection_ticket(&self) -> AndroidProjectionObservationTicket {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AndroidProjectionObservationTicket {
            projection_epoch: self
                .projection_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
            observation_sequence: self
                .observation_sequence
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1),
        }
    }

    fn next_projection_ticket(&self) -> AndroidProjectionTicket {
        AndroidProjectionTicket(
            self.projection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1),
        )
    }

    fn begin_projected_start_locked(
        &self,
        ticket: AndroidUiStartTicket,
        projection: &AndroidDesiredActiveProjection,
    ) -> Result<AndroidProjectionTicket, CommandError> {
        self.ensure_current(ticket)?;
        let projection_ticket = self.next_projection_ticket();
        self.pending_projection.store(
            Self::PROJECTION_STARTING,
            std::sync::atomic::Ordering::SeqCst,
        );
        projection.observe_snapshot(true, None);
        Ok(projection_ticket)
    }

    #[cfg(test)]
    fn begin_projected_start(
        &self,
        ticket: AndroidUiStartTicket,
        projection: &AndroidDesiredActiveProjection,
    ) -> Result<AndroidProjectionTicket, CommandError> {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.begin_projected_start_locked(ticket, projection)
    }

    fn commit_projected_start(
        &self,
        ticket: AndroidUiStartTicket,
        projection_ticket: AndroidProjectionTicket,
        projection: &AndroidDesiredActiveProjection,
        desired_active: bool,
    ) -> Result<(), CommandError> {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.ensure_current(ticket)?;
        if !self.projection_is_current(projection_ticket) {
            return Err(CommandError::new(
                "connection_intent_cancelled",
                "Подключение отменено",
            ));
        }
        projection.observe_confirmed(desired_active);
        self.pending_projection
            .store(Self::PROJECTION_STABLE, std::sync::atomic::Ordering::SeqCst);
        self.next_projection_ticket();
        Ok(())
    }

    fn begin_projected_stop_locked(&self) -> AndroidProjectionTicket {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let projection_ticket = self.next_projection_ticket();
        self.pending_projection.store(
            Self::PROJECTION_STOPPING,
            std::sync::atomic::Ordering::SeqCst,
        );
        projection_ticket
    }

    #[cfg(test)]
    fn begin_projected_stop(&self) -> AndroidProjectionTicket {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.begin_projected_stop_locked()
    }

    fn begin_projected_clear_locked(&self) -> AndroidProjectionTicket {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let projection_ticket = self.next_projection_ticket();
        self.pending_projection.store(
            Self::PROJECTION_STOPPING,
            std::sync::atomic::Ordering::SeqCst,
        );
        projection_ticket
    }

    #[cfg(test)]
    fn begin_projected_clear(&self) -> AndroidProjectionTicket {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.begin_projected_clear_locked()
    }

    fn begin_projected_toggle_locked(
        &self,
        projection: &AndroidDesiredActiveProjection,
    ) -> AndroidProjectionTicket {
        let projection_ticket = self.next_projection_ticket();
        self.pending_projection.store(
            Self::PROJECTION_TOGGLING,
            std::sync::atomic::Ordering::SeqCst,
        );
        projection.observe_snapshot(true, None);
        projection_ticket
    }

    #[cfg(test)]
    fn begin_projected_toggle(
        &self,
        projection: &AndroidDesiredActiveProjection,
    ) -> AndroidProjectionTicket {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.begin_projected_toggle_locked(projection)
    }

    fn dispatch_projected_stop<F, T>(&self, dispatch: F) -> (AndroidProjectionTicket, T)
    where
        F: FnOnce() -> T,
    {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let projection_ticket = self.begin_projected_stop_locked();
        (projection_ticket, dispatch())
    }

    fn dispatch_projected_clear<F, T>(&self, dispatch: F) -> (AndroidProjectionTicket, T)
    where
        F: FnOnce() -> T,
    {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let projection_ticket = self.begin_projected_clear_locked();
        (projection_ticket, dispatch())
    }

    fn clear_for_logout(
        &self,
        projection: &AndroidDesiredActiveProjection,
        deadline: tokio::time::Instant,
        clear: impl FnOnce() -> Result<(), nelomai_client_container::ipc::PrivateError> + Send + 'static,
    ) -> Result<(), nelomai_client_container::ipc::PrivateError> {
        use nelomai_client_container::ipc::PrivateError;
        // The confirmed Logout is already journaled. Retry a busy projection
        // instead of blocking the owner or dispatching a clear after expiry.
        let _guard = match self.side_effect_gate.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Err(PrivateError::Timeout),
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
        };
        if deadline <= tokio::time::Instant::now() {
            return Err(PrivateError::Timeout);
        }
        let ticket = self.begin_projected_clear_locked();
        // A stalled Android looper also stalls the Kotlin timeout callback.
        // Leave the actual JNI receiver alive to drain a late reply, but stop
        // holding the projection gate and the logout journal at our deadline.
        let (send, reply) = std::sync::mpsc::sync_channel(1);
        tauri::async_runtime::spawn_blocking(move || {
            let result = if deadline <= tokio::time::Instant::now() {
                Err(PrivateError::Timeout)
            } else {
                clear()
            };
            let _ = send.send(result);
        });
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let result = match reply.recv_timeout(remaining) {
            Ok(result) if tokio::time::Instant::now() < deadline => result,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(PrivateError::RecoveryRequired)
            }
            _ => Err(PrivateError::Timeout),
        };
        if result.is_ok() {
            projection.observe_confirmed(false);
        }
        self.finish_projected_action_locked(ticket);
        result
    }

    fn dispatch_projected_toggle<F, T>(
        &self,
        projection: &AndroidDesiredActiveProjection,
        dispatch: F,
    ) -> (AndroidProjectionTicket, T)
    where
        F: FnOnce() -> T,
    {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let projection_ticket = self.begin_projected_toggle_locked(projection);
        (projection_ticket, dispatch())
    }

    fn commit_projected_action(
        &self,
        ticket: AndroidProjectionTicket,
        projection: &AndroidDesiredActiveProjection,
        desired_active: bool,
    ) -> bool {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.projection_is_current(ticket) {
            return false;
        }
        projection.observe_confirmed(desired_active);
        self.pending_projection
            .store(Self::PROJECTION_STABLE, std::sync::atomic::Ordering::SeqCst);
        self.next_projection_ticket();
        true
    }

    fn finish_projected_action(&self, ticket: AndroidProjectionTicket) {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.finish_projected_action_locked(ticket);
    }

    fn finish_projected_action_locked(&self, ticket: AndroidProjectionTicket) {
        if self.projection_is_current(ticket) {
            self.pending_projection
                .store(Self::PROJECTION_STABLE, std::sync::atomic::Ordering::SeqCst);
            self.next_projection_ticket();
        }
    }

    fn observe_projected_status(
        &self,
        ticket: AndroidProjectionObservationTicket,
        projection: &AndroidDesiredActiveProjection,
        desired_active: bool,
    ) -> bool {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.projection_observation_is_current(ticket) {
            return false;
        }
        let pending = self
            .pending_projection
            .load(std::sync::atomic::Ordering::SeqCst);
        if !Self::projection_observation_matches_pending(pending, Some(desired_active)) {
            return false;
        }
        projection.observe_confirmed(desired_active);
        self.applied_observation_sequence.store(
            ticket.observation_sequence,
            std::sync::atomic::Ordering::SeqCst,
        );
        true
    }

    fn observe_projected_snapshot(
        &self,
        ticket: AndroidProjectionObservationTicket,
        projection: &AndroidDesiredActiveProjection,
        changed: bool,
        desired_active: Option<bool>,
    ) -> bool {
        if !changed {
            return true;
        }
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.projection_observation_is_current(ticket) {
            return false;
        }
        let pending = self
            .pending_projection
            .load(std::sync::atomic::Ordering::SeqCst);
        if !Self::projection_observation_matches_pending(pending, desired_active) {
            return false;
        }
        self.applied_observation_sequence.store(
            ticket.observation_sequence,
            std::sync::atomic::Ordering::SeqCst,
        );
        projection.observe_snapshot(true, desired_active);
        true
    }

    fn finalize_projected_status(
        &self,
        ticket: AndroidProjectionObservationTicket,
        projection: &AndroidDesiredActiveProjection,
        desired_active: Option<bool>,
    ) -> (bool, nelomai_client_core::ConnectionIntentStatus) {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observation_is_current = self.projection_observation_is_current(ticket);
        let pending = self
            .pending_projection
            .load(std::sync::atomic::Ordering::SeqCst);
        let status_is_current = observation_is_current
            && desired_active.is_some()
            && Self::projection_observation_matches_pending(pending, desired_active);
        if status_is_current {
            if let Some(desired_active) = desired_active {
                projection.observe_confirmed(desired_active);
            }
        }
        if observation_is_current && (desired_active.is_none() || status_is_current) {
            self.applied_observation_sequence.store(
                ticket.observation_sequence,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        (status_is_current, projection.status_unavailable_fallback())
    }

    #[cfg(test)]
    fn projected_status_fallback(
        &self,
        ticket: AndroidProjectionObservationTicket,
        projection: &AndroidDesiredActiveProjection,
    ) -> nelomai_client_core::ConnectionIntentStatus {
        let _side_effect_gate = self
            .side_effect_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.projection_observation_is_current(ticket) {
            self.applied_observation_sequence.store(
                ticket.observation_sequence,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        projection.status_unavailable_fallback()
    }

    fn projection_is_current(&self, ticket: AndroidProjectionTicket) -> bool {
        ticket.0
            == self
                .projection_epoch
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn projection_observation_is_current(
        &self,
        ticket: AndroidProjectionObservationTicket,
    ) -> bool {
        ticket.projection_epoch
            == self
                .projection_epoch
                .load(std::sync::atomic::Ordering::SeqCst)
            && ticket.observation_sequence
                >= self
                    .applied_observation_sequence
                    .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn projection_observation_matches_pending(pending: u8, desired_active: Option<bool>) -> bool {
        match pending {
            Self::PROJECTION_STABLE => true,
            Self::PROJECTION_STOPPING => desired_active == Some(false),
            Self::PROJECTION_STARTING => desired_active == Some(true),
            Self::PROJECTION_TOGGLING => false,
            _ => false,
        }
    }

    async fn run_start<F, Fut, T>(
        &self,
        ticket: AndroidUiStartTicket,
        start: F,
    ) -> Result<T, CommandError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, CommandError>>,
    {
        let _gate = self.start_gate.lock().await;
        self.ensure_current(ticket)?;
        let result = start().await;
        self.ensure_current(ticket)?;
        result
    }

    #[cfg(test)]
    async fn run_stop<F, Fut, T>(&self, stop: F) -> Result<T, CommandError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, CommandError>>,
    {
        {
            let _side_effect_gate = self
                .side_effect_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        stop().await
    }

    async fn publish_quick_plan(
        &self,
        ticket: AndroidUiStartTicket,
        dispatch: impl std::future::Future<Output = Result<(), CommandError>>,
    ) -> Result<(), CommandError> {
        // Tauri enqueues the Android command on first poll. Order that poll
        // with clear, but never hold the gate while waiting for the VPN reply.
        self.run_start_side_effect(ticket, dispatch).await
    }

    fn run_start_side_effect<Fut, T>(
        &self,
        ticket: AndroidUiStartTicket,
        future: Fut,
    ) -> AndroidUiStartSideEffect<'_, Fut>
    where
        Fut: std::future::Future<Output = Result<T, CommandError>>,
    {
        AndroidUiStartSideEffect {
            coordinator: self,
            ticket,
            future: Box::pin(future),
            first_poll: true,
        }
    }

    fn run_projected_start_side_effect<'a, Fut, T>(
        &'a self,
        ticket: AndroidUiStartTicket,
        projection: &'a AndroidDesiredActiveProjection,
        future: Fut,
    ) -> AndroidProjectedStartSideEffect<'a, Fut>
    where
        Fut: std::future::Future<Output = Result<T, CommandError>>,
    {
        AndroidProjectedStartSideEffect {
            coordinator: self,
            ticket,
            projection,
            projection_ticket: None,
            future: Box::pin(future),
        }
    }

    fn ensure_current(&self, ticket: AndroidUiStartTicket) -> Result<(), CommandError> {
        if android_start_epoch_is_current(
            ticket.0,
            self.epoch.load(std::sync::atomic::Ordering::SeqCst),
        ) {
            Ok(())
        } else {
            Err(CommandError::new(
                "connection_intent_cancelled",
                "Подключение отменено",
            ))
        }
    }
}

#[cfg(any(target_os = "android", test))]
struct AndroidProjectedStartSideEffect<'a, Fut> {
    coordinator: &'a AndroidUiStartStopCoordinator,
    ticket: AndroidUiStartTicket,
    projection: &'a AndroidDesiredActiveProjection,
    projection_ticket: Option<AndroidProjectionTicket>,
    future: std::pin::Pin<Box<Fut>>,
}

#[cfg(any(target_os = "android", test))]
impl<Fut, T> std::future::Future for AndroidProjectedStartSideEffect<'_, Fut>
where
    Fut: std::future::Future<Output = Result<T, CommandError>>,
{
    type Output = Result<(AndroidProjectionTicket, T), CommandError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        if this.projection_ticket.is_none() {
            let _side_effect_gate = this
                .coordinator
                .side_effect_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let projection_ticket = match this
                .coordinator
                .begin_projected_start_locked(this.ticket, this.projection)
            {
                Ok(projection_ticket) => projection_ticket,
                Err(error) => return std::task::Poll::Ready(Err(error)),
            };
            this.projection_ticket = Some(projection_ticket);
            return match this.future.as_mut().poll(context) {
                std::task::Poll::Ready(Ok(value)) => {
                    std::task::Poll::Ready(Ok((projection_ticket, value)))
                }
                std::task::Poll::Ready(Err(error)) => {
                    this.coordinator
                        .finish_projected_action_locked(projection_ticket);
                    std::task::Poll::Ready(Err(error))
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            };
        }

        match this.future.as_mut().poll(context) {
            std::task::Poll::Ready(Ok(value)) => {
                let projection_ticket = this
                    .projection_ticket
                    .expect("projected Start must initialize its ticket before a later poll");
                std::task::Poll::Ready(Ok((projection_ticket, value)))
            }
            std::task::Poll::Ready(Err(error)) => {
                if let Some(projection_ticket) = this.projection_ticket {
                    this.coordinator.finish_projected_action(projection_ticket);
                }
                std::task::Poll::Ready(Err(error))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(any(target_os = "android", test))]
struct AndroidUiStartSideEffect<'a, Fut> {
    coordinator: &'a AndroidUiStartStopCoordinator,
    ticket: AndroidUiStartTicket,
    future: std::pin::Pin<Box<Fut>>,
    first_poll: bool,
}

#[cfg(any(target_os = "android", test))]
impl<Fut, T> std::future::Future for AndroidUiStartSideEffect<'_, Fut>
where
    Fut: std::future::Future<Output = Result<T, CommandError>>,
{
    type Output = Result<T, CommandError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        if this.first_poll {
            let _side_effect_gate = this
                .coordinator
                .side_effect_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = this.coordinator.ensure_current(this.ticket) {
                return std::task::Poll::Ready(Err(error));
            }
            this.first_poll = false;
            return this.future.as_mut().poll(context);
        }
        this.future.as_mut().poll(context)
    }
}

#[cfg(target_os = "android")]
struct AndroidStartAttempt {
    application: Arc<NativeApplication>,
    epoch: nelomai_client_core::StartCancellationEpoch,
}

#[cfg(target_os = "android")]
impl AndroidStartAttempt {
    fn new(application: Arc<NativeApplication>) -> Self {
        let epoch = application.begin_start_attempt();
        Self { application, epoch }
    }
}

#[cfg(target_os = "android")]
impl Drop for AndroidStartAttempt {
    fn drop(&mut self) {
        self.application.finish_start_attempt();
    }
}

#[cfg(any(target_os = "android", test))]
const ANDROID_BACKGROUND_REFRESH_WINDOW_SECONDS: i64 = 7 * 24 * 60 * 60;

#[cfg(any(target_os = "android", test))]
const ANDROID_DISABLED_CAPABILITY_EXPIRES_AT: &str = "1970-01-01T00:00:01Z";

#[cfg(target_os = "android")]
const ANDROID_QUICK_RECONCILE_RETRY_SECONDS: i64 = 15;

const STARTUP_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(45);

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AndroidBackgroundProvisionMode {
    Noop,
    UiAuthenticatedTwoPhase,
    RefreshStoredCapability,
    Legacy,
}

#[cfg(any(target_os = "android", test))]
struct AndroidBackgroundCapabilitySnapshot {
    revision: i64,
    enabled: bool,
    expires_at: String,
    expires_at_unix: i64,
}

#[cfg(any(target_os = "android", test))]
fn android_background_capability_snapshot(
    capability: Option<&ConnectionIntentCapability>,
    now: i64,
) -> AndroidBackgroundCapabilitySnapshot {
    let enabled = capability.is_some_and(|value| value.is_recovery_enabled_at(now));
    let expires_at_unix = if enabled {
        capability
            .and_then(ConnectionIntentCapability::expires_at_unix)
            .unwrap_or(1)
    } else {
        1
    };
    AndroidBackgroundCapabilitySnapshot {
        revision: capability
            .filter(|value| value.revision > 0)
            .map(|value| value.revision)
            .unwrap_or(0),
        enabled,
        expires_at: if enabled {
            capability
                .map(|value| value.expires_at.clone())
                .unwrap_or_else(|| ANDROID_DISABLED_CAPABILITY_EXPIRES_AT.to_string())
        } else {
            ANDROID_DISABLED_CAPABILITY_EXPIRES_AT.to_string()
        },
        expires_at_unix,
    }
}

#[cfg(any(target_os = "android", test))]
fn android_background_capability_matches(
    status: &tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse,
    desired: &AndroidBackgroundCapabilitySnapshot,
) -> bool {
    status.capability_revision == desired.revision
        && status.capability_enabled == desired.enabled
        && (!desired.enabled || status.capability_expires_at_unix == Some(desired.expires_at_unix))
}

#[cfg(any(target_os = "android", test))]
fn android_background_provision_mode(
    status: &tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse,
    device_id: &str,
    desired_capability: &AndroidBackgroundCapabilitySnapshot,
    now: i64,
) -> AndroidBackgroundProvisionMode {
    let same_device = status.device_id.as_deref() == Some(device_id);
    let token_is_fresh = status.expires_at_unix.is_some_and(|expires_at| {
        expires_at > now.saturating_add(ANDROID_BACKGROUND_REFRESH_WINDOW_SECONDS)
    });
    let stored_capability_available = status.capability_enabled
        && status
            .capability_expires_at_unix
            .is_some_and(|expires_at| expires_at > now);
    if status.mutation_pending {
        AndroidBackgroundProvisionMode::UiAuthenticatedTwoPhase
    } else if status.configured
        && status.mutation_ready
        && same_device
        && android_background_capability_matches(status, desired_capability)
        && (!status.capability_enabled
            || status
                .capability_expires_at_unix
                .is_some_and(|expires_at| expires_at > now))
        && token_is_fresh
    {
        AndroidBackgroundProvisionMode::Noop
    } else if status.configured && status.mutation_ready && same_device && token_is_fresh {
        AndroidBackgroundProvisionMode::RefreshStoredCapability
    } else if desired_capability.enabled || stored_capability_available {
        AndroidBackgroundProvisionMode::UiAuthenticatedTwoPhase
    } else {
        AndroidBackgroundProvisionMode::Legacy
    }
}

async fn bootstrap_application_for_startup(
    app: &AppHandle,
    application: &NativeApplication,
    diagnostics: &AppDiagnostics,
    now_unix: i64,
) -> Result<Bootstrap, CommandError> {
    let owner = app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>();
    let startup = app.state::<Arc<crate::runtime_startup::RuntimeStartup>>();
    route_runtime_bootstrap(&owner, &startup, diagnostics, async {
        #[cfg(target_os = "android")]
        {
            let first_error = match application.bootstrap_without_refresh(now_unix).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    diagnostics.record_named(
                        "startup.bootstrap_without_refresh.failed",
                        None,
                        None,
                        Some(application_error_diagnostic_code(&error)),
                    );
                    error
                }
            };
            // Eligibility comes from the owner and exact runtime admission, not the
            // presentation error. No error callback clears native protected state.
            let owner = app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>();
            let recovery =
                owner.background(nelomai_client_container::ipc::BackgroundAction::Recover);
            // Only a known-not-issued recovery clears its own ticket. A genuinely
            // lost refresh/recovery stays fenced, so this cannot retry its old proof.
            route_android_startup_recovery(
                first_error,
                async {
                    diagnostics.record_named("startup.auth_recovery.begin", None, None, None);
                    observe_private_auth_result(
                        recovery.await,
                        diagnostics,
                        SupportAuthStage::Recover,
                    )
                    .map(|_| ())
                },
                application.bootstrap(now_unix),
            )
            .await
        }
        #[cfg(not(target_os = "android"))]
        {
            application.bootstrap(now_unix).await.map_err(Into::into)
        }
    })
    .await
}

async fn route_runtime_bootstrap<T>(
    owner: &nelomai_client_container::ipc::PrivateRuntimeAuthClient,
    startup: &crate::runtime_startup::RuntimeStartup,
    diagnostics: &AppDiagnostics,
    bootstrap: impl std::future::Future<Output = Result<T, CommandError>>,
) -> Result<T, CommandError> {
    runtime_state_if_channel_open(
        || nelomai_client_core::RuntimeAuthProvider::is_channel_closed(owner),
        async {
            startup
                .ensure_ready(crate::runtime_startup::request_ready(owner, diagnostics))
                .await
                .map_err(runtime_readiness_error)?;
            bootstrap.await
        },
    )
    .await
}

fn runtime_readiness_error(error: nelomai_client_container::ipc::PrivateError) -> CommandError {
    use nelomai_client_container::ipc::PrivateError;
    // Only RuntimeReady uses this mapping: an unfinished admission is not an
    // authentication rejection. Access/refresh errors keep their own fencing.
    match error {
        #[cfg(target_os = "android")]
        PrivateError::OutcomeUnknown => CommandError::from_core(CoreError::AuthenticationOutcomeUnknown),
        PrivateError::RefreshPending => CommandError::new(
            "auth_refresh_pending",
            "Восстанавливаем соединение с аккаунтом. Повторим автоматически; данные входа сохранены",
        ),
        PrivateError::RecoveryRequired | PrivateError::Timeout | PrivateError::Service => CommandError::new(
            "runtime_startup_pending",
            "Завершается подготовка приложения и предыдущего подключения. Повторим автоматически; данные входа сохранены",
        ),
        _ => CommandError::from_core(CoreError::AuthRecoveryRequired),
    }
}

// A transport refusal can take the entire native network budget. Retry the
// non-rotating provision once after Common has replied, even on a slow route.
// Never wrap dispatch, auth recovery, or a request with an unknown outcome.
#[cfg(any(target_os = "android", test))]
async fn retry_start_provision<F>(
    provision: impl Fn() -> F,
    current: impl Fn() -> Result<(), CommandError>,
) -> Result<(), CommandError>
where
    F: std::future::Future<Output = Result<(), CommandError>>,
{
    match provision().await {
        Err(error) if error.code() == "private_timeout" => {
            current()?;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            current()?;
            provision().await
        }
        result => result,
    }
}

#[cfg(any(target_os = "android", test))]
async fn android_start_bootstrap<T, F>(
    bootstrap: impl Fn() -> F,
    check_current: impl Fn() -> Result<(), ApplicationError>,
    recover: impl std::future::Future<Output = Result<(), nelomai_client_container::ipc::PrivateError>>,
) -> Result<T, CommandError>
where
    F: std::future::Future<Output = Result<T, ApplicationError>>,
{
    let first_error = match bootstrap().await {
        Err(error @ ApplicationError::Core(CoreError::AuthRecoveryRequired)) => error,
        other => return other.map_err(Into::into),
    };
    // Recovery needs the child's writer gates. The failed bootstrap has
    // released lifecycle here. Never interrupt an admitted owner RPC on Stop,
    // and only repeat bootstrap, never a possibly dispatched Start.
    check_current()?;
    route_android_startup_recovery(first_error, recover, async {
        check_current()?;
        bootstrap().await
    })
    .await
}

#[cfg(any(target_os = "android", test))]
async fn route_android_startup_recovery<T>(
    first_error: ApplicationError,
    recovery: impl std::future::Future<Output = Result<(), nelomai_client_container::ipc::PrivateError>>,
    ordinary_bootstrap: impl std::future::Future<Output = Result<T, ApplicationError>>,
) -> Result<T, CommandError> {
    match first_error {
        // The broker admitted this access token. Let ordinary bootstrap use
        // its scoped refresh before treating a panel 401 as final.
        ApplicationError::Core(CoreError::Api(CoreApiError::Unauthorized)) => {
            return ordinary_bootstrap.await.map_err(Into::into);
        }
        ApplicationError::Core(CoreError::AuthRecoveryRequired) => {}
        // A confirmed signed-out state reaches the login screen directly.
        error => return Err(error.into()),
    }
    use nelomai_client_container::ipc::PrivateError;
    match recovery.await {
        Ok(()) | Err(PrivateError::RecoveryRequired) => {
            ordinary_bootstrap.await.map_err(Into::into)
        }
        Err(PrivateError::Closed) => Err(CommandError::new(
            "runtime_channel_closed",
            "Потеряна связь со службой подключения",
        )),
        Err(error) => Err(CommandError::from_core(match error {
            PrivateError::Timeout | PrivateError::Service | PrivateError::RefreshPending => {
                CoreError::Api(nelomai_client_core::CoreApiError::Retryable)
            }
            PrivateError::Cancelled => CoreError::StartCancelled,
            PrivateError::AccessUnavailable => CoreError::AccessExpired,
            PrivateError::OutcomeUnknown => CoreError::AuthenticationOutcomeUnknown,
            _ => CoreError::AuthRecoveryRequired,
        })),
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    code: String,
    message: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsDefenderStatusResponse {
    supported: bool,
    state: String,
    dll_present: bool,
    dll_path: Option<String>,
    detail_code: Option<String>,
    antivirus_products: Vec<WindowsAntivirusProductResponse>,
    antivirus_detail_code: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsAntivirusProductResponse {
    name: String,
    state: String,
    signatures_up_to_date: Option<bool>,
    is_default: Option<bool>,
    is_microsoft_defender: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupStage {
    FrontendMounted,
    FrontendFirstFrame,
    BootstrapSlow,
    SignInBootstrapSignedOut,
    SignInLoginFailed,
    SignInLogoutCompleted,
    UpdateInstallRequested,
    UpdateRefreshStarted,
    UpdateRefreshCompleted,
    UpdateRefreshFailed,
    UpdateAvailable,
    UpdateDownloading,
    UpdateReadyToRestart,
    UpdateAwaitingInstallation,
    UpdateFailed,
}

impl StartupStage {
    fn event_name(&self) -> &'static str {
        match self {
            Self::FrontendMounted => "startup.frontend.mounted",
            Self::FrontendFirstFrame => "startup.frontend.first_frame",
            Self::BootstrapSlow => "startup.bootstrap.slow",
            Self::SignInBootstrapSignedOut => "ui.sign_in.bootstrap_signed_out",
            Self::SignInLoginFailed => "ui.sign_in.login_failed",
            Self::SignInLogoutCompleted => "ui.sign_in.logout_completed",
            Self::UpdateInstallRequested => "update.install.requested",
            Self::UpdateRefreshStarted => "update.refresh.started",
            Self::UpdateRefreshCompleted => "update.refresh.completed",
            Self::UpdateRefreshFailed => "update.refresh.failed",
            Self::UpdateAvailable => "update.phase.available",
            Self::UpdateDownloading => "update.phase.downloading",
            Self::UpdateReadyToRestart => "update.phase.ready_to_restart",
            Self::UpdateAwaitingInstallation => "update.phase.awaiting_installation",
            Self::UpdateFailed => "update.phase.failed",
        }
    }
}

#[cfg(any(target_os = "android", test))]
fn private_error_code(error: nelomai_client_container::ipc::PrivateError) -> &'static str {
    use nelomai_client_container::ipc::PrivateError;
    match error {
        PrivateError::Closed => "private_closed",
        PrivateError::Timeout => "private_timeout",
        PrivateError::RefreshPending => "private_refresh_pending",
        PrivateError::RefreshRejected => "private_refresh_rejected",
        PrivateError::Protocol => "private_protocol",
        PrivateError::Cancelled => "private_cancelled",
        PrivateError::RecoveryRequired => "private_recovery_required",
        PrivateError::OutcomeUnknown => "private_outcome_unknown",
        PrivateError::AccessUnavailable => "private_access_unavailable",
        PrivateError::Service => "private_service",
    }
}

// Diagnostic classification is closed: never record API/tunnel error prose or supplied codes.
fn application_error_diagnostic_code(error: &ApplicationError) -> &'static str {
    match error {
        ApplicationError::Core(CoreError::StartCancelled) => "core_start_cancelled",
        ApplicationError::Core(CoreError::AuthRecoveryRequired) => "core_auth_recovery_required",
        ApplicationError::Core(CoreError::AuthenticationOutcomeUnknown) => {
            "core_authentication_outcome_unknown"
        }
        ApplicationError::Core(CoreError::SignedOut) => "core_signed_out",
        ApplicationError::Core(CoreError::AccessExpired) => "core_access_expired",
        ApplicationError::Core(CoreError::Storage) | ApplicationError::Storage => {
            "storage_unavailable"
        }
        ApplicationError::Api(CoreApiError::Rejected { .. })
        | ApplicationError::Core(CoreError::Api(CoreApiError::Rejected { .. })) => "api_rejected",
        ApplicationError::Api(CoreApiError::Retryable)
        | ApplicationError::Core(CoreError::Api(CoreApiError::Retryable)) => "api_retryable",
        ApplicationError::Api(CoreApiError::Unauthorized)
        | ApplicationError::Core(CoreError::Api(CoreApiError::Unauthorized)) => "api_unauthorized",
        ApplicationError::Api(CoreApiError::AccessExpired)
        | ApplicationError::Core(CoreError::Api(CoreApiError::AccessExpired)) => {
            "api_access_expired"
        }
        ApplicationError::Clock => "clock_unavailable",
        ApplicationError::RecoveryDeferred => "recovery_deferred",
        ApplicationError::Core(_) => "core_failure_unclassified",
    }
}

fn record_sign_in_failure(error: &ApplicationError, diagnostics: &AppDiagnostics) {
    diagnostics.record_named(
        "native.sign_in.login_failed",
        None,
        None,
        Some(application_error_diagnostic_code(error)),
    );
}

#[cfg(test)]
fn diagnose_sign_in_failure(error: ApplicationError, diagnostics: &AppDiagnostics) -> CommandError {
    record_sign_in_failure(&error, diagnostics);
    CommandError::from(error)
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn record_private_login_failure(
    diagnostics: &AppDiagnostics,
    stage: nelomai_client_container::ipc::PrivateLoginStage,
    error: nelomai_client_container::ipc::PrivateError,
) {
    use nelomai_client_container::ipc::PrivateLoginStage;
    let event = match stage {
        PrivateLoginStage::State => "native.sign_in.private_state_failed",
        PrivateLoginStage::Request => "native.sign_in.private_request_failed",
        PrivateLoginStage::Admission => "native.sign_in.private_admission_failed",
        PrivateLoginStage::Response => "native.sign_in.private_response_failed",
    };
    diagnostics.record_named(event, None, None, Some(private_error_code(error)));
}

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy)]
enum SupportAuthStage {
    Recover,
    Provision,
    SignInRuntimeReady,
}

#[cfg(any(target_os = "android", test))]
fn observe_private_auth_result<T>(
    result: Result<T, nelomai_client_container::ipc::PrivateError>,
    diagnostics: &AppDiagnostics,
    stage: SupportAuthStage,
) -> Result<T, nelomai_client_container::ipc::PrivateError> {
    if let Err(error) = &result {
        let event = match stage {
            SupportAuthStage::Recover => "startup.auth_recovery.failed",
            SupportAuthStage::Provision => "background.provision_owner_failed",
            SupportAuthStage::SignInRuntimeReady => "native.sign_in.runtime_ready_failed",
        };
        diagnostics.record_named(event, None, None, Some(private_error_code(*error)));
    }
    result // Preserve exact error, fencing, recovery eligibility and retry behavior.
}

impl From<ApplicationError> for CommandError {
    fn from(error: ApplicationError) -> Self {
        match error {
            ApplicationError::Storage => Self::new(
                "storage_unavailable",
                "Защищённое хранилище временно недоступно",
            ),
            ApplicationError::Clock => {
                Self::new("clock_unavailable", "Не удалось определить текущее время")
            }
            ApplicationError::RecoveryDeferred => Self::new(
                "recovery_power_deferred",
                "Восстановление продолжится после пробуждения",
            ),
            ApplicationError::Api(error) => Self::from_api(error),
            ApplicationError::Core(error) => Self::from_core(error),
        }
    }
}

impl CommandError {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    fn code(&self) -> &str {
        &self.code
    }

    fn from_api(error: CoreApiError) -> Self {
        match error {
            CoreApiError::Unauthorized => Self::new("signed_out", "Нужно снова войти в приложение"),
            CoreApiError::AccessExpired => Self::new("access_expired", "Срок доступа уже истёк"),
            CoreApiError::Retryable => {
                Self::new("temporarily_unavailable", "Не удалось связаться с панелью")
            }
            CoreApiError::Rejected { code, message, .. } => Self::new(code, message),
        }
    }

    fn from_core(error: CoreError) -> Self {
        match error {
            CoreError::AuthenticationOutcomeUnknown => Self::new("authentication_outcome_unknown", "Исход входа неизвестен; требуется явный повторный вход"),
            CoreError::AuthRecoveryRequired => Self::new("auth_recovery_required", "Требуется восстановление авторизации и безопасное завершение старого подключения"),
            CoreError::AuthRefreshPending => Self::new("auth_refresh_pending", "Завершаем обновление авторизации"),
            CoreError::SignedOut => Self::new("signed_out", "Нужно снова войти в приложение"),
            CoreError::AccessExpired => Self::new("access_expired", "Срок доступа уже истёк"),
            CoreError::UpdateRequired => Self::new(
                "update_required",
                "Для продолжения необходимо обновить приложение",
            ),
            CoreError::SavedConnectionUnavailable => Self::new(
                "saved_connection_unavailable",
                "Сохранённое подключение сейчас недоступно",
            ),
            CoreError::StartCancelled => {
                Self::new("connection_intent_cancelled", "Подключение отменено")
            }
            CoreError::RecoveryDeferred => Self::new(
                "recovery_power_deferred",
                "Автоматическое восстановление ждёт готовности сети",
            ),
            CoreError::Storage => Self::new(
                "storage_unavailable",
                "Защищённое хранилище временно недоступно",
            ),
            CoreError::Api(error) => Self::from_api(error),
            CoreError::Tunnel(code) => match code.as_str() {
                "tunnel_start_cancelled" => {
                    Self::new("connection_intent_cancelled", "Подключение отменено")
                }
                "split_tunnel_refresh_unconfirmed" => Self::new(
                    code, "Служба VPN не подтвердила применение новых правил.",
                ),
                "service_start_reply_timeout" | "service_start_reply_eof" | "service_start_reply_io" => Self::new(
                    code, "Служба VPN не подтвердила запуск. Проверьте состояние подключения перед повторной попыткой.",
                ),
                "tunnel_adapter_lost" => Self::new(
                    code, "Сетевой адаптер VPN стал недоступен при запуске. Нажмите «Старт» ещё раз.",
                ),
                "tunnel_start_timeout" => Self::new(
                    "tunnel_start_timeout",
                    "Подключение не успело запуститься. Проверьте сеть и повторите запуск",
                ),
                "tunnel_handshake_timeout" => Self::new(
                    "tunnel_handshake_timeout",
                    "Stray-сервер не ответил через текущую сеть",
                ),
                nelomai_contracts::dispatcher::DISPATCHER_RECOVERY_PENDING => Self::new(
                    code,
                    "Служба VPN ещё завершает предыдущее подключение",
                ),
                code if tunnel_service_error(code) => Self::new(
                    "tunnel_service_unavailable",
                    "Служба подключения недоступна. Повторите действие и разрешите её восстановление",
                ),
                "physical_network_monitor_unavailable" => Self::new(
                    "physical_network_monitor_unavailable",
                    "Не удалось отслеживать смену сети на устройстве",
                ),
                _ => Self::from_route_error(&code).unwrap_or_else(|| {
                    Self::new("tunnel_failed", "Не удалось изменить состояние подключения")
                }),
            },
            CoreError::SplitTunnel(code) => match code.as_str() {
                "split_tunnel_empty_include_selection" => Self::new(
                    "split_tunnel_empty_include_selection",
                    "Выберите хотя бы одно приложение для подключения через VPN",
                ),
                "split_tunnel_domain_resolution_unavailable" => Self::new(
                    code, "Не удалось определить адрес домена. Проверьте сеть и повторите синхронизацию.",
                ),
                "split_tunnel_policy_deferred" | "split_tunnel_saved_connection_unavailable" => Self::new(
                    code, "Правила применятся при следующем подключении.",
                ),
                "split_tunnel_apply_deferred" => Self::new(
                    "split_tunnel_apply_deferred",
                    "Настройки сохранены. Приложение повторит их применение, когда подключение будет готово",
                ),
                "split_tunnel_apply_failed" => Self::new(
                    "split_tunnel_apply_failed",
                    "Не удалось применить новые настройки. Предыдущее подключение восстановлено",
                ),
                "split_tunnel_default_routes_restored" => Self::new(
                    "split_tunnel_default_routes_restored",
                    "Новые правила не применились. VPN снова подключён без пользовательских исключений",
                ),
                "split_tunnel_stop_failed" => Self::new(
                    "split_tunnel_stop_failed",
                    "Не удалось остановить подключение для применения новых настроек. Повторите позже",
                ),
                "split_tunnel_rollback_failed" => Self::new(
                    "split_tunnel_rollback_failed",
                    "Не удалось восстановить подключение. Запустите его снова",
                ),
                "split_tunnel_address_rule_invalid" => Self::new(
                    "split_tunnel_address_rule_invalid",
                    "Укажите корректный IPv4-адрес, домен или HTTP(S)-ссылку",
                ),
                _ => Self::from_route_error(&code).unwrap_or_else(|| {
                    Self::new(
                        "split_tunnel_policy_unavailable",
                        "Настройки split-tunnel временно недоступны",
                    )
                }),
            },
        }
    }

    fn from_tunnel(error: nelomai_client_tunnel::TunnelError) -> Self {
        let code = match error {
            nelomai_client_tunnel::TunnelError::Backend(code) => code,
            nelomai_client_tunnel::TunnelError::InvalidOptions { code } => code.to_string(),
        };
        match code.as_str() {
            "tunnel_adapter_lost"
            | "service_start_reply_timeout"
            | "service_start_reply_eof"
            | "service_start_reply_io" => Self::from_core(CoreError::Tunnel(code)),
            "tunnel_start_timeout" => Self::new(
                "tunnel_start_timeout",
                "Подключение не успело запуститься. Проверьте сеть и повторите запуск",
            ),
            "tunnel_handshake_timeout" => Self::new(
                "tunnel_handshake_timeout",
                "Stray-сервер не ответил через текущую сеть",
            ),
            "vpn_permission_denied" => Self::new(
                "vpn_permission_denied",
                "Без разрешения Android подключение невозможно",
            ),
            "tunnel_backend_unavailable" => Self::new(
                "tunnel_backend_unavailable",
                "Система подключения недоступна на этом устройстве",
            ),
            "service_unavailable"
            | "service_timeout"
            | "service_outdated"
            | "unauthorized_client"
            | "truncated_frame" => Self::new(
                "tunnel_service_unavailable",
                "Компоненты подключения не установлены или устарели. Переустановите приложение",
            ),
            "helper_install_cancelled" => {
                Self::new("helper_install_cancelled", "Настройка подключения отменена")
            }
            "helper_authorization_unavailable" => Self::new(
                "helper_authorization_unavailable",
                "Не удалось открыть системный запрос прав администратора",
            ),
            "helper_installer_timeout" => Self::new(
                "helper_installer_timeout",
                "Системная настройка подключения не завершилась вовремя",
            ),
            "helper_resources_unavailable" => Self::new(
                "helper_resources_unavailable",
                "В установленном приложении отсутствуют компоненты подключения",
            ),
            "defender_exclusion_missing" => Self::new(
                "defender_exclusion_missing",
                "Microsoft Defender не исключает компонент AmneziaWG из проверки",
            ),
            "amneziawg_component_missing" => Self::new(
                "amneziawg_component_missing",
                "Антивирус мог удалить или заблокировать компонент AmneziaWG",
            ),
            "antivirus_may_block_amneziawg" => Self::new(
                "antivirus_may_block_amneziawg",
                "Активный сторонний антивирус может блокировать компонент AmneziaWG",
            ),
            "defender_exclusion_repair_cancelled" => Self::new(
                "defender_exclusion_repair_cancelled",
                "Исправление настройки Microsoft Defender отменено",
            ),
            "defender_exclusion_repair_failed" => Self::new(
                "defender_exclusion_repair_failed",
                "Не удалось добавить исключение Microsoft Defender",
            ),
            "physical_network_monitor_unavailable" => Self::new(
                "physical_network_monitor_unavailable",
                "Не удалось отслеживать смену сети на устройстве",
            ),
            _ => Self::from_route_error(&code).unwrap_or_else(|| {
                Self::new(
                    "tunnel_failed",
                    "Не удалось запустить подключение на устройстве",
                )
            }),
        }
    }

    fn from_route_error(code: &str) -> Option<Self> {
        let message = match code {
            "route_conflict" => {
                "Не удалось применить split-tunnel: на устройстве уже существует такой маршрут"
            }
            "route_plan_too_large" | "route_state_too_large" => {
                "Список адресов split-tunnel слишком большой"
            }
            "physical_egress_unavailable" => {
                "Не удалось определить текущее подключение устройства к сети"
            }
            "local_networks_unavailable" => "Не удалось определить локальные сети этого устройства",
            "endpoint_route_unavailable" => {
                "Не удалось безопасно проложить маршрут до Stray-сервера. Переподключите устройство к сети и нажмите «Старт» снова"
            }
            "desktop_killswitch_unsupported" | "desktop_killswitch_unavailable" => "Kill Switch недоступен для этого подключения",
            "desktop_killswitch_unconfirmed" => "Не удалось подтвердить состояние Kill Switch",
            DESKTOP_KILLSWITCH_RESTORE_UNCONFIRMED => "Не удалось восстановить Kill Switch",
            "killswitch_preference_failed" => "Не удалось сохранить настройку Kill Switch",
            "killswitch_preference_not_durable" => {
                "Настройка Kill Switch применена. Сохранение после перезагрузки не подтверждено"
            }
            "endpoint_route_lost" => {
                "Сеть изменилась, поэтому Stray остановлен для защиты. Нажмите «Старт» снова"
            }
            "route_state_invalid"
            | "route_state_read_failed"
            | "route_state_write_failed"
            | "route_state_serialize_failed"
            | "route_state_activate_failed"
            | "route_state_remove_failed"
            | "route_add_failed"
            | "route_del_failed"
            | "route_delete_failed"
            | "route_command_failed"
            | "route_command_unavailable"
            | "route_table_unavailable"
            | "ip_command_unavailable" => "Не удалось применить маршруты split-tunnel",
            _ => return None,
        };
        Some(Self::new(code, message))
    }
}

fn tunnel_service_error(code: &str) -> bool {
    matches!(
        code,
        "service_unavailable"
            | "service_timeout"
            | "tunnel_service_unavailable"
            | "tunnel_service_timeout"
            | "service_outdated"
            | "service_stopping"
            | "udp_rebind_failed"
            | "udp_rebind_timeout"
            | "unsupported_protocol"
            | "unauthorized_client"
            | "truncated_frame"
            | "missing_service_version"
    )
}

fn repairable_stop_error(error: &ApplicationError) -> bool {
    matches!(
        error,
        ApplicationError::Core(CoreError::Tunnel(code)) if tunnel_service_error(code)
    )
}

async fn stop_connection(
    app: &AppHandle,
    application: &NativeApplication,
) -> Result<Option<Connection>, CommandError> {
    #[cfg(target_os = "android")]
    {
        let (projection_ticket, service_cancelled) = ANDROID_UI_START_STOP_COORDINATOR
            .dispatch_projected_stop(|| {
                application.signal_start_cancellation();
                app.tunnel_android()
                    .cancel_current_connection_intent()
                    .map_err(|_| {
                        CommandError::new(
                            "android_service_dispatch_unavailable",
                            "Не удалось передать отмену службе подключения",
                        )
                    })
            });
        let cancelled = route_android_connection_stop_with_legacy(
            || {},
            || async move { service_cancelled },
            || async {
                match application.stop().await {
                    Ok(_) | Err(ApplicationError::Core(CoreError::SavedConnectionUnavailable)) => {
                        Ok(())
                    }
                    Err(error) if repairable_stop_error(&error) => {
                        crate::platform::prepare_tunnel_for_stop(app.clone())
                            .await
                            .map_err(CommandError::from_tunnel)?;
                        application
                            .stop()
                            .await
                            .map(|_| ())
                            .map_err(CommandError::from)
                    }
                    Err(error) => Err(error.into()),
                }
            },
        )
        .await;
        let cancelled = match cancelled {
            Ok(cancelled) => cancelled,
            Err(error) => {
                ANDROID_UI_START_STOP_COORDINATOR.finish_projected_action(projection_ticket);
                return Err(error);
            }
        };
        ANDROID_UI_START_STOP_COORDINATOR.commit_projected_action(
            projection_ticket,
            &ANDROID_DESIRED_ACTIVE_PROJECTION,
            cancelled.desired_active,
        );
        return Ok(None);
    }
    #[cfg(not(target_os = "android"))]
    {
        #[cfg(windows)]
        let (pending_cancelled, waiting) = application.begin_foreground_stop();
        #[cfg(not(windows))]
        let pending_cancelled = application.signal_start_cancellation();
        let runtime_cancelled = cancel_desktop_connection_intent(app).await;
        let intent_cancelled = runtime_cancelled || pending_cancelled;
        let local_stop = async {
            match application.stop().await {
                Err(error) if repairable_stop_error(&error) => {
                    crate::platform::prepare_tunnel_for_stop(app.clone())
                        .await
                        .map_err(|error| ApplicationError::Core(error.into()))?;
                    application.stop().await
                }
                stopped => stopped,
            }
        };
        #[cfg(desktop)]
        let stopped = desktop_stop_with_fallback(local_stop, force_desktop_tunnel_stop()).await?;
        #[cfg(windows)]
        drop(waiting);
        #[cfg(not(desktop))]
        let stopped = local_stop.await.map(Some);
        let result = match stopped {
            Ok(connection) => Ok(connection),
            Err(ApplicationError::Core(CoreError::Tunnel(code)))
                if code == "redundancy_stop_pending" =>
            {
                return Ok(Box::pin(application.state()).await.connection);
            }
            Err(ApplicationError::Core(CoreError::SavedConnectionUnavailable))
                if intent_cancelled =>
            {
                Ok(None)
            }
            #[cfg(desktop)]
            Err(ApplicationError::Core(CoreError::SavedConnectionUnavailable))
                if app
                    .try_state::<Arc<crate::preferences::KillSwitchStore>>()
                    .is_some_and(|store| store.get().enabled)
                    && matches!(
                        application.killswitch_status().await,
                        Ok(Some(nelomai_client_tunnel::KillSwitchState::Off))
                    ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        };
        #[cfg(desktop)]
        if result.is_ok() {
            queue_desktop_tunnel_stopped(app, StopReportMode::User).await;
        }
        result
    }
}

#[cfg(desktop)]
async fn desktop_stop_with_fallback(
    local_stop: impl std::future::Future<Output = Result<Connection, ApplicationError>>,
    force_stop: impl std::future::Future<Output = Result<(), CommandError>>,
) -> Result<Result<Option<Connection>, ApplicationError>, CommandError> {
    match tokio::time::timeout(std::time::Duration::from_secs(12), local_stop).await {
        Err(_) | Ok(Err(ApplicationError::Core(CoreError::Tunnel(_) | CoreError::Storage))) => {
            // Failure to record panel cleanup cannot prevent confirmed local teardown.
            force_stop.await?;
            Ok(Ok(None))
        }
        Ok(stopped) => Ok(stopped.map(Some)),
    }
}

#[cfg(desktop)]
async fn force_desktop_tunnel_stop() -> Result<(), CommandError> {
    let unconfirmed = || {
        CommandError::new(
            "desktop_killswitch_stop_unconfirmed",
            "Не удалось подтвердить отключение VPN и блокировки",
        )
    };
    let owner = crate::runtime::native().map_err(|_| unconfirmed())?;
    tokio::time::timeout(
        crate::runtime::FORCE_STOP_REPLY_TIMEOUT + std::time::Duration::from_secs(5),
        owner.force_tunnel_stop(),
    )
    .await
    .map_err(|_| unconfirmed())?
    .map_err(|_| unconfirmed())?;
    Ok(())
}

#[cfg(any(target_os = "android", test))]
async fn route_android_connection_stop<F, Fut>(
    service_cancel_current: F,
) -> Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>,
    >,
{
    service_cancel_current().await
}

#[cfg(any(target_os = "android", test))]
async fn route_android_connection_stop_with_legacy<C, F, Fut, L, LFut>(
    cancel_pending_legacy_start: C,
    service_cancel_current: F,
    legacy_stop: L,
) -> Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>
where
    C: FnOnce(),
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>,
    >,
    L: FnOnce() -> LFut,
    LFut: std::future::Future<Output = Result<(), CommandError>>,
{
    cancel_pending_legacy_start();
    let cancelled = route_android_connection_stop(service_cancel_current).await?;
    if cancelled.lease_phase.is_none() {
        legacy_stop().await?;
    }
    Ok(cancelled)
}

pub(crate) async fn stop_for_shutdown(
    app: &AppHandle,
    application: &NativeApplication,
) -> Result<(), CommandError> {
    let runtime_cancelled = cancel_desktop_connection_intent(app).await;
    let pending_cancelled = application.signal_start_cancellation();
    let intent_cancelled = runtime_cancelled || pending_cancelled;
    if !shutdown_checks_application(application.state(), intent_cancelled).await {
        return Ok(());
    }

    let result = match application.stop_for_shutdown().await {
        Ok(_) => Ok(()),
        Err(ApplicationError::Core(CoreError::SavedConnectionUnavailable)) if intent_cancelled => {
            Ok(())
        }
        Err(error) if repairable_stop_error(&error) => {
            crate::platform::prepare_tunnel_for_stop(app.clone())
                .await
                .map_err(CommandError::from_tunnel)?;
            application
                .stop_for_shutdown()
                .await
                .map(|_| ())
                .map_err(Into::into)
        }
        Err(error) => Err(error.into()),
    };
    #[cfg(desktop)]
    if result.is_ok() {
        queue_desktop_tunnel_stopped(app, StopReportMode::Shutdown).await;
    }
    result
}

async fn shutdown_checks_application(
    state: impl std::future::Future<Output = CoreState>,
    intent_cancelled: bool,
) -> bool {
    // On desktop only Application can check both journals under the lifecycle
    // writer. A quiet projection cannot rule out durable cleanup.
    if cfg!(desktop) {
        return true;
    }
    let state = state.await;
    intent_cancelled
        || state.connection.is_some()
        || matches!(
            state.phase,
            Phase::Connected | Phase::Connecting | Phase::Stopping
        )
}

#[cfg(not(target_os = "android"))]
async fn cancel_desktop_connection_intent(app: &AppHandle) -> bool {
    use tauri::Manager;

    let runtime = app
        .state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
        .inner()
        .clone();
    runtime.cancel().await
}

#[cfg(target_os = "android")]
async fn cancel_desktop_connection_intent(_app: &AppHandle) -> bool {
    false
}

#[cfg(desktop)]
pub(crate) fn begin_desktop_tunnel_diagnostics(app: &AppHandle, session_id: &str) {
    use tauri::Manager;

    app.state::<Arc<AppDiagnostics>>()
        .begin_desktop_session(session_id, now_unix(), || {
            crate::resource_usage::ResourceSnapshot::capture(app)
        });
}

#[cfg(desktop)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum StopReportMode {
    User,
    Shutdown,
    Logout,
}

#[cfg(desktop)]
async fn queue_desktop_tunnel_stopped(app: &AppHandle, mode: StopReportMode) {
    use tauri::Manager;

    let diagnostics = app.state::<Arc<AppDiagnostics>>().inner().clone();
    let tunnel = app
        .state::<Arc<crate::platform::PlatformTunnelController>>()
        .inner()
        .clone();
    let now = now_unix();
    let observation = diagnostics.observe_automatic_tunnel(None, false, now);
    if let Err(error) = &observation {
        diagnostics.record_named(
            "diagnostics.automatic_observation_failed",
            None,
            None,
            Some(&error.kind().to_string()),
        );
        // A full backlog must not prevent materializing its existing head.
    }
    let Ok(seals) = diagnostics
        .pending_stop_reports(mode == StopReportMode::Logout || cfg!(target_os = "macos"))
    else {
        return;
    };
    if seals.is_empty() {
        return;
    }
    let identity_before = crate::diagnostics::diagnostic_runtime_snapshot(app).await;
    let helper_log = crate::platform::diagnostic_helper_log(&tunnel).await;
    let resource_snapshot = crate::resource_usage::ResourceSnapshot::capture(app);
    let identity_after = crate::diagnostics::diagnostic_runtime_snapshot(app).await;
    let identity = crate::diagnostics::coherent_diagnostic_identity(
        identity_before.as_ref(),
        identity_after.as_ref(),
    );
    #[cfg(target_os = "macos")]
    if let (StopReportMode::User, Ok(_), [seal]) = (mode, &observation, seals.as_slice()) {
        match diagnostics.defer_macos_stop(seal, helper_log.clone(), identity.clone()) {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => diagnostics.record_named(
                "diagnostics.stop_capture_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            ),
        }
    }
    // A shutdown/logout handoff must see the final pending file. The same
    // synchronous path handles checkpoints, a backlog, or a failed capture.
    diagnostics.materialize_stop_reports(seals, resource_snapshot, helper_log, identity);
}

#[cfg(desktop)]
async fn prepare_desktop_logout(
    app: &AppHandle,
    application: &NativeApplication,
    diagnostics: &AppDiagnostics,
) {
    use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStatus};

    let session_id = application
        .connection_metrics_context()
        .await
        .map(|context| context.session_id);
    let tunnel = app
        .state::<Arc<crate::platform::PlatformTunnelController>>()
        .inner()
        .clone();
    let status = tunnel.status().await;
    let stop_result = if matches!(status, Ok(TunnelStatus::Stopped | TunnelStatus::Failed)) {
        Ok(())
    } else {
        match tunnel.stop().await {
            Err(TunnelError::Backend(code)) if tunnel_service_error(&code) => {
                match crate::platform::prepare_tunnel_for_stop(app.clone()).await {
                    Ok(()) => tunnel.stop().await,
                    Err(error) => Err(error),
                }
            }
            result => result,
        }
    };
    match stop_result {
        Ok(()) => {
            if let Err(error) = application.reset_transport() {
                diagnostics.record_named(
                    "connection.transport_reset_failed",
                    session_id.as_deref(),
                    None,
                    Some(&error.to_string()),
                );
            }
            queue_desktop_tunnel_stopped(app, StopReportMode::Logout).await;
        }
        Err(error) => diagnostics.record_named(
            "diagnostics.logout_tunnel_stop_failed",
            session_id.as_deref(),
            None,
            Some(&error.to_string()),
        ),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStateResponse {
    phase: &'static str,
    connection_check_pending: bool,
    local_stop_pending_cleanup: bool,
    connection: Option<Connection>,
    connection_intent_status: &'static str,
    next_retry_at_unix: Option<i64>,
    warning: Option<String>,
    metrics: Option<ConnectionMetricsResponse>,
    reserve_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desktop_active_slot: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desktop_tunnel_backend: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StartCommandResponse {
    status: &'static str,
    connection: Option<Connection>,
    next_retry_at_unix: Option<i64>,
}

impl StartCommandResponse {
    pub(crate) fn connected(connection: Connection) -> Self {
        Self {
            status: "connected",
            connection: Some(connection),
            next_retry_at_unix: None,
        }
    }

    pub(crate) fn recovering(next_retry_at_unix: Option<i64>) -> Self {
        Self {
            status: "recovering",
            connection: None,
            next_retry_at_unix,
        }
    }
}

#[cfg(any(target_os = "android", test))]
async fn route_android_app_start<F, Fut, P, PFut>(
    request: tauri_plugin_tunnel_android::BeginConnectionIntentRequest,
    begin: F,
    rust_panel_start: P,
) -> Result<StartCommandResponse, CommandError>
where
    F: FnOnce(tauri_plugin_tunnel_android::BeginConnectionIntentRequest) -> Fut,
    Fut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>,
    >,
    P: FnOnce() -> PFut,
    PFut: std::future::Future<Output = Result<Connection, CommandError>>,
{
    // Ownership is selected here. Keeping the Rust start collaborator in this boundary makes
    // tests prove that Android never polls it while still exercising the production route.
    let _rust_panel_start = rust_panel_start;
    let acknowledged = begin(request).await?;
    if !android_start_acknowledgement_is_durable(&acknowledged) {
        return Err(CommandError::new(
            "connection_intent_persist_failed",
            "Не удалось сохранить намерение подключения",
        ));
    }
    Ok(StartCommandResponse::recovering(
        acknowledged.next_retry_at_unix,
    ))
}

#[cfg(any(target_os = "android", test))]
async fn route_android_app_start_with_capability<R, RFut, F, Fut, P, PFut>(
    current: &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse,
    capability: Option<&ConnectionIntentCapability>,
    now_unix: i64,
    build_recovery_request: R,
    begin: F,
    rust_panel_start: P,
) -> Result<StartCommandResponse, CommandError>
where
    R: FnOnce() -> RFut,
    RFut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::BeginConnectionIntentRequest, CommandError>,
    >,
    F: FnOnce(tauri_plugin_tunnel_android::BeginConnectionIntentRequest) -> Fut,
    Fut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>,
    >,
    P: FnOnce() -> PFut,
    PFut: std::future::Future<Output = Result<Connection, CommandError>>,
{
    if current.lease_phase.is_none()
        && !nelomai_contracts::allows_new_connection_intent_operation(capability, now_unix)
    {
        return rust_panel_start()
            .await
            .map(StartCommandResponse::connected);
    }
    let request = build_recovery_request().await?;
    route_android_app_start(request, begin, rust_panel_start).await
}

#[cfg(any(target_os = "android", test))]
fn should_use_android_recovery_v2(
    mode: TicConnectionMode,
    lease_phase: Option<&str>,
    capability: Option<&ConnectionIntentCapability>,
    now_unix: i64,
) -> bool {
    // The preference selects the member count. Never change the owner of an
    // existing operation or move a personal binding onto the pool contract.
    mode == TicConnectionMode::Dynamic
        && lease_phase.is_none()
        && nelomai_contracts::allows_new_connection_intent_operation(capability, now_unix)
}

#[cfg(any(target_os = "android", test))]
async fn route_android_logout<E>(
    owner_logout: impl std::future::Future<Output = Result<(), E>>,
) -> Result<(), E> {
    // The broker owns stop/native-handoff/HTTP ordering. Neither the native
    // ownership response nor a scheduler can replace its durable result.
    owner_logout.await
}
#[cfg(any(target_os = "android", test))]
fn android_start_acknowledgement_is_durable(
    acknowledged: &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse,
) -> bool {
    if !acknowledged.desired_active {
        return false;
    }
    matches!(
        (
            acknowledged.lease_phase.as_deref(),
            acknowledged.status.as_str(),
        ),
        (Some("start_pending" | "lease_acquired"), "recovering")
            | (Some("cleanup_pending" | "stale_cleanup"), "stopping")
            | (Some("active_checkpoint"), "none")
    )
}

#[cfg(any(target_os = "android", test))]
async fn route_android_quick_toggle<F, Fut, B, BFut, S, SFut>(
    service_toggle: F,
    rust_bootstrap: B,
    rust_start: S,
) -> Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
        Output = Result<tauri_plugin_tunnel_android::ConnectionIntentStatusResponse, CommandError>,
    >,
    B: FnOnce() -> BFut,
    BFut: std::future::Future<Output = Result<(), CommandError>>,
    S: FnOnce() -> SFut,
    SFut: std::future::Future<Output = Result<(), CommandError>>,
{
    let (_rust_bootstrap, _rust_start) = (rust_bootstrap, rust_start);
    service_toggle().await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPreferencesResponse {
    close_to_tray_supported: bool,
    close_to_tray: bool,
    dns_provider: DnsProvider,
    personal_tic_egress_mode: EgressMode,
    dynamic_tic_egress_mode: EgressMode,
    use_reserve_connection: bool,
}

impl AppStateResponse {
    fn new(
        state: CoreState,
        warning: Option<String>,
        metrics: Option<ConnectionMetricsResponse>,
        connection_intent_status: nelomai_client_core::ConnectionIntentStatus,
        next_retry_at_unix: Option<i64>,
        reserve_state: Option<String>,
    ) -> Self {
        let phase = if connection_intent_status
            == nelomai_client_core::ConnectionIntentStatus::Recovering
            && matches!(
                state.phase,
                Phase::Ready | Phase::Connecting | Phase::Stopping | Phase::ServerUnavailable
            ) {
            "connecting"
        } else {
            phase_name(state.phase)
        };
        Self {
            phase,
            connection_check_pending: false,
            local_stop_pending_cleanup: false,
            connection: state.connection,
            connection_intent_status: connection_intent_status_name(connection_intent_status),
            next_retry_at_unix,
            warning,
            metrics,
            reserve_state,
            desktop_active_slot: None,
            desktop_tunnel_backend: None,
        }
    }

    fn with_desktop_active_slot(mut self, slot: Option<&'static str>) -> Self {
        self.desktop_active_slot = slot;
        self
    }

    fn with_desktop_tunnel_backend(mut self, backend: Option<&'static str>) -> Self {
        self.desktop_tunnel_backend = backend;
        self
    }

    fn with_running_confirmation(mut self, confirmed: bool) -> Self {
        // Core records a real status error in the runtime warning. A busy writer
        // or a superseded read also lacks proof, but is not a service error.
        if self.phase == "connected" && !confirmed {
            self.connection_check_pending = true;
            self.metrics = None;
            self.reserve_state = None;
        }
        self
    }

    fn with_local_stop_pending_cleanup(mut self, confirmed: bool) -> Self {
        self.local_stop_pending_cleanup = confirmed
            && (matches!(self.phase, "stopping" | "ready")
                || (self.phase == "connecting" && self.connection_intent_status == "recovering"));
        if self.local_stop_pending_cleanup {
            self.metrics = None;
        }
        self
    }

    #[cfg(any(target_os = "android", test))]
    fn with_android_owner(
        mut self,
        owner: &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse,
    ) -> Self {
        // An active, admitted owner takes precedence over Core's idle snapshot.
        // Keep Stop available, but wait for the local observation before claiming
        // a working tunnel. Preserve terminal/recovery actions and account gates.
        if self.phase == "ready"
            && self.connection_intent_status == "none"
            && owner.desired_active
            && owner.status == "none"
        {
            self.phase = "connecting";
            self.metrics = None;
        }
        // The service has accepted cancellation even if a concurrent core
        // observation still contains the previous recovery/start projection.
        if !owner.desired_active
            && owner.status == "stopping"
            && matches!(self.phase, "connecting" | "connected")
        {
            self.phase = "stopping";
            self.metrics = None;
        }
        // Core Ready confirms local closure; the ordinary native owner does not
        // set the redundant-session localStopPendingCleanup field.
        let cleanup_pending = self.phase == "ready"
            && (owner.status == "stopping"
                || matches!(
                    owner.lease_phase.as_deref(),
                    Some("cleanup_pending" | "stale_cleanup")
                ));
        let core_cleanup_pending = self.local_stop_pending_cleanup
            && !owner.desired_active
            && !owner.redundant_session_owned
            && owner.lease_phase.is_none();
        self.with_local_stop_pending_cleanup(
            owner.local_stop_pending_cleanup || cleanup_pending || core_cleanup_pending,
        )
    }
}

fn connection_intent_status_name(
    status: nelomai_client_core::ConnectionIntentStatus,
) -> &'static str {
    match status {
        nelomai_client_core::ConnectionIntentStatus::None => "none",
        nelomai_client_core::ConnectionIntentStatus::Recovering => "recovering",
        nelomai_client_core::ConnectionIntentStatus::BlockedTerminal => "blocked_terminal",
    }
}

async fn current_connection_metrics(
    tracker: &ConnectionMetricsTracker,
    context: Option<&nelomai_client_core::ConnectionMetricsContext>,
) -> Option<ConnectionMetricsResponse> {
    let context = context?;
    #[cfg(target_os = "android")]
    {
        let target = tracker.android_target(context).await;
        tracker
            .snapshot_for_probe(context.android_traffic_key(), true, target.as_deref())
            .await
    }
    #[cfg(not(target_os = "android"))]
    tracker.snapshot(&context.session_id).await
}

#[cfg(not(target_os = "android"))]
fn desktop_pair_presentation(
    query: Result<Option<&nelomai_client_tunnel::redundancy::protocol::Snapshot>, ()>,
) -> (Option<String>, Option<&'static str>, Option<&'static str>) {
    use nelomai_client_tunnel::redundancy::{session::SessionPhase, Slot};
    // A failed query is unknown, not proof of an ordinary DLL connection.
    let snapshot = match query {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return (None, None, Some("legacy")),
        Err(()) => return (None, None, None),
    };
    if matches!(
        snapshot.session.phase,
        SessionPhase::Stopping | SessionPhase::Stopped
    ) {
        return (None, None, Some("worker"));
    }
    let active = match snapshot.session.active {
        Slot::A => "A",
        Slot::B => "B",
    };
    let inactive = if snapshot.session.active == Slot::A {
        1
    } else {
        0
    };
    let reserve = if snapshot.cleanup_pending
        || snapshot.retirement_pending
        || snapshot.standby_failed
        || !snapshot.session.role_confirmed
    {
        "degraded"
    } else if !snapshot.primary_ready || snapshot.session.phase == SessionPhase::Starting {
        "warming"
    } else if !snapshot.session.installed[inactive] {
        "degraded"
    } else if snapshot.standby_ready && snapshot.session.committed[inactive] {
        "ready"
    } else {
        "warming"
    };
    (
        Some(reserve.into()),
        (snapshot.session.phase == SessionPhase::Running).then_some(active),
        Some("worker"),
    )
}

#[cfg(all(test, not(target_os = "android")))]
#[test]
fn desktop_pair_ui_uses_exact_active_and_committed_readiness_without_private_payloads() {
    use nelomai_client_tunnel::redundancy::{
        protocol::Snapshot, session::SessionState, SessionScope, Slot,
    };
    let scope = SessionScope {
        runtime: nelomai_contracts::RuntimeSlot::Latest,
        runtime_generation: 1,
        connection_generation: 1,
        session_id: "11111111-1111-4111-8111-111111111111".into(),
    };
    let mut state = SessionState::new(scope.clone(), Slot::A, 0, 0).unwrap();
    state.primary_started(&scope).unwrap();
    let mut snapshot = Snapshot {
        session: state.snapshot(),
        leases: [Some("a".into()), None],
        current_leases: [Some("a".into()), None],
        standby_failed: false,
        stalled: false,
        primary_ready: true,
        standby_ready: false,
        cleanup_pending: false,
        retirement_pending: false,
        warm_stop_v1: false,
    };
    assert_eq!(
        desktop_pair_presentation(Ok(Some(&snapshot))),
        (Some("degraded".into()), Some("A"), Some("worker"))
    );
    snapshot.session.installed[1] = true;
    snapshot.session.committed[1] = true;
    assert_eq!(
        desktop_pair_presentation(Ok(Some(&snapshot))).0.as_deref(),
        Some("warming")
    );
    snapshot.standby_ready = true;
    assert_eq!(
        desktop_pair_presentation(Ok(Some(&snapshot))).0.as_deref(),
        Some("ready")
    );
    snapshot.session.active = Slot::B;
    assert_eq!(desktop_pair_presentation(Ok(Some(&snapshot))).1, Some("B"));
    snapshot.session.role_confirmed = false;
    assert_eq!(
        desktop_pair_presentation(Ok(Some(&snapshot))).0.as_deref(),
        Some("degraded")
    );
    snapshot.session.phase = nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped;
    assert_eq!(
        desktop_pair_presentation(Ok(Some(&snapshot))),
        (None, None, Some("worker"))
    );
    assert_eq!(
        desktop_pair_presentation(Ok(None)),
        (None, None, Some("legacy"))
    );
    assert_eq!(desktop_pair_presentation(Err(())), (None, None, None));
}

#[cfg(all(test, not(target_os = "android")))]
#[test]
fn desktop_pair_backend_wire_omits_unknown_and_distinguishes_legacy_from_worker() {
    for backend in [None, Some("legacy"), Some("worker")] {
        let response = AppStateResponse::new(
            CoreState {
                phase: Phase::Connected,
                connection: None,
            },
            None,
            None,
            nelomai_client_core::ConnectionIntentStatus::None,
            None,
            None,
        )
        .with_desktop_tunnel_backend(backend);
        let json = serde_json::to_value(response).unwrap();
        assert_eq!(
            json.get("desktopTunnelBackend")
                .and_then(|value| value.as_str()),
            backend
        );
        assert!(backend.is_some() || json.get("desktopTunnelBackend").is_none());
    }
}

#[cfg(not(target_os = "android"))]
async fn current_connection_intent(
    app: &AppHandle,
    _status_unavailable_fallback: nelomai_client_core::ConnectionIntentStatus,
) -> (
    nelomai_client_core::ConnectionIntentStatus,
    Option<i64>,
    Option<String>,
) {
    let (status, retry, reserve, _, _) =
        current_connection_projection(app, _status_unavailable_fallback).await;
    (status, retry, reserve)
}

async fn current_connection_projection(
    app: &AppHandle,
    fallback: nelomai_client_core::ConnectionIntentStatus,
) -> (
    nelomai_client_core::ConnectionIntentStatus,
    Option<i64>,
    Option<String>,
    Option<&'static str>,
    Option<&'static str>,
) {
    #[cfg(target_os = "android")]
    {
        let (status, retry, reserve) = current_connection_intent(app, fallback).await;
        (status, retry, reserve, None, None)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = fallback;
        use tauri::Manager;

        let snapshot = app
            .state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
            .snapshot()
            .await;
        let application = app.state::<Arc<NativeApplication>>();
        let pair = tokio::time::timeout(
            Duration::from_secs(2),
            application.desktop_redundancy_status(),
        )
        .await;
        let pair = pair
            .map_err(|_| ())
            .and_then(|result| result.map_err(|_| ()));
        let (reserve, active, backend) = desktop_pair_presentation(
            pair.as_ref()
                .map(|snapshot| snapshot.as_ref())
                .map_err(|_| ()),
        );
        (
            snapshot.status,
            snapshot.next_retry_at_unix,
            reserve,
            active,
            backend,
        )
    }
}

#[cfg(any(target_os = "android", test))]
fn project_android_connection_intent_status(
    status: Option<(&str, Option<i64>, Option<String>)>,
    status_unavailable_fallback: nelomai_client_core::ConnectionIntentStatus,
) -> (
    nelomai_client_core::ConnectionIntentStatus,
    Option<i64>,
    Option<String>,
) {
    match status {
        Some(("recovering", next_retry_at_unix, reserve_state)) => (
            nelomai_client_core::ConnectionIntentStatus::Recovering,
            next_retry_at_unix,
            reserve_state,
        ),
        Some(("blocked_terminal", next_retry_at_unix, reserve_state)) => (
            nelomai_client_core::ConnectionIntentStatus::BlockedTerminal,
            next_retry_at_unix,
            reserve_state,
        ),
        Some((_, _, reserve_state)) => (
            nelomai_client_core::ConnectionIntentStatus::None,
            None,
            reserve_state,
        ),
        None => (status_unavailable_fallback, None, None),
    }
}

#[cfg(target_os = "android")]
async fn current_connection_intent(
    app: &AppHandle,
    _status_unavailable_fallback: nelomai_client_core::ConnectionIntentStatus,
) -> (
    nelomai_client_core::ConnectionIntentStatus,
    Option<i64>,
    Option<String>,
) {
    let projection_ticket = ANDROID_UI_START_STOP_COORDINATOR.projection_ticket();
    let status = app.tunnel_android().connection_intent_status().ok();
    let (status_is_current, status_unavailable_fallback) = ANDROID_UI_START_STOP_COORDINATOR
        .finalize_projected_status(
            projection_ticket,
            &ANDROID_DESIRED_ACTIVE_PROJECTION,
            status.as_ref().map(|status| status.desired_active),
        );
    project_android_connection_intent_status(
        status.as_ref().filter(|_| status_is_current).map(|status| {
            (
                status.status.as_str(),
                status.next_retry_at_unix,
                status.reserve_state.clone(),
            )
        }),
        status_unavailable_fallback,
    )
}

#[cfg(desktop)]
fn metrics_view_is_visible(app: &AppHandle) -> bool {
    app.get_webview_window("main").is_some_and(|window| {
        window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false)
    })
}

#[cfg(not(desktop))]
fn metrics_view_is_visible(_app: &AppHandle) -> bool {
    true
}

fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::SignedOut => "signed_out",
        Phase::Authenticating => "authenticating",
        Phase::NeedsPeerBinding => "needs_peer_binding",
        Phase::AccessExpired => "access_expired",
        Phase::Ready => "ready",
        Phase::Measuring => "measuring",
        Phase::Connecting => "connecting",
        Phase::Connected => "connected",
        Phase::Stopping => "stopping",
        Phase::UpdateRequired => "update_required",
        Phase::ServerUnavailable => "server_unavailable",
        Phase::Error => "error",
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginCommandRequest {
    login: String,
    password: String,
    device_name: String,
    #[serde(rename = "platformVersion")]
    _platform_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartCommandRequest {
    device_id: String,
    #[serde(default)]
    binding_request: Option<BindPeerRequest>,
    layer: Layer,
    tic_connection_mode: TicConnectionMode,
    route_mode: RouteMode,
    egress_mode: EgressMode,
    #[serde(default = "default_true")]
    allow_alternate: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseCommandRequest {
    lease_id: String,
}

#[cfg(any(target_os = "android", test))]
fn android_start_dispatch_error(rejection_code: Option<&str>) -> CommandError {
    match rejection_code {
        Some("connection_cleanup_pending") => CommandError::new(
            "connection_cleanup_pending",
            "Завершается очистка предыдущей попытки подключения. Повторите запуск позже",
        ),
        _ => CommandError::new(
            "android_service_dispatch_unavailable",
            "Не удалось передать намерение службе подключения",
        ),
    }
}

#[cfg(any(target_os = "android", test))]
fn record_start_preflight_failure(diagnostics: &AppDiagnostics, stage: &str, error: &CommandError) {
    let event = match stage {
        "status" => "connection.start.status_failed",
        "bootstrap" => "connection.start.bootstrap_failed",
        "background_provision" => "connection.start.background_provision_failed",
        "policy" => "connection.start.policy_failed",
        "dispatch" => "connection.start.dispatch_failed",
        _ => "connection.start.preflight_failed",
    };
    diagnostics.record_named(
        event,
        None,
        None,
        Some(safe_start_preflight_code(error.code())),
    );
}

#[cfg(any(target_os = "android", test))]
fn safe_start_preflight_code(code: &str) -> &str {
    match code {
        "temporarily_unavailable"
        | "connection_intent_cancelled"
        | "auth_refresh_pending"
        | "signed_out"
        | "authentication_outcome_unknown"
        | "quick_plan_preparation_failed"
        | "runtime_channel_closed"
        | "recovery_power_deferred"
        | "android_service_status_unavailable"
        | "android_service_dispatch_unavailable"
        | "private_closed"
        | "private_timeout"
        | "private_refresh_pending"
        | "private_refresh_rejected"
        | "private_protocol"
        | "private_cancelled"
        | "private_recovery_required"
        | "private_outcome_unknown"
        | "private_access_unavailable"
        | "private_service"
        | "connection_cleanup_pending"
        | "auth_recovery_required"
        | "storage_unavailable"
        | "access_expired"
        | "update_required"
        | "device_mismatch"
        | "split_tunnel_policy_unavailable" => code,
        _ => "other",
    }
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafePeerBindingResponse {
    api_version: nelomai_contracts::ApiVersion,
    request_id: String,
    binding: Option<PeerBinding>,
}

impl From<PeerBindingResponse> for SafePeerBindingResponse {
    fn from(response: PeerBindingResponse) -> Self {
        Self {
            api_version: response.api_version,
            request_id: response.request_id,
            binding: response.binding,
        }
    }
}

fn runtime_channel_closed_error() -> CommandError {
    CommandError::new(
        "runtime_channel_closed",
        "Потеряна связь со службой подключения",
    )
}

async fn runtime_state_if_channel_open<T>(
    is_closed: impl Fn() -> bool,
    read: impl std::future::Future<Output = Result<T, CommandError>>,
) -> Result<T, CommandError> {
    let check = || {
        if is_closed() {
            Err(runtime_channel_closed_error())
        } else {
            Ok(())
        }
    };
    check()?;
    let result = read.await;
    // Closure while an earlier poll was running also retires its green reply.
    check()?;
    result
}

#[tauri::command]
pub async fn app_state(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    metrics: State<'_, Arc<ConnectionMetricsTracker>>,
) -> Result<AppStateResponse, CommandError> {
    runtime_state_if_channel_open(
        || application.runtime_channel_closed(),
        Box::pin(async {
            #[cfg(target_os = "android")]
            {
                android_app_state(
                    app,
                    application.inner().clone(),
                    diagnostics.inner().clone(),
                    metrics.inner().clone(),
                )
                .await
            }
            #[cfg(not(target_os = "android"))]
            {
                if metrics_view_is_visible(&app) {
                    metrics.mark_observed().await;
                }
                let quick_state_change = app
                    .tunnel_android()
                    .take_quick_state_change()
                    .unwrap_or_default();
                let quick_state_changed = quick_state_change.changed;
                let (state, confirmed) =
                    if quick_state_changed && quick_reconcile_is_due(now_unix()) {
                        match application.bootstrap(now_unix()).await {
                            Ok(response) => {
                                #[cfg(desktop)]
                                diagnostics.set_automatic_device(&response.device.id);
                                provision_android_background_resilient(
                                    app.clone(),
                                    application.inner().clone(),
                                    diagnostics.inner().clone(),
                                    response,
                                )
                                .await;
                                if app
                                    .tunnel_android()
                                    .acknowledge_quick_state_change(quick_state_change.revision)
                                    .is_ok()
                                {
                                    clear_quick_reconcile_retry();
                                } else {
                                    defer_quick_reconcile(now_unix());
                                }
                                application.state_with_confirmation().await
                            }
                            Err(_) => {
                                defer_quick_reconcile(now_unix());
                                (application.reconcile_external_tunnel_state().await, false)
                            }
                        }
                    } else if quick_state_changed {
                        (application.reconcile_external_tunnel_state().await, false)
                    } else {
                        application.state_with_confirmation().await
                    };
                let warning = application.split_tunnel_warning().await;
                let metrics_context = application.connection_metrics_context().await;
                let current_metrics =
                    current_connection_metrics(&metrics, metrics_context.as_ref()).await;
                let status_unavailable_fallback = android_status_unavailable_fallback();
                let (
                    intent_status,
                    next_retry_at_unix,
                    reserve_state,
                    desktop_active_slot,
                    desktop_backend,
                ) = current_connection_projection(&app, status_unavailable_fallback).await;
                let local_cleanup = application.local_stop_pending_cleanup().await;
                Ok(AppStateResponse::new(
                    state,
                    warning,
                    current_metrics,
                    intent_status,
                    next_retry_at_unix,
                    reserve_state,
                )
                .with_desktop_active_slot(desktop_active_slot)
                .with_desktop_tunnel_backend(desktop_backend)
                .with_running_confirmation(confirmed)
                .with_local_stop_pending_cleanup(local_cleanup))
            }
        }),
    )
    .await
}

#[cfg(target_os = "android")]
async fn android_app_state(
    app: AppHandle,
    application: Arc<NativeApplication>,
    diagnostics: Arc<AppDiagnostics>,
    metrics: Arc<ConnectionMetricsTracker>,
) -> Result<AppStateResponse, CommandError> {
    let observation = application.begin_foreground_observation().await;
    let ticket = ANDROID_UI_START_STOP_COORDINATOR.projection_ticket();
    let quick = app
        .tunnel_android()
        .take_quick_state_change()
        .unwrap_or_default();
    let quick_accepted = ANDROID_UI_START_STOP_COORDINATOR.observe_projected_snapshot(
        ticket,
        &ANDROID_DESIRED_ACTIVE_PROJECTION,
        quick.changed,
        quick.desired_active,
    );
    let owner = app.tunnel_android().connection_intent_status().ok();
    let (accepted, fallback) = ANDROID_UI_START_STOP_COORDINATOR.finalize_projected_status(
        ticket,
        &ANDROID_DESIRED_ACTIVE_PROJECTION,
        owner.as_ref().map(|status| status.desired_active),
    );
    let owner = owner.filter(|_| accepted);
    let enrichment_fence = owner.as_ref().map(|owner| AndroidEnrichmentFence {
        projection: AndroidProjectionTicket(ticket.projection_epoch),
        quick_revision: quick.revision,
        lease_hash: owner.probe_lease_sha256.clone(),
        generation: owner.generation,
        desired_active: owner.desired_active,
    });
    let enrichment_app = app.clone();
    let enrichment_application = application.clone();
    android_foreground_snapshot(
        async {
            let (state, confirmed) = application
                .foreground_state_with_confirmation(
                    observation,
                    owner
                        .as_ref()
                        .map(|owner| nelomai_client_core::NativeConnectionIntent {
                            generation: owner.generation,
                            desired_active: owner.desired_active,
                        }),
                    || ANDROID_UI_START_STOP_COORDINATOR.projection_observation_is_current(ticket),
                )
                .await;
            let warning = application.split_tunnel_warning().await;
            let current =
                || ANDROID_UI_START_STOP_COORDINATOR.projection_observation_is_current(ticket);
            let hash = owner
                .as_ref()
                .and_then(|owner| owner.probe_lease_sha256.as_deref());
            if state.phase == Phase::Connected
                && (owner.is_none() || (!confirmed && hash.is_some()))
            {
                metrics.suspend_probe_lease(current).await;
            } else {
                metrics
                    .confirm_probe_lease(hash.filter(|_| confirmed), current)
                    .await;
            }
            metrics.mark_observed().await;
            let context = metrics.android_context(&application).await;
            // This reads the cached metrics only; it does not probe the network.
            let current_metrics = current_connection_metrics(&metrics, context.as_ref()).await;
            let local_cleanup = owner.as_ref().is_some_and(|owner| {
                !owner.desired_active
                    && !owner.redundant_session_owned
                    && owner.lease_phase.is_none()
            }) && application.has_pending_stop_cleanup().unwrap_or(false)
                && application.local_stop_pending_cleanup().await;
            if !ANDROID_UI_START_STOP_COORDINATOR.projection_observation_is_current(ticket) {
                return Err(CommandError::new(
                    "connection_intent_cancelled",
                    "Состояние подключения изменилось",
                ));
            }
            let (intent, retry, reserve) = project_android_connection_intent_status(
                owner.as_ref().map(|owner| {
                    (
                        owner.status.as_str(),
                        owner.next_retry_at_unix,
                        owner.reserve_state.clone(),
                    )
                }),
                fallback,
            );
            let response =
                AppStateResponse::new(state, warning, current_metrics, intent, retry, reserve)
                    .with_running_confirmation(confirmed)
                    .with_local_stop_pending_cleanup(local_cleanup);
            Ok(match owner.as_ref() {
                Some(owner) => response.with_android_owner(owner),
                None => response,
            })
        },
        async move {
            // Keep the existing quick-action enrichment/acknowledgement semantics,
            // but allow only one bounded worker and never await it in state polling.
            if !quick.changed
                || !quick_accepted
                || !quick_reconcile_is_due(now_unix())
                || !ANDROID_UI_START_STOP_COORDINATOR
                    .projection_is_current(AndroidProjectionTicket(ticket.projection_epoch))
            {
                return;
            }
            let Some(fence) = enrichment_fence.as_ref() else {
                return;
            };
            defer_quick_reconcile(now_unix());
            let current = || {
                let quick = enrichment_app
                    .tunnel_android()
                    .take_quick_state_change()
                    .ok();
                let owner = enrichment_app
                    .tunnel_android()
                    .connection_intent_status()
                    .ok();
                fence.is_current(
                    &ANDROID_UI_START_STOP_COORDINATOR,
                    quick.as_ref(),
                    owner.as_ref(),
                )
            };
            let provision_app = &enrichment_app;
            let provision_application = &enrichment_application;
            let result = enrich_android_foreground_if_current(
                current,
                async {
                    enrichment_application
                        .bootstrap_for_foreground(now_unix())
                        .await
                        .map_err(CommandError::from)
                },
                |response| async move {
                    let _guard = ANDROID_BACKGROUND_PROVISION_GATE.lock().await;
                    if !current() {
                        return Ok(());
                    }
                    if !ANDROID_UI_START_STOP_COORDINATOR
                        .consume_ui_provision(fence, &response.device.id)
                    {
                        // The authenticated owner uses its existing bounded, durable IPC
                        // transaction. Do not cancel it with an extra provisioning timer
                        // or spawn retries carrying an obsolete bootstrap/epoch.
                        provision_app
                            .state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>()
                            .background(nelomai_client_container::ipc::BackgroundAction::Provision)
                            .await
                            .map_err(|error| {
                                CommandError::new(
                                    private_error_code(error),
                                    "Не удалось подготовить фоновое подключение",
                                )
                            })?;
                    }
                    prepare_android_quick_plan_guarded(
                        provision_app,
                        provision_application,
                        &response,
                        ANDROID_UI_START_STOP_COORDINATOR.start_ticket(),
                        current,
                    )
                    .await
                },
                || {
                    enrichment_app
                        .tunnel_android()
                        .acknowledge_quick_state_change(quick.revision)
                        .map_err(|_| {
                            CommandError::new(
                                "quick_state_persist_failed",
                                "Не удалось подтвердить состояние подключения",
                            )
                        })
                },
            )
            .await;
            match result {
                Ok(true) => clear_quick_reconcile_retry(),
                Ok(false) => {}
                Err(error) => diagnostics.record_named(
                    "background.provision_failed",
                    None,
                    None,
                    Some(error.code()),
                ),
            }
        },
        ANDROID_FOREGROUND_ENRICHMENT_GATE.clone(),
    )
    .await
}

#[cfg(any(target_os = "android", test))]
struct AndroidEnrichmentFence {
    projection: AndroidProjectionTicket,
    quick_revision: u64,
    lease_hash: Option<String>,
    generation: u64,
    desired_active: bool,
}

#[cfg(any(target_os = "android", test))]
impl AndroidEnrichmentFence {
    fn is_current(
        &self,
        coordinator: &AndroidUiStartStopCoordinator,
        quick: Option<&tauri_plugin_tunnel_android::QuickStateChangeResponse>,
        owner: Option<&tauri_plugin_tunnel_android::ConnectionIntentStatusResponse>,
    ) -> bool {
        coordinator.projection_is_current(self.projection)
            && quick.is_some_and(|quick| quick.revision == self.quick_revision)
            && owner.is_some_and(|owner| {
                owner.generation == self.generation
                    && owner.desired_active == self.desired_active
                    && owner.probe_lease_sha256 == self.lease_hash
            })
    }
}

#[cfg(any(target_os = "android", test))]
async fn android_foreground_snapshot<L, E>(
    local: L,
    enrichment: E,
    gate: Arc<tokio::sync::Mutex<()>>,
) -> L::Output
where
    L: std::future::Future,
    E: std::future::Future<Output = ()> + Send + 'static,
{
    let snapshot = local.await;
    if let Ok(guard) = gate.try_lock_owned() {
        // Box before the Tauri spawn wrappers copy the concrete future.
        let enrichment = Box::pin(enrichment);
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            enrichment.await;
        });
    }
    snapshot
}

#[cfg(any(target_os = "android", test))]
async fn enrich_android_foreground_if_current<T, B, P, PF, A>(
    current: impl Fn() -> bool,
    bootstrap: B,
    provision: P,
    acknowledge: A,
) -> Result<bool, CommandError>
where
    B: std::future::Future<Output = Result<T, CommandError>>,
    P: FnOnce(T) -> PF,
    PF: std::future::Future<Output = Result<(), CommandError>>,
    A: FnOnce() -> Result<(), CommandError>,
{
    if !current() {
        return Ok(false);
    }
    let response = tokio::time::timeout(STARTUP_BOOTSTRAP_TIMEOUT, bootstrap)
        .await
        .map_err(|_| {
            CommandError::new(
                "temporarily_unavailable",
                "Не удалось обновить состояние подключения",
            )
        })??;
    if !current() {
        return Ok(false);
    }
    provision(response).await?;
    if !current() {
        return Ok(false);
    }
    acknowledge()?;
    Ok(true)
}

#[cfg(target_os = "android")]
fn quick_reconcile_is_due(now_unix: i64) -> bool {
    now_unix >= ANDROID_QUICK_RECONCILE_RETRY_AFTER_UNIX.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "android"))]
fn quick_reconcile_is_due(_now_unix: i64) -> bool {
    true
}

#[cfg(target_os = "android")]
fn defer_quick_reconcile(now_unix: i64) {
    ANDROID_QUICK_RECONCILE_RETRY_AFTER_UNIX.store(
        now_unix.saturating_add(ANDROID_QUICK_RECONCILE_RETRY_SECONDS),
        Ordering::Relaxed,
    );
}

#[cfg(not(target_os = "android"))]
fn defer_quick_reconcile(_now_unix: i64) {}

#[cfg(target_os = "android")]
fn clear_quick_reconcile_retry() {
    ANDROID_QUICK_RECONCILE_RETRY_AFTER_UNIX.store(0, Ordering::Relaxed);
}

#[cfg(not(target_os = "android"))]
fn clear_quick_reconcile_retry() {}

#[tauri::command]
pub fn app_preferences(preferences: State<'_, Arc<AppPreferenceStore>>) -> AppPreferencesResponse {
    let current = preferences.get();
    AppPreferencesResponse {
        close_to_tray_supported: cfg!(desktop),
        close_to_tray: current.close_to_tray,
        dns_provider: current.dns_provider,
        personal_tic_egress_mode: current.personal_tic_egress_mode,
        dynamic_tic_egress_mode: current.dynamic_tic_egress_mode,
        use_reserve_connection: current.use_reserve_connection,
    }
}

#[tauri::command]
pub fn app_set_close_to_tray(
    preferences: State<'_, Arc<AppPreferenceStore>>,
    enabled: bool,
) -> Result<AppPreferencesResponse, CommandError> {
    let saved = preferences.set_close_to_tray(enabled).map_err(|_| {
        CommandError::new(
            "preferences_unavailable",
            "Не удалось сохранить настройки приложения",
        )
    })?;
    Ok(AppPreferencesResponse {
        close_to_tray_supported: cfg!(desktop),
        close_to_tray: saved.close_to_tray,
        dns_provider: saved.dns_provider,
        personal_tic_egress_mode: saved.personal_tic_egress_mode,
        dynamic_tic_egress_mode: saved.dynamic_tic_egress_mode,
        use_reserve_connection: saved.use_reserve_connection,
    })
}

#[tauri::command]
pub fn app_set_dns_provider(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    preferences: State<'_, Arc<AppPreferenceStore>>,
    provider: DnsProvider,
) -> Result<AppPreferencesResponse, CommandError> {
    let saved = preferences.set_dns_provider(provider).map_err(|_| {
        CommandError::new(
            "preferences_unavailable",
            "Не удалось сохранить настройки приложения",
        )
    })?;
    let dns_servers = saved.dns_provider.servers();
    application.set_dns_servers(dns_servers.clone());
    let _ = app
        .tunnel_android()
        .update_quick_dns(tauri_plugin_tunnel_android::DnsServersRequest {
            dns_servers: dns_servers.iter().map(ToString::to_string).collect(),
        });
    Ok(AppPreferencesResponse {
        close_to_tray_supported: cfg!(desktop),
        close_to_tray: saved.close_to_tray,
        dns_provider: saved.dns_provider,
        personal_tic_egress_mode: saved.personal_tic_egress_mode,
        dynamic_tic_egress_mode: saved.dynamic_tic_egress_mode,
        use_reserve_connection: saved.use_reserve_connection,
    })
}

#[tauri::command]
pub fn app_set_tic_egress_mode(
    preferences: State<'_, Arc<AppPreferenceStore>>,
    connection_mode: TicConnectionMode,
    egress_mode: EgressMode,
) -> Result<AppPreferencesResponse, CommandError> {
    let saved = preferences
        .set_tic_egress_mode(connection_mode, egress_mode)
        .map_err(|_| {
            CommandError::new(
                "preferences_unavailable",
                "Не удалось сохранить настройки приложения",
            )
        })?;
    Ok(AppPreferencesResponse {
        close_to_tray_supported: cfg!(desktop),
        close_to_tray: saved.close_to_tray,
        dns_provider: saved.dns_provider,
        personal_tic_egress_mode: saved.personal_tic_egress_mode,
        dynamic_tic_egress_mode: saved.dynamic_tic_egress_mode,
        use_reserve_connection: saved.use_reserve_connection,
    })
}

#[tauri::command]
pub async fn app_android_lan_mode(
    app: AppHandle,
    automatic: Option<bool>,
) -> Result<bool, CommandError> {
    #[cfg(target_os = "android")]
    {
        app.tunnel_android()
            .android_lan_mode(automatic)
            .await
            .map_err(|_| {
                CommandError::new(
                    "android_lan_mode_unavailable",
                    "Не удалось изменить настройку локальной сети",
                )
            })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, automatic);
        Err(CommandError::new(
            "android_lan_mode_unavailable",
            "Настройка локальной сети доступна на Android 13 и новее",
        ))
    }
}

#[tauri::command]
pub async fn app_set_use_reserve_connection(
    app: AppHandle,
    preferences: State<'_, Arc<AppPreferenceStore>>,
    enabled: bool,
) -> Result<AppPreferencesResponse, CommandError> {
    let saved = preferences
        .set_use_reserve_connection(enabled)
        .map_err(|_| {
            CommandError::new(
                "preferences_unavailable",
                "Не удалось сохранить настройки приложения",
            )
        })?;
    #[cfg(target_os = "android")]
    {
        app.tunnel_android()
            .set_reserve_preference(enabled)
            .await
            .map_err(|_| {
                CommandError::new(
                    "reserve_preference_sync_failed",
                    "Настройка сохранена, но применить её к фоновому подключению пока не удалось",
                )
            })?;
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(AppPreferencesResponse {
        close_to_tray_supported: cfg!(desktop),
        close_to_tray: saved.close_to_tray,
        dns_provider: saved.dns_provider,
        personal_tic_egress_mode: saved.personal_tic_egress_mode,
        dynamic_tic_egress_mode: saved.dynamic_tic_egress_mode,
        use_reserve_connection: saved.use_reserve_connection,
    })
}

pub(crate) async fn quick_toggle(
    app: &AppHandle,
    application: &NativeApplication,
    skip_probe_refresh: bool,
    #[cfg(not(target_os = "android"))] requested_disconnect: bool,
) -> Result<AppStateResponse, CommandError> {
    #[cfg(target_os = "android")]
    {
        let _ = skip_probe_refresh;
        let (projection_ticket, service_toggle) = ANDROID_UI_START_STOP_COORDINATOR
            .dispatch_projected_toggle(&ANDROID_DESIRED_ACTIVE_PROJECTION, || {
                app.tunnel_android()
                    .toggle_connection_intent()
                    .map_err(|_| {
                        CommandError::new(
                            "android_service_dispatch_unavailable",
                            "Не удалось передать команду службе подключения",
                        )
                    })
            });
        let status = route_android_quick_toggle(
            || async move { service_toggle },
            || async {
                application
                    .bootstrap(now_unix())
                    .await
                    .map(|_| ())
                    .map_err(CommandError::from)
            },
            || async {
                application
                    .start_saved_stray_offline(now_unix())
                    .await
                    .map(|_| ())
                    .map_err(CommandError::from)
            },
        )
        .await;
        let status = match status {
            Ok(status) => status,
            Err(error) => {
                ANDROID_UI_START_STOP_COORDINATOR.finish_projected_action(projection_ticket);
                return Err(error);
            }
        };
        ANDROID_UI_START_STOP_COORDINATOR.commit_projected_action(
            projection_ticket,
            &ANDROID_DESIRED_ACTIVE_PROJECTION,
            status.desired_active,
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let state = application.state().await;
        let (intent_status, _, _) =
            current_connection_intent(app, nelomai_client_core::ConnectionIntentStatus::Recovering)
                .await;
        // A delayed tray action must never reverse the user's request.
        let has_intent = intent_status != nelomai_client_core::ConnectionIntentStatus::None;
        if requested_disconnect {
            if has_intent || state.phase == Phase::Connected {
                stop_connection_for_user(app, application).await?;
            }
        } else if !has_intent {
            match state.phase {
                Phase::Connected => {}
                Phase::Ready | Phase::Error | Phase::ServerUnavailable => {
                    #[cfg(not(target_os = "android"))]
                    app.state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
                        .start_or_resume_quick_toggle(skip_probe_refresh, now_unix())
                        .await?;
                    #[cfg(target_os = "android")]
                    let connection: Option<Connection> = {
                        let _ = skip_probe_refresh;
                        let tunnel_options = application
                            .connection_intent_tunnel_options(
                                options.layer,
                                options.route_mode,
                                now_unix(),
                            )
                            .await
                            .map(tauri_plugin_tunnel_android::connection_intent_tunnel_options)
                            .map_err(CommandError::from)?;
                        app.tunnel_android()
                        .begin_connection_intent(
                            tauri_plugin_tunnel_android::BeginConnectionIntentRequest {
                                api_version: tauri_plugin_tunnel_android::TUNNEL_API_VERSION,
                                template:
                                    tauri_plugin_tunnel_android::ConnectionIntentTemplateRequest {
                                        device_id: bootstrap.device.id.clone(),
                                        account_scope: bootstrap.device.id.clone(),
                                        layer: match options.layer {
                                            Layer::Tic => "tic",
                                            Layer::Stray => "stray",
                                        }
                                        .to_string(),
                                        tic_connection_mode: match options.tic_connection_mode {
                                            TicConnectionMode::Personal => "personal",
                                            TicConnectionMode::Dynamic => "dynamic",
                                        }
                                        .to_string(),
                                        route_mode: match options.route_mode {
                                            RouteMode::Standalone => "standalone",
                                            RouteMode::ViaTak => "via_tak",
                                        }
                                        .to_string(),
                                        egress_mode: match options.egress_mode {
                                            EgressMode::Ipv4 => "ipv4",
                                            EgressMode::PreferIpv6 => "prefer_ipv6",
                                        }
                                        .to_string(),
                                        allow_alternate: options.allow_alternate,
                                        sync_binding_preferences: false,
                                        options: tunnel_options,
                                    },
                            },
                        )
                        .map_err(|_| {
                            CommandError::new(
                                "android_service_dispatch_unavailable",
                                "Не удалось передать намерение службе подключения",
                            )
                        })?;
                        None
                    };
                    #[cfg(not(desktop))]
                    let _ = connection;
                }
                Phase::Connecting | Phase::Stopping | Phase::Measuring | Phase::Authenticating => {
                    return Err(CommandError::new(
                        "connection_busy",
                        "Дождитесь завершения текущего действия",
                    ));
                }
                Phase::SignedOut => {
                    return Err(CommandError::new(
                        "signed_out",
                        "Нужно снова войти в приложение",
                    ));
                }
                Phase::NeedsPeerBinding => {
                    return Err(CommandError::new(
                        "peer_binding_required",
                        "Сначала выберите пир в приложении",
                    ));
                }
                Phase::AccessExpired => {
                    return Err(CommandError::new(
                        "access_expired",
                        "Срок доступа уже истёк",
                    ));
                }
                Phase::UpdateRequired => {
                    return Err(CommandError::new(
                        "update_required",
                        "Для продолжения необходимо обновить приложение",
                    ));
                }
            }
        }
    }
    let (state, confirmed) = application.state_with_confirmation().await;
    let warning = application.split_tunnel_warning().await;
    let metrics = app.state::<Arc<ConnectionMetricsTracker>>();
    let metrics_context = application.connection_metrics_context().await;
    let current_metrics = current_connection_metrics(&metrics, metrics_context.as_ref()).await;
    let (intent_status, next_retry_at_unix, reserve_state, desktop_active_slot, desktop_backend) =
        current_connection_projection(app, nelomai_client_core::ConnectionIntentStatus::Recovering)
            .await;
    #[cfg(not(target_os = "android"))]
    let local_cleanup = application.local_stop_pending_cleanup().await;
    #[cfg(target_os = "android")]
    let local_cleanup = app
        .tunnel_android()
        .connection_intent_status()
        .is_ok_and(|status| status.local_stop_pending_cleanup);
    Ok(AppStateResponse::new(
        state,
        warning,
        current_metrics,
        intent_status,
        next_retry_at_unix,
        reserve_state,
    )
    .with_desktop_active_slot(desktop_active_slot)
    .with_desktop_tunnel_backend(desktop_backend)
    .with_running_confirmation(confirmed)
    .with_local_stop_pending_cleanup(local_cleanup))
}

#[tauri::command]
pub async fn app_login(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    split_tunnel_scheduler: State<'_, Arc<SplitTunnelScheduler>>,
    push_registration_scheduler: State<'_, Arc<PushRegistrationScheduler>>,
    updater: State<'_, Arc<NativeUpdater>>,
    request: LoginCommandRequest,
) -> Result<Bootstrap, CommandError> {
    let response = route_runtime_login(
        || application.runtime_channel_closed(),
        Box::pin(async {
            application
                .login(
                    LoginParameters {
                        login: request.login,
                        password: request.password,
                        device_name: request.device_name,
                    },
                    now_unix(),
                )
                .await
                .inspect_err(|error| record_sign_in_failure(error, &diagnostics))
        }),
        async {
            #[cfg(any(target_os = "android", desktop))]
            {
                let owner =
                    app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>();
                let ready = app
                    .state::<Arc<crate::runtime_startup::RuntimeStartup>>()
                    .ensure_ready(Box::pin(crate::runtime_startup::request_ready(
                        &owner,
                        &diagnostics,
                    )))
                    .await;
                #[cfg(target_os = "android")]
                observe_private_auth_result(
                    ready,
                    &diagnostics,
                    SupportAuthStage::SignInRuntimeReady,
                )?;
                #[cfg(not(target_os = "android"))]
                ready?;
            }
            Ok(())
        },
    )
    .await?;
    #[cfg(desktop)]
    diagnostics.set_automatic_device(&response.device.id);
    #[cfg(not(target_os = "android"))]
    let _ = app.tunnel_android().clear_background();
    #[cfg(target_os = "android")]
    let (quick_clear_ticket, (ticket, quick_plan_result)) = ANDROID_UI_START_STOP_COORDINATOR
        .dispatch_projected_clear(|| {
            (
                ANDROID_UI_START_STOP_COORDINATOR.start_ticket(),
                app.tunnel_android().clear_quick_plan(),
            )
        });
    #[cfg(not(target_os = "android"))]
    let quick_plan_result = app.tunnel_android().clear_quick_plan();
    #[cfg(target_os = "android")]
    if quick_plan_result.is_ok() {
        ANDROID_UI_START_STOP_COORDINATOR.commit_projected_action(
            quick_clear_ticket,
            &ANDROID_DESIRED_ACTIVE_PROJECTION,
            false,
        );
    } else {
        ANDROID_UI_START_STOP_COORDINATOR.finish_projected_action(quick_clear_ticket);
    }
    #[cfg(not(target_os = "android"))]
    let _ = quick_plan_result;
    Box::pin(provision_android_background_resilient(
        app.clone(),
        application.inner().clone(),
        diagnostics.inner().clone(),
        response.clone(),
        #[cfg(target_os = "android")]
        ticket,
    ))
    .await;
    Box::pin(schedule_startup_split_tunnel_refresh(
        app.clone(),
        application.inner().clone(),
        diagnostics.inner().clone(),
        split_tunnel_scheduler.inner().clone(),
        response.clone(),
        #[cfg(target_os = "android")]
        ticket,
    ))
    .await;
    observe_and_schedule_update(
        application.inner().clone(),
        updater.inner().clone(),
        &response,
    );
    schedule_push_registration(
        app,
        application.inner().clone(),
        push_registration_scheduler.inner().clone(),
    );
    if application.runtime_channel_closed() {
        return Err(runtime_channel_closed_error());
    }
    Ok(response)
}

async fn route_runtime_login<T>(
    is_closed: impl Fn() -> bool,
    login: impl std::future::Future<Output = Result<T, ApplicationError>>,
    ready: impl std::future::Future<Output = Result<(), nelomai_client_container::ipc::PrivateError>>,
) -> Result<T, CommandError> {
    runtime_state_if_channel_open(is_closed, async {
        let response = login.await.map_err(CommandError::from)?;
        ready
            .await
            .map_err(|_| CommandError::from_core(CoreError::AuthRecoveryRequired))?;
        Ok(response)
    })
    .await
}

#[tauri::command]
pub async fn app_bootstrap(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    split_tunnel_scheduler: State<'_, Arc<SplitTunnelScheduler>>,
    push_registration_scheduler: State<'_, Arc<PushRegistrationScheduler>>,
    updater: State<'_, Arc<NativeUpdater>>,
) -> Result<Bootstrap, CommandError> {
    diagnostics.record_named("startup.bootstrap.begin", None, None, None);
    let bootstrap_started = Instant::now();
    let read = async {
        tokio::time::timeout(
            STARTUP_BOOTSTRAP_TIMEOUT,
            Box::pin(bootstrap_application_for_startup(
                &app,
                application.inner(),
                diagnostics.inner(),
                now_unix(),
            )),
        )
        .await
        .unwrap_or_else(|_| {
            Err(CommandError::new(
                "startup_timeout",
                "Не удалось завершить запуск вовремя. Проверьте сеть и повторите попытку",
            ))
        })
    };
    #[cfg(target_os = "android")]
    let (ticket, result) = ANDROID_UI_START_STOP_COORDINATOR
        .bootstrap_with_ticket(runtime_state_if_channel_open(
            || application.runtime_channel_closed(),
            read,
        ))
        .await;
    #[cfg(not(target_os = "android"))]
    let result = read.await;
    let response = result.inspect_err(|error| {
        diagnostics.record_timed_named(
            "startup.bootstrap.failed",
            None,
            None,
            Some(error.code()),
            bootstrap_started.elapsed(),
        );
    })?;
    diagnostics.record_timed_named(
        "startup.bootstrap.ready",
        None,
        Some(&response.request_id),
        None,
        bootstrap_started.elapsed(),
    );
    #[cfg(desktop)]
    diagnostics.set_automatic_device(&response.device.id);
    Box::pin(schedule_startup_split_tunnel_refresh(
        app.clone(),
        application.inner().clone(),
        diagnostics.inner().clone(),
        split_tunnel_scheduler.inner().clone(),
        response.clone(),
        #[cfg(target_os = "android")]
        ticket,
    ))
    .await;
    tauri::async_runtime::spawn(provision_android_background_resilient(
        app.clone(),
        application.inner().clone(),
        diagnostics.inner().clone(),
        response.clone(),
        #[cfg(target_os = "android")]
        ticket,
    ));
    observe_and_schedule_update(
        application.inner().clone(),
        updater.inner().clone(),
        &response,
    );
    schedule_push_registration(
        app,
        application.inner().clone(),
        push_registration_scheduler.inner().clone(),
    );
    Ok(response)
}

#[tauri::command]
pub fn app_record_startup_stage(diagnostics: State<'_, Arc<AppDiagnostics>>, stage: StartupStage) {
    if matches!(&stage, StartupStage::FrontendFirstFrame) {
        diagnostics.mark_frontend_ready();
    }
    diagnostics.record_named(stage.event_name(), None, None, None);
}

#[tauri::command]
pub async fn app_release_history() -> Result<nelomai_client_api::ReleaseHistory, CommandError> {
    let unavailable = |_| {
        CommandError::new(
            "release_history_unavailable",
            "Не удалось обновить историю версий",
        )
    };
    nelomai_client_api::ClientApi::new(crate::PANEL_BASE)
        .map_err(unavailable)?
        .release_history(current_platform())
        .await
        .map_err(unavailable)
}

async fn provision_android_background(
    app: &AppHandle,
    application: &NativeApplication,
    bootstrap: &Bootstrap,
    for_start: bool,
    #[cfg(target_os = "android")] ticket: AndroidUiStartTicket,
) -> Result<(), CommandError> {
    #[cfg(target_os = "android")]
    {
        use nelomai_client_container::ipc::BackgroundAction;
        // Only identify the request. Common validates and consumes its own
        // evidence, or obtains a new authenticated bootstrap on any mismatch.
        let action = if for_start {
            BackgroundAction::provision_start(&bootstrap.request_id)
        } else {
            BackgroundAction::Provision
        };
        ANDROID_UI_START_STOP_COORDINATOR
            .run_start_side_effect(ticket, async {
                observe_private_auth_result(
                    app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>()
                        .background(action)
                        .await,
                    &app.state::<Arc<AppDiagnostics>>(),
                    SupportAuthStage::Provision,
                )
                .map_err(|error| {
                    CommandError::new(
                        private_error_code(error),
                        "Не удалось подготовить фоновое подключение",
                    )
                })
            })
            .await?;
        ANDROID_UI_START_STOP_COORDINATOR.ensure_current(ticket)?;
        prepare_android_quick_plan(app, application, bootstrap, ticket).await?;
    }
    #[cfg(not(target_os = "android"))]
    let _ = (app, application, bootstrap, for_start);
    Ok(())
}

#[cfg(target_os = "android")]
async fn prepare_android_quick_plan(
    app: &AppHandle,
    application: &NativeApplication,
    bootstrap: &Bootstrap,
    ticket: AndroidUiStartTicket,
) -> Result<(), CommandError> {
    prepare_android_quick_plan_guarded(app, application, bootstrap, ticket, || {
        ANDROID_UI_START_STOP_COORDINATOR
            .ensure_current(ticket)
            .is_ok()
    })
    .await
}

#[cfg(target_os = "android")]
async fn prepare_android_quick_plan_guarded(
    app: &AppHandle,
    application: &NativeApplication,
    bootstrap: &Bootstrap,
    ticket: AndroidUiStartTicket,
    current: impl Fn() -> bool,
) -> Result<(), CommandError> {
    if !current() {
        return Ok(());
    }
    if bootstrap.access.can_connect && !bootstrap.update.required {
        if let Some(binding) = &bootstrap.binding {
            let preferences = app.state::<Arc<AppPreferenceStore>>().get();
            let options = application
                .connection_intent_tunnel_options(
                    bootstrap.defaults.layer,
                    bootstrap.defaults.route_mode,
                    now_unix(),
                )
                .await
                .map_err(CommandError::from)?;
            if !current() {
                return Ok(());
            }
            let request = quick_plan_preparation(
                bootstrap,
                preferences,
                binding.egress_mode,
                tauri_plugin_tunnel_android::connection_intent_tunnel_options(options),
                now_unix(),
            );
            ANDROID_UI_START_STOP_COORDINATOR
                .publish_quick_plan(ticket, async {
                    app.tunnel_android()
                        .prepare_quick_plan(request)
                        .await
                        .map_err(|_| {
                            CommandError::new(
                                "quick_plan_preparation_failed",
                                "Не удалось подготовить запуск из плитки",
                            )
                        })
                })
                .await?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "android", test))]
fn retry_background_provision(code: &str) -> bool {
    matches!(
        code,
        "private_timeout"
            | "private_refresh_pending"
            | "private_service"
            // The local tile plan also reads split settings and probes the VPN service.
            | "storage_unavailable"
            | "tunnel_failed"
            | "tunnel_service_unavailable"
            | "quick_plan_preparation_failed"
    )
}

async fn provision_android_background_resilient(
    app: AppHandle,
    application: Arc<NativeApplication>,
    diagnostics: Arc<AppDiagnostics>,
    bootstrap: Bootstrap,
    #[cfg(target_os = "android")] ticket: AndroidUiStartTicket,
) {
    let Err(error) = provision_android_background_serialized(
        &app,
        &application,
        &bootstrap,
        #[cfg(target_os = "android")]
        ticket,
    )
    .await
    else {
        return;
    };
    diagnostics.record_named(
        "background.provision_failed",
        None,
        None,
        Some(error.code()),
    );

    #[cfg(target_os = "android")]
    if !retry_background_provision(error.code()) {
        return;
    }
    #[cfg(target_os = "android")]
    tauri::async_runtime::spawn(async move {
        for delay_seconds in [5, 30, 120] {
            tokio::time::sleep(std::time::Duration::from_secs(delay_seconds)).await;
            match provision_android_background_serialized(
                &app,
                &application,
                &bootstrap,
                #[cfg(target_os = "android")]
                ticket,
            )
            .await
            {
                Ok(()) => {
                    diagnostics.record_named("background.provision_recovered", None, None, None);
                    return;
                }
                Err(error) => {
                    if !retry_background_provision(error.code()) {
                        return;
                    }
                    diagnostics.record_named(
                        "background.provision_retry_failed",
                        None,
                        None,
                        Some(error.code()),
                    );
                }
            }
        }
    });

    #[cfg(not(target_os = "android"))]
    let _ = (app, application, bootstrap);
}

async fn provision_android_background_serialized(
    app: &AppHandle,
    application: &NativeApplication,
    bootstrap: &Bootstrap,
    #[cfg(target_os = "android")] ticket: AndroidUiStartTicket,
) -> Result<(), CommandError> {
    #[cfg(target_os = "android")]
    let _guard = ANDROID_BACKGROUND_PROVISION_GATE.lock().await;
    #[cfg(target_os = "android")]
    ANDROID_UI_START_STOP_COORDINATOR.ensure_current(ticket)?;
    provision_android_background(
        app,
        application,
        bootstrap,
        false,
        #[cfg(target_os = "android")]
        ticket,
    )
    .await
}

#[cfg(any(target_os = "android", test))]
fn quick_plan_preparation(
    bootstrap: &Bootstrap,
    preferences: crate::preferences::AppPreferences,
    personal_egress: EgressMode,
    options: tauri_plugin_tunnel_android::TunnelOptions,
    now: i64,
) -> tauri_plugin_tunnel_android::PrepareQuickPlanRequest {
    use tauri_plugin_tunnel_android::{PrepareQuickPlanRequest, QuickConnectionRequest};
    let defaults = &bootstrap.defaults;
    let egress = crate::preferences::connection_egress_mode(
        defaults.layer,
        defaults.route_mode,
        defaults.tic_connection_mode,
        preferences,
        personal_egress,
    );
    PrepareQuickPlanRequest {
        api_version: tauri_plugin_tunnel_android::TUNNEL_API_VERSION,
        device_id: bootstrap.device.id.clone(),
        connection: QuickConnectionRequest {
            lease_id: String::new(),
            layer: match defaults.layer {
                Layer::Tic => "tic",
                Layer::Stray => "stray",
            }
            .into(),
            tic_connection_mode: match defaults.tic_connection_mode {
                TicConnectionMode::Personal => "personal",
                TicConnectionMode::Dynamic => "dynamic",
            }
            .into(),
            route_mode: match defaults.route_mode {
                RouteMode::Standalone => "standalone",
                RouteMode::ViaTak => "via_tak",
            }
            .into(),
            egress_mode: match egress {
                EgressMode::Ipv4 => "ipv4",
                EgressMode::PreferIpv6 => "prefer_ipv6",
            }
            .into(),
            allow_alternate: true,
        },
        options,
        reserve_enabled: (nelomai_contracts::allows_new_connection_intent_operation(
            bootstrap.capabilities.as_ref(),
            now,
        ) && (defaults.layer == Layer::Stray
            || defaults.tic_connection_mode == TicConnectionMode::Dynamic))
            .then_some(preferences.use_reserve_connection),
    }
}

#[tauri::command]
pub async fn app_peer_options(
    application: State<'_, Arc<NativeApplication>>,
) -> Result<PeerOptions, CommandError> {
    application.peer_options().await.map_err(Into::into)
}

#[tauri::command]
pub async fn app_bind_peer(
    application: State<'_, Arc<NativeApplication>>,
    request: BindPeerRequest,
    split_tunnel_scheduler: State<'_, Arc<SplitTunnelScheduler>>,
) -> Result<SafePeerBindingResponse, CommandError> {
    let first_binding = request.expected_binding_id.is_none();
    let response = Box::pin(application.bind_peer(request)).await?;
    if cfg!(windows) && first_binding && response.binding.is_some() {
        // Login may have cached the unbound policy. Peer-specific bypasses
        // change without a settings revision. Do not refresh on preference CAS.
        split_tunnel_scheduler.wait_for_startup_sync().await;
        // The binding already committed. Keep the usual offline policy and
        // sync warnings instead of reporting a failed bind to the user.
        let _ = split_tunnel_scheduler.synchronize(&application, true).await;
    }
    Ok(response.into())
}

#[tauri::command]
pub async fn app_unbind_peer(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
) -> Result<SafePeerBindingResponse, CommandError> {
    #[cfg(target_os = "android")]
    let response = application
        .unbind_peer_with_cleanup(|| {
            let coordinator = &ANDROID_UI_START_STOP_COORDINATOR;
            let (ticket, result) =
                coordinator.dispatch_projected_clear(|| app.tunnel_android().clear_quick_plan());
            if result.is_ok() {
                coordinator.commit_projected_action(
                    ticket,
                    &ANDROID_DESIRED_ACTIVE_PROJECTION,
                    false,
                );
            } else {
                coordinator.finish_projected_action(ticket);
                app.state::<Arc<AppDiagnostics>>().record_named(
                    "background.unbind_quick_plan_clear_failed",
                    None,
                    None,
                    None,
                );
            }
        })
        .await
        .map_err(CommandError::from)?;
    #[cfg(not(target_os = "android"))]
    let response = {
        let response = application
            .unbind_peer()
            .await
            .map_err(CommandError::from)?;
        cancel_desktop_connection_intent(&app).await;
        let _ = app.tunnel_android().clear_quick_plan();
        response
    };
    Ok(response.into())
}

#[tauri::command]
pub async fn app_refresh_probes(
    application: State<'_, Arc<NativeApplication>>,
    layer: Layer,
    egress_mode: EgressMode,
) -> Result<ProbeResults, CommandError> {
    Box::pin(application.refresh_probes(layer, egress_mode, now_unix()))
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_prepare_tunnel(
    app: AppHandle,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    device_id: String,
) -> Result<(), CommandError> {
    match crate::platform::prepare_tunnel(app.clone()).await {
        Ok(()) => {
            diagnostics.record_named("tunnel.prepare_succeeded", None, None, None);
            Ok(())
        }
        Err(error) => {
            let command_error = CommandError::from_tunnel(error);
            diagnostics.record_named(
                "tunnel.prepare_failed",
                None,
                None,
                Some(&command_error.code),
            );
            schedule_start_failure_diagnostics(
                app,
                diagnostics.inner().clone(),
                tauri_plugin_tunnel_android::StartFailureDiagnosticsRequest {
                    device_id,
                    error_code: command_error.code().to_string(),
                },
            );
            Err(command_error)
        }
    }
}

#[tauri::command]
pub async fn app_windows_defender_status(
    diagnostics: State<'_, Arc<AppDiagnostics>>,
) -> Result<WindowsDefenderStatusResponse, CommandError> {
    #[cfg(windows)]
    {
        let status = crate::platform::defender_status(true)
            .await
            .map_err(CommandError::from_tunnel)?;
        record_defender_status(&diagnostics, "windows.defender.checked", &status);
        Ok(defender_status_response(status))
    }
    #[cfg(not(windows))]
    {
        let _ = diagnostics;
        Ok(WindowsDefenderStatusResponse {
            supported: false,
            state: "not_applicable".to_string(),
            dll_present: false,
            dll_path: None,
            detail_code: None,
            antivirus_products: Vec::new(),
            antivirus_detail_code: None,
        })
    }
}

#[tauri::command]
pub async fn app_windows_defender_repair(
    diagnostics: State<'_, Arc<AppDiagnostics>>,
) -> Result<WindowsDefenderStatusResponse, CommandError> {
    #[cfg(windows)]
    {
        let status = match crate::platform::repair_defender_exclusion().await {
            Ok(status) => status,
            Err(error) => {
                let error = CommandError::from_tunnel(error);
                diagnostics.record_named(
                    "windows.defender.repair_failed",
                    None,
                    None,
                    Some(error.code()),
                );
                return Err(error);
            }
        };
        record_defender_status(&diagnostics, "windows.defender.repaired", &status);
        Ok(defender_status_response(status))
    }
    #[cfg(not(windows))]
    {
        let _ = diagnostics;
        Err(CommandError::new(
            "defender_exclusion_unsupported",
            "Microsoft Defender доступен только в Windows",
        ))
    }
}

#[cfg(windows)]
fn defender_status_response(
    status: nelomai_windows_service::DefenderStatus,
) -> WindowsDefenderStatusResponse {
    WindowsDefenderStatusResponse {
        supported: true,
        state: defender_state_name(status.state).to_string(),
        dll_present: status.dll_present,
        dll_path: std::env::current_exe().ok().map(|path| {
            path.with_file_name("amneziawg-tunnel.dll")
                .display()
                .to_string()
        }),
        detail_code: status.detail_code,
        antivirus_products: status
            .antivirus_products
            .into_iter()
            .map(|product| WindowsAntivirusProductResponse {
                name: product.name,
                state: antivirus_product_state_name(product.state).to_string(),
                signatures_up_to_date: product.signatures_up_to_date,
                is_default: product.is_default,
                is_microsoft_defender: product.is_microsoft_defender,
            })
            .collect(),
        antivirus_detail_code: status.antivirus_detail_code,
    }
}

#[cfg(windows)]
fn record_defender_status(
    diagnostics: &AppDiagnostics,
    event: &str,
    status: &nelomai_windows_service::DefenderStatus,
) {
    let active_third_party = status
        .antivirus_products
        .iter()
        .filter(|product| {
            product.state == nelomai_windows_service::AntivirusProductState::On
                && !product.is_microsoft_defender
        })
        .count();
    let code = format!(
        "{}_dll_{}_{}_antivirus_{}_active_third_party_{}_{}",
        defender_state_name(status.state),
        if status.dll_present {
            "present"
        } else {
            "missing"
        },
        status.detail_code.as_deref().unwrap_or("ok"),
        status.antivirus_products.len(),
        active_third_party,
        status.antivirus_detail_code.as_deref().unwrap_or("ok")
    );
    diagnostics.record_named(event, None, None, Some(&code));
}

#[cfg(windows)]
fn antivirus_product_state_name(
    state: nelomai_windows_service::AntivirusProductState,
) -> &'static str {
    use nelomai_windows_service::AntivirusProductState;
    match state {
        AntivirusProductState::On => "on",
        AntivirusProductState::Off => "off",
        AntivirusProductState::Snoozed => "snoozed",
        AntivirusProductState::Expired => "expired",
        AntivirusProductState::Unknown => "unknown",
    }
}

#[cfg(windows)]
fn defender_state_name(state: nelomai_windows_service::DefenderExclusionState) -> &'static str {
    use nelomai_windows_service::DefenderExclusionState;
    match state {
        DefenderExclusionState::Excluded => "excluded",
        DefenderExclusionState::Missing => "missing",
        DefenderExclusionState::Inactive => "inactive",
        DefenderExclusionState::Unavailable => "unavailable",
    }
}

#[cfg(windows)]
pub(crate) async fn ensure_defender_ready_for_awg(
    diagnostics: &AppDiagnostics,
) -> Result<(), ApplicationError> {
    let defender = crate::platform::defender_status(false)
        .await
        .map_err(CoreError::from)?;
    record_defender_status(diagnostics, "windows.defender.before_awg_start", &defender);
    if !defender.dll_present {
        return Err(CoreError::Tunnel("amneziawg_component_missing".to_string()).into());
    }
    if defender.state == nelomai_windows_service::DefenderExclusionState::Missing {
        return Err(CoreError::Tunnel("defender_exclusion_missing".to_string()).into());
    }
    Ok(())
}

#[tauri::command]
pub async fn app_start(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    preferences: State<'_, Arc<AppPreferenceStore>>,
    request: StartCommandRequest,
) -> Result<StartCommandResponse, CommandError> {
    let device_id = request.device_id;
    let failure_device_id = device_id.clone();
    let binding_request = request.binding_request;
    #[cfg(target_os = "android")]
    let reserve_enabled = preferences.get().use_reserve_connection;
    #[cfg(not(target_os = "android"))]
    let _ = preferences;
    #[cfg(target_os = "android")]
    let android_start_ticket = ANDROID_UI_START_STOP_COORDINATOR.start_ticket();
    #[cfg(not(target_os = "android"))]
    let _ = &application;
    let start_result: Result<StartCommandResponse, CommandError> = Box::pin(async {
        let options = ConnectOptions {
            layer: request.layer,
            tic_connection_mode: request.tic_connection_mode,
            route_mode: request.route_mode,
            egress_mode: request.egress_mode,
            probes: Vec::new(),
            allow_alternate: request.allow_alternate,
        };
        #[cfg(not(target_os = "android"))]
        {
            use tauri::Manager;

            let now = now_unix();
            let runtime = app
                .state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
                .inner()
                .clone();
            runtime
                .start_or_resume_with_initial_preflight(
                    options,
                    device_id.clone(),
                    binding_request,
                    now,
                )
                .await
        }
        #[cfg(target_os = "android")]
        {
            let service_app = app.clone();
            let rust_application = application.inner().clone();
            let start_diagnostics = diagnostics.inner().clone();
            let response = ANDROID_UI_START_STOP_COORDINATOR
                .run_start(android_start_ticket, || async move {
                    let now = now_unix();
                    let projection_ticket = ANDROID_UI_START_STOP_COORDINATOR.projection_ticket();
                    let status_started = Instant::now();
                    let current_intent = service_app
                        .tunnel_android()
                        .connection_intent_status()
                        .map_err(|_| {
                            let error = CommandError::new(
                                "android_service_status_unavailable",
                                "Не удалось проверить состояние службы подключения",
                            );
                            record_start_preflight_failure(&start_diagnostics, "status", &error);
                            error
                        })?;
                    start_diagnostics.record_timed_named(
                        "connection.start_owner_status",
                        None,
                        None,
                        None,
                        status_started.elapsed(),
                    );
                    ANDROID_UI_START_STOP_COORDINATOR.observe_projected_status(
                        projection_ticket,
                        &ANDROID_DESIRED_ACTIVE_PROJECTION,
                        current_intent.desired_active,
                    );
                    ANDROID_UI_START_STOP_COORDINATOR.ensure_current(android_start_ticket)?;
                    let start_attempt = if current_intent.lease_phase.is_none() {
                        Some(
                            ANDROID_UI_START_STOP_COORDINATOR
                                .run_start_side_effect(android_start_ticket, async {
                                    Ok(AndroidStartAttempt::new(rust_application.clone()))
                                })
                                .await?,
                        )
                    } else {
                        None
                    };
                    let start_epoch = start_attempt.as_ref().map(|attempt| attempt.epoch);
                    let current_bootstrap = if let Some(epoch) = start_epoch {
                        let bootstrap = android_start_bootstrap(
                            || rust_application.bootstrap_for_android_start(now_unix(), epoch),
                            || {
                                ANDROID_UI_START_STOP_COORDINATOR
                                    .ensure_current(android_start_ticket)
                                    .map_err(|_| {
                                        ApplicationError::Core(CoreError::StartCancelled)
                                    })?;
                                rust_application.check_start_cancellation(epoch)
                            },
                            async {
                                use nelomai_client_container::ipc::{
                                    BackgroundAction, PrivateRuntimeAuthClient,
                                };
                                let owner = service_app.state::<Arc<PrivateRuntimeAuthClient>>();
                                let result = owner.background(BackgroundAction::Recover).await;
                                start_diagnostics.record_named(
                                    "connection.start_auth_recovery",
                                    None,
                                    None,
                                    result.as_ref().err().copied().map(private_error_code),
                                );
                                result.map(|_| ())
                            },
                        )
                        .await
                        .map_err(|error| {
                            record_start_preflight_failure(&start_diagnostics, "bootstrap", &error);
                            error
                        })?;
                        if bootstrap.device.id != device_id {
                            return Err(CommandError::new(
                                "device_mismatch",
                                "Подключение запрошено для другого устройства",
                            ));
                        }
                        Some(bootstrap)
                    } else {
                        None
                    };
                    let recovery_capability = current_bootstrap
                        .as_ref()
                        .and_then(|bootstrap| bootstrap.capabilities.as_ref());
                    let use_recovery_v2 = should_use_android_recovery_v2(
                        request.tic_connection_mode,
                        current_intent.lease_phase.as_deref(),
                        recovery_capability,
                        now,
                    );
                    let fresh_binding = current_bootstrap.as_ref().and_then(|b| b.binding.as_ref());
                    let sync_preferences = match &binding_request {
                        Some(request) => !rust_application
                            .start_binding_is_current(request, fresh_binding)
                            .map_err(CommandError::from)?,
                        None => false,
                    };
                    if let (Some(bootstrap), Some(epoch)) = (&current_bootstrap, start_epoch) {
                        let provision = async {
                            // Resume after a cancelled installer rotates the panel session.
                            // Provision its background authority before either Start route can
                            // allocate a lease; an existing durable operation keeps its scope.
                            let provision_started = Instant::now();
                            // Each IPC dispatch takes the side-effect gate itself.
                            // Do not nest the gate around the whole provisioning future.
                            async {
                                let current = || {
                                    ANDROID_UI_START_STOP_COORDINATOR
                                        .ensure_current(android_start_ticket)?;
                                    rust_application
                                        .check_start_cancellation(epoch)
                                        .map_err(CommandError::from)
                                };
                                let _guard = ANDROID_BACKGROUND_PROVISION_GATE.lock().await;
                                current()?;
                                retry_start_provision(
                                    || {
                                        provision_android_background(
                                            &service_app,
                                            &rust_application,
                                            bootstrap,
                                            true,
                                            android_start_ticket,
                                        )
                                    },
                                    current,
                                )
                                .await?;
                                ANDROID_UI_START_STOP_COORDINATOR
                                    .ensure_current(android_start_ticket)?;
                                rust_application
                                    .prepare_android_start_transport(provision_started.elapsed())
                                    .map_err(CommandError::from)
                            }
                            .await
                            .map_err(|error| {
                                record_start_preflight_failure(
                                    &start_diagnostics,
                                    "background_provision",
                                    &error,
                                );
                                error
                            })?;
                            start_diagnostics.record_timed_named(
                                "connection.start_background_provision",
                                None,
                                None,
                                None,
                                provision_started.elapsed(),
                            );
                            Ok::<(), CommandError>(())
                        };
                        if use_recovery_v2 && !sync_preferences {
                            rust_application
                                .provision_with_android_probes(
                                    &options,
                                    now_unix(),
                                    epoch,
                                    provision,
                                )
                                .await?;
                        } else {
                            provision.await?;
                        }
                    }
                    if let Some(start_epoch) = start_epoch.filter(|_| use_recovery_v2) {
                        return ANDROID_UI_START_STOP_COORDINATOR
                            .run_start_side_effect(android_start_ticket, async move {
                                if let Some(binding_request) =
                                    binding_request.filter(|_| sync_preferences)
                                {
                                    let fresh_binding = current_bootstrap
                                        .as_ref()
                                        .and_then(|bootstrap| bootstrap.binding.as_ref());
                                    rust_application
                                        .bind_peer_for_start(
                                            binding_request,
                                            fresh_binding,
                                            start_epoch,
                                        )
                                        .await
                                        .map_err(CommandError::from)?;
                                }
                                let connection = rust_application
                                    .start_android_with_owner_recovery(
                                        options,
                                        now_unix(),
                                        reserve_enabled,
                                        start_epoch,
                                        async {
                                            use nelomai_client_container::ipc::{
                                                BackgroundAction, PrivateError,
                                                PrivateRuntimeAuthClient,
                                            };
                                            ANDROID_UI_START_STOP_COORDINATOR
                                                .ensure_current(android_start_ticket)
                                                .map_err(|_| {
                                                    ApplicationError::Core(
                                                        CoreError::StartCancelled,
                                                    )
                                                })?;
                                            let owner = service_app
                                                .state::<Arc<PrivateRuntimeAuthClient>>();
                                            let result =
                                                owner.background(BackgroundAction::Recover).await;
                                            start_diagnostics.record_named(
                                                "connection.start_auth_replay",
                                                None,
                                                None,
                                                result
                                                    .as_ref()
                                                    .err()
                                                    .copied()
                                                    .map(private_error_code),
                                            );
                                            result.map_err(|error| {
                                                ApplicationError::Core(match error {
                                                    PrivateError::Cancelled
                                                    | PrivateError::Closed => {
                                                        CoreError::StartCancelled
                                                    }
                                                    PrivateError::OutcomeUnknown => {
                                                        CoreError::AuthenticationOutcomeUnknown
                                                    }
                                                    PrivateError::AccessUnavailable => {
                                                        CoreError::AccessExpired
                                                    }
                                                    PrivateError::RefreshPending
                                                    | PrivateError::Timeout
                                                    | PrivateError::Service => {
                                                        CoreError::Api(CoreApiError::Retryable)
                                                    }
                                                    _ => CoreError::AuthRecoveryRequired,
                                                })
                                            })?;
                                            ANDROID_UI_START_STOP_COORDINATOR
                                                .ensure_current(android_start_ticket)
                                                .map_err(|_| {
                                                    ApplicationError::Core(
                                                        CoreError::StartCancelled,
                                                    )
                                                })
                                        },
                                    )
                                    .await
                                    .inspect_err(|error| {
                                        start_diagnostics.record_named(
                                            "connection.start_dispatch_failed",
                                            None,
                                            None,
                                            Some(application_error_diagnostic_code(error)),
                                        );
                                    })
                                    .map_err(CommandError::from)?;
                                ANDROID_UI_START_STOP_COORDINATOR.remember_ui_provision(
                                    AndroidProjectionTicket(projection_ticket.projection_epoch),
                                    device_id,
                                    &connection.lease_id,
                                );
                                Ok(StartCommandResponse::connected(connection))
                            })
                            .await;
                    }
                    let begin_app = service_app.clone();
                    let recovery_application = rust_application.clone();
                    let recovery_device_id = device_id.clone();
                    let recovery_layer = request.layer;
                    let recovery_tic_connection_mode = request.tic_connection_mode;
                    let recovery_route_mode = request.route_mode;
                    let recovery_egress_mode = request.egress_mode;
                    let recovery_allow_alternate = request.allow_alternate;
                    let recovery_sync_binding_preferences = sync_preferences;
                    let policy_diagnostics = start_diagnostics.clone();
                    let response = route_android_app_start_with_capability(
                        &current_intent,
                        recovery_capability,
                        now,
                        move || async move {
                            let tunnel_options = recovery_application
                                .connection_intent_tunnel_options(
                                    recovery_layer,
                                    recovery_route_mode,
                                    now,
                                )
                                .await
                                .map(tauri_plugin_tunnel_android::connection_intent_tunnel_options)
                                .map_err(|error| {
                                    let error = CommandError::from(error);
                                    record_start_preflight_failure(
                                        &policy_diagnostics,
                                        "policy",
                                        &error,
                                    );
                                    error
                                })?;
                            Ok(tauri_plugin_tunnel_android::BeginConnectionIntentRequest {
                                api_version: tauri_plugin_tunnel_android::TUNNEL_API_VERSION,
                                template:
                                    tauri_plugin_tunnel_android::ConnectionIntentTemplateRequest {
                                        device_id: recovery_device_id.clone(),
                                        account_scope: recovery_device_id,
                                        layer: match recovery_layer {
                                            Layer::Tic => "tic",
                                            Layer::Stray => "stray",
                                        }
                                        .to_string(),
                                        tic_connection_mode: match recovery_tic_connection_mode {
                                            TicConnectionMode::Personal => "personal",
                                            TicConnectionMode::Dynamic => "dynamic",
                                        }
                                        .to_string(),
                                        route_mode: match recovery_route_mode {
                                            RouteMode::Standalone => "standalone",
                                            RouteMode::ViaTak => "via_tak",
                                        }
                                        .to_string(),
                                        egress_mode: match recovery_egress_mode {
                                            EgressMode::Ipv4 => "ipv4",
                                            EgressMode::PreferIpv6 => "prefer_ipv6",
                                        }
                                        .to_string(),
                                        allow_alternate: recovery_allow_alternate,
                                        sync_binding_preferences: recovery_sync_binding_preferences,
                                        options: tunnel_options,
                                    },
                            })
                        },
                        move |request| async move {
                            let (projection_ticket, acknowledged) =
                                ANDROID_UI_START_STOP_COORDINATOR
                                    .run_projected_start_side_effect(
                                        android_start_ticket,
                                        &ANDROID_DESIRED_ACTIVE_PROJECTION,
                                        async move {
                                            begin_app
                                                .tunnel_android()
                                                .begin_connection_intent_async(request)
                                                .await
                                                .map_err(|rejection| {
                                                    let error = android_start_dispatch_error(
                                                        rejection.rejection_code(),
                                                    );
                                                    record_start_preflight_failure(
                                                        &start_diagnostics,
                                                        "dispatch",
                                                        &error,
                                                    );
                                                    error
                                                })
                                        },
                                    )
                                    .await?;
                            ANDROID_UI_START_STOP_COORDINATOR.commit_projected_start(
                                android_start_ticket,
                                projection_ticket,
                                &ANDROID_DESIRED_ACTIVE_PROJECTION,
                                acknowledged.desired_active,
                            )?;
                            Ok(acknowledged)
                        },
                        move || async move {
                            let legacy_start_epoch = start_epoch.ok_or_else(|| {
                                CommandError::new(
                                    "connection_intent_generation_conflict",
                                    "Не удалось подтвердить устаревшее подключение",
                                )
                            })?;
                            ANDROID_UI_START_STOP_COORDINATOR
                                .run_start_side_effect(android_start_ticket, async move {
                                    if let Some(binding_request) = binding_request {
                                        rust_application
                                            .bind_peer_for_android_legacy_start(binding_request)
                                            .await
                                            .map_err(CommandError::from)?;
                                    }
                                    rust_application
                                        .start_with_cancellation_epoch(
                                            options,
                                            now,
                                            legacy_start_epoch,
                                        )
                                        .await
                                        .map_err(CommandError::from)
                                })
                                .await
                        },
                    )
                    .await;
                    drop(start_attempt);
                    response
                })
                .await?;
            Ok(response)
        }
    })
    .await;
    match start_result {
        Ok(response) => Ok(response),
        Err(command_error) => {
            schedule_start_failure_diagnostics(
                app,
                diagnostics.inner().clone(),
                tauri_plugin_tunnel_android::StartFailureDiagnosticsRequest {
                    device_id: failure_device_id,
                    error_code: command_error.code().to_string(),
                },
            );
            Err(command_error)
        }
    }
}

#[cfg(any(target_os = "android", test))]
fn android_start_epoch_is_current(expected: u64, current: u64) -> bool {
    expected == current
}

#[tauri::command]
pub async fn app_queue_start_failure_diagnostics(
    app: AppHandle,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    device_id: String,
    error_code: String,
) -> Result<(), CommandError> {
    app.tunnel_android()
        .queue_start_failure_diagnostics_async(
            tauri_plugin_tunnel_android::StartFailureDiagnosticsRequest {
                device_id,
                error_code,
            },
        )
        .await
        .map_err(|_| {
            diagnostics.record_named(
                "diagnostics.start_failure_enqueue_failed",
                None,
                None,
                Some("diagnostics_storage_unavailable"),
            );
            CommandError::new(
                "diagnostics_storage_unavailable",
                "Не удалось сохранить автоматический отчёт",
            )
        })
}

fn schedule_start_failure_diagnostics(
    app: AppHandle,
    diagnostics: Arc<AppDiagnostics>,
    request: tauri_plugin_tunnel_android::StartFailureDiagnosticsRequest,
) {
    #[cfg(target_os = "android")]
    tauri::async_runtime::spawn(async move {
        if app
            .tunnel_android()
            .queue_start_failure_diagnostics_async(request)
            .await
            .is_err()
        {
            diagnostics.record_named(
                "diagnostics.start_failure_enqueue_failed",
                None,
                None,
                Some("diagnostics_storage_unavailable"),
            );
        }
    });

    #[cfg(not(target_os = "android"))]
    let _ = (app, diagnostics, request);
}

#[tauri::command]
pub async fn app_start_saved_stray(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
) -> Result<String, CommandError> {
    #[cfg(windows)]
    ensure_defender_ready_for_awg(&diagnostics).await?;
    #[cfg(not(windows))]
    let _ = &diagnostics;
    refresh_installed_applications_before_start(
        &app,
        &application,
        Layer::Stray,
        RouteMode::Standalone,
    )
    .await?;
    let session_id = Box::pin(application.start_saved_stray_offline(now_unix()))
        .await
        .map_err(CommandError::from)?;
    #[cfg(desktop)]
    begin_desktop_tunnel_diagnostics(&app, &session_id);
    Ok(session_id)
}

#[tauri::command]
pub async fn app_stop(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
) -> Result<Option<Connection>, CommandError> {
    Box::pin(stop_connection_for_user(&app, &application)).await
}

pub(crate) async fn stop_connection_for_user(
    app: &AppHandle,
    application: &NativeApplication,
) -> Result<Option<Connection>, CommandError> {
    #[cfg(desktop)]
    if let Some(store) = app.try_state::<Arc<KillSwitchStore>>() {
        store.note_user_stop();
    }
    stop_connection(app, application).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchResponse {
    enabled: bool,
    disclosed: bool,
    supported: bool,
    state: &'static str,
    stop_confirmed: bool,
}

#[cfg(desktop)]
async fn killswitch_observation(
    status: Result<Option<nelomai_client_tunnel::KillSwitchState>, ApplicationError>,
    path: impl std::future::Future<Output = Result<Option<bool>, ApplicationError>>,
) -> (bool, &'static str, Option<&'static str>) {
    use nelomai_client_tunnel::KillSwitchState;
    match status {
        Ok(None) => (false, "unavailable", None),
        Ok(Some(KillSwitchState::Off)) => (true, "off", None),
        Ok(Some(KillSwitchState::Enforced)) => match path.await {
            Ok(Some(true)) => (true, "armed", None),
            Ok(Some(false)) => (true, "blocked", None),
            Ok(None) => (true, "unknown", Some("path_pending")),
            Err(_) => (true, "unknown", Some("path_read_failed")),
        },
        Err(_) => (false, "unknown", Some("status_read_failed")),
    }
}

#[cfg(desktop)]
async fn killswitch_response(
    app: &AppHandle,
    store: &crate::preferences::KillSwitchStore,
    application: &NativeApplication,
) -> KillSwitchResponse {
    let preference = store.get();
    let (supported, state, reason) = killswitch_observation(
        application.killswitch_status().await,
        application.killswitch_path_health(),
    )
    .await;
    // Repeated UI reads should not flood the support log. Only diagnostics
    // remember the last failure. Each response uses fresh native observations.
    static LAST_REASON: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);
    let changed = LAST_REASON
        .try_lock()
        .is_ok_and(|mut previous| std::mem::replace(&mut *previous, reason) != reason);
    if changed {
        if let (Some(code), Some(diagnostics)) = (reason, app.try_state::<Arc<AppDiagnostics>>()) {
            diagnostics.record_named("kill_switch.status_unconfirmed", None, None, Some(code));
        }
    }
    KillSwitchResponse {
        stop_confirmed: false,
        enabled: preference.enabled,
        disclosed: preference.disclosed,
        supported,
        state,
    }
}

#[tauri::command]
pub async fn app_killswitch(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
) -> Result<KillSwitchResponse, CommandError> {
    #[cfg(desktop)]
    if let Some(store) = app.try_state::<Arc<KillSwitchStore>>() {
        return Ok(Box::pin(killswitch_response(&app, &store, &application)).await);
    }
    let _ = (app, application);
    Ok(KillSwitchResponse {
        stop_confirmed: false,
        enabled: false,
        disclosed: false,
        supported: false,
        state: "unavailable",
    })
}

#[tauri::command]
pub async fn app_set_killswitch(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    enabled: bool,
    confirmed: bool,
) -> Result<KillSwitchResponse, CommandError> {
    let result = Box::pin(set_killswitch(&app, application, enabled, confirmed)).await;
    #[cfg(desktop)]
    if let (Err(error), Some(diagnostics)) = (&result, app.try_state::<Arc<AppDiagnostics>>()) {
        let code = error.code();
        if crate::support_diagnostics::safe_kill_switch_settings_code(code) {
            let event = if enabled {
                "kill_switch.enable_failed"
            } else {
                "kill_switch.disable_failed"
            };
            diagnostics.record_named(event, None, None, Some(code));
        }
    }
    result
}

async fn set_killswitch(
    app: &AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    enabled: bool,
    confirmed: bool,
) -> Result<KillSwitchResponse, CommandError> {
    #[cfg(desktop)]
    if let Some(store) = app.try_state::<Arc<KillSwitchStore>>() {
        let application = application.inner().as_ref();
        let epoch = application.start_cancellation_epoch();
        let stop_revision = store.stop_revision();
        let _operation = store.operation.lock().await;
        check_killswitch_stop_revision(&store, stop_revision).map_err(CommandError::from_core)?;
        let mut preference = store.get();
        let publish = |enabled| application.set_killswitch_preference(enabled);
        let mut stop_confirmed = false;
        if enabled {
            if !application.killswitch_supported_for_enable().await? {
                return Err(CommandError::new(
                    "desktop_killswitch_unsupported",
                    "Kill Switch недоступен в текущей версии",
                ));
            }
            if !preference.disclosed && !confirmed {
                return Err(CommandError::new(
                    "killswitch_confirmation_required",
                    "Подтвердите включение Kill Switch",
                ));
            }
            application.check_start_cancellation(epoch)?;
            preference.enabled = true;
            preference.disclosed = true;
            let commit = commit_killswitch_preference(&store, stop_revision, preference, publish)
                .map_err(CommandError::from_core)?;
            if let Err(error) = application
                .apply_killswitch_preference(true, || Ok(()), || Ok(()))
                .await
            {
                return Err(Box::pin(killswitch_enable_failure(
                    error,
                    application.start_cancellation_epoch() == epoch
                        && store.stop_revision() == stop_revision,
                    stop_connection(app, application),
                ))
                .await);
            }
            require_durable_killswitch_preference(commit).map_err(CommandError::from_core)?;
        } else {
            let disabled = Box::pin(disable_desktop_killswitch(
                &store,
                stop_revision,
                confirmed,
                || {
                    application.apply_killswitch_preference(
                        false,
                        || check_killswitch_stop_revision(&store, stop_revision),
                        || commit_disabled_killswitch(&store, stop_revision, publish),
                    )
                },
                || stop_connection(app, application),
            ))
            .await;
            #[cfg(windows)]
            let disabled = finish_stopped_killswitch_disable(
                disabled,
                confirmed,
                application.release_stopped_killswitch(
                    || check_killswitch_stop_revision(&store, stop_revision),
                    || commit_disabled_killswitch(&store, stop_revision, publish),
                ),
            )
            .await;
            stop_confirmed = matches!(disabled, Ok(true));
            Box::pin(finish_failed_killswitch_disable(
                disabled.map(|_| ()),
                application.start_cancellation_epoch() == epoch
                    && store.stop_revision() == stop_revision,
                stop_connection_for_user(app, application),
            ))
            .await?;
        }
        let mut response = Box::pin(killswitch_response(app, &store, application)).await;
        response.stop_confirmed = stop_confirmed;
        return Ok(response);
    }
    let _ = (app, application, enabled, confirmed);
    Err(CommandError::new(
        "desktop_killswitch_unsupported",
        "Kill Switch недоступен в текущей версии",
    ))
}

#[cfg(desktop)]
fn check_killswitch_stop_revision(
    store: &KillSwitchStore,
    stop_revision: u64,
) -> Result<(), CoreError> {
    if store.stop_revision() == stop_revision {
        Ok(())
    } else {
        Err(CoreError::StartCancelled)
    }
}

#[cfg(desktop)]
fn commit_killswitch_preference(
    store: &KillSwitchStore,
    stop_revision: u64,
    preference: KillSwitchPreference,
    publish: impl FnOnce(bool),
) -> Result<KillSwitchCommit, CoreError> {
    let committed = store
        .set_if_current(stop_revision, preference, publish)
        .map_err(|_| CoreError::Tunnel("killswitch_preference_failed".into()))?;
    if committed == KillSwitchCommit::Superseded {
        Err(CoreError::StartCancelled)
    } else {
        Ok(committed)
    }
}

#[cfg(desktop)]
fn require_durable_killswitch_preference(commit: KillSwitchCommit) -> Result<(), CoreError> {
    match commit {
        KillSwitchCommit::Durable => Ok(()),
        KillSwitchCommit::VisibleOnly => Err(CoreError::Tunnel(
            "killswitch_preference_not_durable".into(),
        )),
        KillSwitchCommit::Superseded => Err(CoreError::StartCancelled),
    }
}

#[cfg(desktop)]
fn commit_disabled_killswitch(
    store: &KillSwitchStore,
    stop_revision: u64,
    publish: impl FnOnce(bool),
) -> Result<(), CoreError> {
    let mut preference = store.get();
    preference.enabled = false;
    require_durable_killswitch_preference(commit_killswitch_preference(
        store,
        stop_revision,
        preference,
        publish,
    )?)
}

#[cfg(desktop)]
async fn killswitch_enable_failure(
    error: ApplicationError,
    current: bool,
    stop: impl std::future::Future<Output = Result<Option<Connection>, CommandError>>,
) -> CommandError {
    if !current || matches!(error, ApplicationError::Core(CoreError::StartCancelled)) {
        return error.into();
    }
    // Consent was committed before Arm. The caller must reread the tunnel
    // even when fallback Stop succeeded and the original Arm error remains.
    let reason = stop.await.err().unwrap_or_else(|| error.into());
    if reason.code() == "desktop_killswitch_stop_unconfirmed" {
        return reason;
    }
    CommandError::new("desktop_killswitch_enable_unconfirmed", reason.message)
}

#[cfg(desktop)]
// A previously blocked path may recover while the dialog is open. Only an
// actual Stop or verified stopped release may acknowledge an earlier warning.
async fn disable_desktop_killswitch<Apply, Stop>(
    store: &KillSwitchStore,
    stop_revision: u64,
    confirmed: bool,
    mut apply: impl FnMut() -> Apply,
    stop: impl FnOnce() -> Stop,
) -> Result<bool, CommandError>
where
    Apply: std::future::Future<
        Output = Result<Option<nelomai_client_tunnel::KillSwitchState>, ApplicationError>,
    >,
    Stop: std::future::Future<Output = Result<Option<Connection>, CommandError>>,
{
    match apply().await {
        Err(ApplicationError::Core(CoreError::Tunnel(code)))
            if code == "desktop_killswitch_requires_stop" =>
        {
            check_killswitch_stop_revision(store, stop_revision)
                .map_err(CommandError::from_core)?;
            if !confirmed {
                return Err(CommandError::new(
                    "killswitch_disable_confirmation_required",
                    "Чтобы отключить Kill Switch, подтвердите остановку VPN",
                ));
            }
            stop().await?;
            check_killswitch_stop_revision(store, stop_revision)
                .map_err(CommandError::from_core)?;
            apply().await?;
            Ok(true)
        }
        Err(error) => Err(error.into()),
        Ok(_) => Ok(false),
    }
}

#[cfg(all(desktop, any(windows, test)))]
async fn finish_stopped_killswitch_disable(
    result: Result<bool, CommandError>,
    confirmed: bool,
    release: impl std::future::Future<Output = Result<(), ApplicationError>>,
) -> Result<bool, CommandError> {
    match result {
        Err(error) if confirmed && error.code() == "desktop_killswitch_stop_unconfirmed" => {
            release.await.map(|_| true).map_err(CommandError::from)
        }
        result => result,
    }
}

#[cfg(desktop)]
async fn finish_failed_killswitch_disable(
    result: Result<(), CommandError>,
    current: bool,
    stop: impl std::future::Future<Output = Result<Option<Connection>, CommandError>>,
) -> Result<(), CommandError> {
    match result {
        Err(error) if current && error.code() == DESKTOP_KILLSWITCH_RESTORE_UNCONFIRMED => {
            stop.await?;
            Err(error)
        }
        result => result,
    }
}

// Explicit local protection actions do not wait for panel ACKs.
#[tauri::command]
pub async fn app_kill_switch_status(
    app: AppHandle,
    check_session: Option<bool>,
) -> Option<tauri_plugin_tunnel_android::KillSwitchStatusResponse> {
    #[cfg(target_os = "android")]
    {
        if check_session.unwrap_or(false) {
            use nelomai_client_api::RuntimeAuthState;
            use nelomai_client_core::RuntimeAuthProvider;
            let owner = app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>();
            match owner.state().await {
                Ok(RuntimeAuthState::LoggedOut) => return None,
                Ok(RuntimeAuthState::Active | RuntimeAuthState::RecoveryRequired) => {}
                // This read does not probe an unverified VPN service. Preserve
                // the option to invoke the separate, explicit local Stop.
                _ => {
                    return Some(
                        tauri_plugin_tunnel_android::KillSwitchStatusResponse::unavailable(),
                    );
                }
            }
        }
        Some(
            app.tunnel_android()
                .kill_switch_status()
                .await
                .unwrap_or_else(|_| {
                    tauri_plugin_tunnel_android::KillSwitchStatusResponse::unavailable()
                }),
        )
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, check_session);
        None
    }
}
#[tauri::command]
pub async fn app_set_kill_switch_preference(
    app: AppHandle,
    enabled: bool,
    confirmed: bool,
) -> Result<tauri_plugin_tunnel_android::KillSwitchStatusResponse, CommandError> {
    #[cfg(target_os = "android")]
    {
        app.tunnel_android()
            .set_kill_switch_preference(tauri_plugin_tunnel_android::KillSwitchPreferenceRequest {
                enabled,
                confirmed,
            })
            .await
            .map_err(|_| {
                CommandError::new(
                    "kill_switch_preference_failed",
                    "Не удалось изменить защиту. Проверьте её текущий статус.",
                )
            })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, enabled, confirmed);
        Err(CommandError::new(
            "kill_switch_unsupported",
            "Защита недоступна в этой версии",
        ))
    }
}
#[tauri::command]
pub async fn app_stop_protection(app: AppHandle) -> Result<(), CommandError> {
    #[cfg(target_os = "android")]
    {
        let local = app.state::<Arc<nelomai_client_core::CoreLocalStop<crate::platform::PlatformTunnelController>>>();
        let application = app.state::<Arc<NativeApplication>>();
        let (ticket, ()) = ANDROID_UI_START_STOP_COORDINATOR.dispatch_projected_stop(|| ());
        let result = application
            .stop_local_protection_for_user(local.inner())
            .await;
        if result.is_ok() {
            ANDROID_UI_START_STOP_COORDINATOR.commit_projected_action(
                ticket,
                &ANDROID_DESIRED_ACTIVE_PROJECTION,
                false,
            );
        } else {
            ANDROID_UI_START_STOP_COORDINATOR.finish_projected_action(ticket);
        }
        result.map_err(|error| {
            if matches!(error, ApplicationError::Core(CoreError::Tunnel(_))) {
                CommandError::new(
                    "tunnel_stop_unconfirmed",
                    "Остановка VPN и блокировки не подтверждена. Повторите локальный Stop.",
                )
            } else {
                CommandError::from(error)
            }
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err(CommandError::new(
            "kill_switch_unsupported",
            "Защита недоступна в этой версии",
        ))
    }
}
#[tauri::command]
pub async fn app_retry_protected_connection(app: AppHandle) -> Result<(), CommandError> {
    #[cfg(target_os = "android")]
    {
        app.tunnel_android()
            .retry_protected_connection()
            .await
            .map_err(|_| {
                CommandError::new(
                    "kill_switch_retry_failed",
                    "Не удалось повторить подключение. Проверьте вход и разрешение VPN.",
                )
            })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err(CommandError::new(
            "kill_switch_unsupported",
            "Защита недоступна в этой версии",
        ))
    }
}

#[tauri::command]
pub async fn app_wake_connection_intent(app: AppHandle) -> Result<(), CommandError> {
    #[cfg(not(target_os = "android"))]
    {
        use tauri::Manager;

        app.state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
            .wake_for_network_change()
            .await;
    }
    #[cfg(target_os = "android")]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn app_saved_stray(
    application: State<'_, Arc<NativeApplication>>,
    device_id: String,
) -> Result<Option<Connection>, CommandError> {
    Box::pin(application.saved_stray(&device_id))
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_pin_stray(
    application: State<'_, Arc<NativeApplication>>,
) -> Result<Connection, CommandError> {
    Box::pin(application.pin_stray()).await.map_err(Into::into)
}

#[tauri::command]
pub async fn app_unpin_stray(
    application: State<'_, Arc<NativeApplication>>,
    request: LeaseCommandRequest,
) -> Result<Connection, CommandError> {
    Box::pin(application.unpin_stray(&request.lease_id, now_unix()))
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_send_diagnostics(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    tunnel: State<'_, Arc<crate::platform::PlatformTunnelController>>,
) -> Result<DiagnosticUploadResponse, CommandError> {
    let identity_before = crate::diagnostics::diagnostic_runtime_snapshot(&app).await;
    let connection_before = application
        .connection_metrics_context()
        .await
        .map(|context| context.session_id);
    let resource_snapshot = crate::resource_usage::ResourceSnapshot::capture(&app);
    #[cfg(target_os = "macos")]
    let helper_log = {
        let (helper, kill_switch) = tokio::join!(
            crate::platform::diagnostic_helper_log(&tunnel),
            crate::support_diagnostics::macos_kill_switch_log(),
        );
        match (helper, kill_switch) {
            (Some(helper), Some(kill_switch)) => Some(format!("{helper}\n{kill_switch}")),
            (helper, kill_switch) => helper.or(kill_switch),
        }
    };
    #[cfg(all(desktop, not(target_os = "macos")))]
    let helper_log = crate::platform::diagnostic_helper_log(&tunnel).await;
    #[cfg(not(desktop))]
    let helper_log = {
        let _ = &tunnel;
        None
    };
    let connection_after = application
        .connection_metrics_context()
        .await
        .map(|context| context.session_id);
    let connection_lease_id =
        stable_diagnostics_connection_lease(connection_before, connection_after);
    let identity_after = crate::diagnostics::diagnostic_runtime_snapshot(&app).await;
    let report = diagnostics
        .build_report_with_identity(
            resource_snapshot,
            helper_log,
            connection_lease_id.as_deref(),
            crate::diagnostics::coherent_diagnostic_identity(
                identity_before.as_ref(),
                identity_after.as_ref(),
            ),
        )
        .map_err(|_| {
            CommandError::new(
                "diagnostics_unavailable",
                "Не удалось подготовить диагностический отчёт",
            )
        })?;
    let upload_started = Instant::now();
    match application.upload_diagnostics(&report).await {
        Ok(response) => {
            diagnostics.record_named(
                "diagnostics.uploaded",
                None,
                Some(&response.request_id),
                None,
            );
            Ok(response)
        }
        Err(error) => {
            record_manual_diagnostics_failure(
                &diagnostics,
                &error,
                upload_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            );
            Err(error.into())
        }
    }
}

fn record_manual_diagnostics_failure(
    diagnostics: &AppDiagnostics,
    error: &ApplicationError,
    duration_ms: u64,
) {
    let candidate = match error {
        ApplicationError::Api(CoreApiError::Rejected { code, .. })
        | ApplicationError::Core(CoreError::Api(CoreApiError::Rejected { code, .. })) => {
            Some(code.as_str())
        }
        ApplicationError::Api(CoreApiError::Unauthorized)
        | ApplicationError::Core(CoreError::SignedOut) => Some("signed_out"),
        ApplicationError::Api(CoreApiError::AccessExpired)
        | ApplicationError::Core(CoreError::AccessExpired) => Some("access_expired"),
        _ => None,
    };
    // Application-level failures may carry server strings: admit exact local
    // diagnostic codes and a bounded HTTP status, never arbitrary error text.
    let code = candidate
        .filter(|code| {
            matches!(
                *code,
                "signed_out"
                    | "access_expired"
                    | "diagnostics_timeout"
                    | "diagnostics_connect_failed"
                    | "diagnostics_response_decode_failed"
                    | "diagnostics_body_failed"
                    | "diagnostics_transport_failed"
                    | "diagnostics_invalid_request"
            ) || code.strip_prefix("diagnostics_http_").is_some_and(|s| {
                s.len() == 3
                    && s.bytes().all(|c| c.is_ascii_digit())
                    && s.parse::<u16>()
                        .is_ok_and(|status| (100..=599).contains(&status))
            })
        })
        .unwrap_or("diagnostics_upload_failed");
    diagnostics.record_timed_named(
        "diagnostics.upload_failed",
        None,
        None,
        Some(code),
        Duration::from_millis(duration_ms),
    );
}
#[test]
fn manual_diagnostics_failure_keeps_safe_reason_and_duration_without_private_message() {
    let dir = tempfile::tempdir().unwrap();
    let diagnostics = AppDiagnostics::new(
        dir.path().into(),
        crate::resource_usage::ResourceSnapshot::capture_for_test(),
    )
    .unwrap();
    let error = ApplicationError::Api(CoreApiError::Rejected {
        code: "diagnostics_connect_failed".into(),
        message: "https://user:secret@private/diagnostics bearer-private".into(),
        retry_after_seconds: None,
    });
    record_manual_diagnostics_failure(&diagnostics, &error, 7004);
    let text = std::fs::read_to_string(dir.path().join("application.jsonl")).unwrap();
    let event = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|e| e["kind"] == "diagnostics.upload_failed")
        .unwrap();
    assert_eq!(event["code"], "diagnostics_connect_failed");
    assert_eq!(event["duration_ms"], 7004);
    assert!(!text.contains("secret") && !text.contains("bearer-private"));
}

fn stable_diagnostics_connection_lease(
    before: Option<String>,
    after: Option<String>,
) -> Option<String> {
    match (before, after) {
        (Some(before), Some(after)) if before == after => Some(before),
        _ => None,
    }
}

#[tauri::command]
pub async fn app_update_status(
    updater: State<'_, Arc<NativeUpdater>>,
) -> Result<UpdateStatusResponse, CommandError> {
    updater.status().await.map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_refresh(
    updater: State<'_, Arc<NativeUpdater>>,
) -> Result<UpdateStatusResponse, CommandError> {
    updater
        .check(nelomai_client_container::host::UpdateCheckReason::Manual)
        .await
        .map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_set_automatic(
    updater: State<'_, Arc<NativeUpdater>>,
    enabled: bool,
) -> Result<UpdateStatusResponse, CommandError> {
    updater
        .set_automatic(enabled)
        .await
        .map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_install(
    updater: State<'_, Arc<NativeUpdater>>,
) -> Result<UpdateStatusResponse, CommandError> {
    updater.install().await.map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_check(
    updater: State<'_, Arc<NativeUpdater>>,
    reason: nelomai_client_container::host::UpdateCheckReason,
) -> Result<UpdateStatusResponse, CommandError> {
    updater.check(reason).await.map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_confirm(
    updater: State<'_, Arc<NativeUpdater>>,
    offer_id: String,
) -> Result<UpdateStatusResponse, CommandError> {
    updater
        .confirm(offer_id)
        .await
        .map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_defer(
    updater: State<'_, Arc<NativeUpdater>>,
    offer_id: String,
) -> Result<UpdateStatusResponse, CommandError> {
    updater.defer(offer_id).await.map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_presented(
    updater: State<'_, Arc<NativeUpdater>>,
    offer_id: String,
) -> Result<UpdateStatusResponse, CommandError> {
    updater
        .presented(offer_id)
        .await
        .map_err(update_command_error)
}
#[tauri::command]
pub async fn app_update_restart(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    updater: State<'_, Arc<NativeUpdater>>,
) -> Result<(), CommandError> {
    if updater.status().await.map_err(update_command_error)?.phase != "ready_to_restart" {
        return Err(CommandError::new(
            "update_not_ready",
            "Обновление ещё не готово к перезапуску",
        ));
    }
    #[cfg(desktop)]
    {
        // Common's verified update barrier already stopped this runtime and the
        // helper before replacing its executable. Re-contacting the old broker
        // hash after replacement cannot provide a new stop acknowledgement.
        let _ = application;
        crate::runtime::native()
            .map_err(|_| update_command_error("common runtime unavailable".into()))?
            .control(crate::runtime::NativeControl::Exit {
                reason: crate::runtime::NativeExitReason::Update,
            })
            .await
            .map_err(|_| update_command_error("common restart failed".into()))?;
        app.exit(0);
        Ok(())
    }
    #[cfg(not(desktop))]
    {
        Box::pin(stop_for_shutdown(&app, &application)).await?;
        let _ = app;
        Err(update_command_error("common restart unavailable".into()))
    }
}

fn runtime_switch_error() -> CommandError {
    CommandError::new(
        "runtime_switch_recovery_required",
        "Переключение runtime требует безопасного восстановления",
    )
}

fn runtime_slot_for_selection(use_stable: bool) -> RuntimeSlot {
    if use_stable {
        RuntimeSlot::Stable
    } else {
        RuntimeSlot::Latest
    }
}

#[tauri::command]
pub async fn runtime_status(
    coordinator: State<'_, Arc<RuntimeControls>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
) -> Result<RuntimeSwitchStatusV1, CommandError> {
    let status = coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())?;
    diagnostics.record_runtime_status(&status, RuntimeActionSource::Status);
    Ok(status)
}

#[tauri::command]
pub async fn runtime_select(
    coordinator: State<'_, Arc<RuntimeControls>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    use_stable: bool,
) -> Result<RuntimeSwitchStatusV1, CommandError> {
    let current = coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())?;
    let desired = runtime_slot_for_selection(use_stable);
    if desired == current.active_slot && current.restart_required() {
        coordinator
            .cancel_pending()
            .await
            .map_err(|_| runtime_switch_error())?;
    } else if desired != current.selected_slot || current.pending_slot.is_some() {
        coordinator
            .request(desired, &diagnostics)
            .await
            .map_err(|_| runtime_switch_error())?;
    }
    let status = coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())?;
    diagnostics.record_runtime_status(&status, RuntimeActionSource::Selection);
    Ok(status)
}

#[tauri::command]
pub async fn runtime_restart(
    app: AppHandle,
    coordinator: State<'_, Arc<RuntimeControls>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
) -> Result<(), CommandError> {
    // Common only uploads complete pending reports from an inactive slot.
    // Finish the local capture without waiting for the current HTTP upload.
    #[cfg(target_os = "macos")]
    diagnostics.flush_deferred_stop().await;
    let status = coordinator
        .prepare_restart()
        .await
        .map_err(|_| runtime_switch_error())?;
    diagnostics.record_runtime_status(&status, RuntimeActionSource::Restart);
    #[cfg(desktop)]
    crate::runtime::native()
        .map_err(|_| runtime_switch_error())?
        .control(crate::runtime::NativeControl::Exit {
            reason: crate::runtime::NativeExitReason::RuntimeSwitch,
        })
        .await
        .map_err(|_| runtime_switch_error())?;
    // Android's common-owner handoff kills the admitted :runtime PID before
    // releasing the fresh bootstrap gate, so a successful reply is normally
    // unreachable. This is only a post-proof fallback for an unusually late
    // Binder/socket delivery.
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn app_runtime_switch_status(
    coordinator: State<'_, Arc<RuntimeControls>>,
) -> Result<RuntimeSwitchStatusV1, CommandError> {
    coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())
}

#[tauri::command]
pub async fn app_runtime_switch_request(
    coordinator: State<'_, Arc<RuntimeControls>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    slot: RuntimeSlot,
) -> Result<RuntimeSwitchStatusV1, CommandError> {
    coordinator
        .request(slot, &diagnostics)
        .await
        .map_err(|_| runtime_switch_error())?;
    coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())
}

#[tauri::command]
pub async fn app_runtime_switch_cancel(
    coordinator: State<'_, Arc<RuntimeControls>>,
) -> Result<RuntimeSwitchStatusV1, CommandError> {
    coordinator
        .cancel_pending()
        .await
        .map_err(|_| runtime_switch_error())?;
    coordinator
        .status()
        .await
        .map_err(|_| runtime_switch_error())
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelCapabilitiesResponse {
    platform: &'static str,
    android_api_level: Option<u32>,
    address_split_tunnel: bool,
    application_split_tunnel: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelStateResponse {
    available: bool,
    enabled: bool,
    mode: SplitTunnelMode,
    exclude_local_networks: bool,
    mandatory_excluded_packages: Vec<String>,
    suggested_name_fragments: Vec<String>,
    selected_packages: Vec<String>,
    address_rules: Vec<SplitTunnelAddressRule>,
    warning: Option<String>,
    capabilities: SplitTunnelCapabilitiesResponse,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAddressRulesResponse {
    state: SplitTunnelStateResponse,
    apply_issue: Option<CommandError>,
}

impl SavedAddressRulesResponse {
    fn new(saved: SavedSplitTunnelAddressRules, capabilities: TunnelCapabilities) -> Self {
        Self {
            state: split_tunnel_state_response(Some(saved.policy), capabilities, saved.warning),
            apply_issue: saved.apply_issue.map(CommandError::from_core),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelAddressRuleRequest {
    value: String,
    scope: SplitTunnelAddressRuleScope,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApplicationResponse {
    package_id: String,
    display_name: String,
    system: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelSelectedPackageRequest {
    package_id: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelSaveRequest {
    mode: SplitTunnelMode,
    exclude_local_networks: bool,
    selected_packages: Vec<SplitTunnelSelectedPackageRequest>,
}

impl From<SplitTunnelSaveRequest> for SplitTunnelSettingsUpdate {
    fn from(request: SplitTunnelSaveRequest) -> Self {
        Self {
            mode: request.mode,
            exclude_local_networks: request.exclude_local_networks,
            selected_packages: request
                .selected_packages
                .into_iter()
                .map(|package| SplitTunnelSelectedPackage {
                    package_id: package.package_id,
                    display_name: package.display_name,
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelSaveResponse {
    saved: bool,
    requires_reconnect_confirmation: bool,
    state: SplitTunnelStateResponse,
}

#[tauri::command]
pub async fn app_split_tunnel_state(
    application: State<'_, Arc<NativeApplication>>,
    split_tunnel_scheduler: State<'_, Arc<SplitTunnelScheduler>>,
) -> Result<SplitTunnelStateResponse, CommandError> {
    runtime_state_if_channel_open(|| application.runtime_channel_closed(), async {
        if cfg!(windows) {
            let epoch = application.start_cancellation_epoch();
            split_tunnel_scheduler.wait_for_startup_sync().await;
            application.check_start_cancellation(epoch)?;
        }
        #[cfg(target_os = "android")]
        let _ = split_tunnel_scheduler
            .synchronize(&application, false)
            .await;
        split_tunnel_state(&application).await
    })
    .await
}

#[tauri::command]
pub fn app_split_tunnel_installed_applications(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
) -> Result<Vec<InstalledApplicationResponse>, CommandError> {
    refresh_installed_applications(&app, &application)
}

#[tauri::command]
pub async fn app_split_tunnel_save(
    application: State<'_, Arc<NativeApplication>>,
    request: SplitTunnelSaveRequest,
    confirm_reconnect: bool,
) -> Result<SplitTunnelSaveResponse, CommandError> {
    let request = SplitTunnelSettingsUpdate::from(request);
    let reconnect = application
        .split_tunnel_settings_require_reconnect(&request)
        .await
        .map_err(CommandError::from)?;
    if reconnect && !confirm_reconnect {
        return Ok(SplitTunnelSaveResponse {
            saved: false,
            requires_reconnect_confirmation: true,
            state: split_tunnel_state(&application).await?,
        });
    }
    application
        .save_split_tunnel_settings(&request, now_unix())
        .await
        .map_err(CommandError::from)?;
    Ok(SplitTunnelSaveResponse {
        saved: true,
        requires_reconnect_confirmation: false,
        state: split_tunnel_state(&application).await?,
    })
}

#[tauri::command]
pub async fn app_split_tunnel_refresh(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    split_tunnel_scheduler: State<'_, Arc<SplitTunnelScheduler>>,
) -> Result<SplitTunnelStateResponse, CommandError> {
    refresh_installed_applications(&app, &application)?;
    split_tunnel_scheduler
        .synchronize(&application, true)
        .await?;
    split_tunnel_state(&application).await
}

#[tauri::command]
pub async fn app_split_tunnel_add_address_rule(
    application: State<'_, Arc<NativeApplication>>,
    request: SplitTunnelAddressRuleRequest,
) -> Result<SavedAddressRulesResponse, CommandError> {
    let request = SplitTunnelAddressRuleUpdate {
        value: request.value,
        scope: request.scope,
    };
    runtime_state_if_channel_open(|| application.runtime_channel_closed(), async {
        let capabilities = application.split_tunnel_capabilities().await?;
        application
            .add_split_tunnel_address_rule(&request, now_unix())
            .await
            .map(|saved| SavedAddressRulesResponse::new(saved, capabilities))
            .map_err(Into::into)
    })
    .await
}

#[tauri::command]
pub async fn app_split_tunnel_remove_address_rule(
    application: State<'_, Arc<NativeApplication>>,
    rule_id: i64,
    scope: SplitTunnelAddressRuleScope,
) -> Result<SavedAddressRulesResponse, CommandError> {
    runtime_state_if_channel_open(|| application.runtime_channel_closed(), async {
        let capabilities = application.split_tunnel_capabilities().await?;
        application
            .remove_split_tunnel_address_rule(rule_id, scope, now_unix())
            .await
            .map(|saved| SavedAddressRulesResponse::new(saved, capabilities))
            .map_err(Into::into)
    })
    .await
}

#[tauri::command]
pub async fn app_notifications(
    application: State<'_, Arc<NativeApplication>>,
    cursor: Option<i64>,
) -> Result<AppNotificationList, CommandError> {
    application
        .notifications(cursor, 30)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_notification_read(
    application: State<'_, Arc<NativeApplication>>,
    message_id: i64,
) -> Result<AppNotificationReadResponse, CommandError> {
    application
        .mark_notification_read(message_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_notifications_read_all(
    application: State<'_, Arc<NativeApplication>>,
) -> Result<AppNotificationReadResponse, CommandError> {
    application
        .mark_all_notifications_read()
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub async fn app_register_push_token(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    push_registration_scheduler: State<'_, Arc<PushRegistrationScheduler>>,
    token: String,
) -> Result<(), CommandError> {
    push_registration_scheduler
        .register_token(&app, &application, &token)
        .await
        .map_err(Into::into)
}

#[cfg(target_os = "android")]
pub(crate) fn clear_android_logout_quick_plan(
    app: &AppHandle,
    diagnostics: &AppDiagnostics,
    deadline: tokio::time::Instant,
) -> Result<(), nelomai_client_container::ipc::PrivateError> {
    use nelomai_client_container::ipc::PrivateError;
    // Rust Instant and SystemClock.elapsedRealtime have different origins.
    // Pass the service an absolute CLOCK_BOOTTIME deadline, including all
    // time spent waiting for dispatch to the Android looper.
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return Err(PrivateError::RecoveryRequired);
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let deadline_elapsed_ms =
        now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000 + remaining.as_millis() as u64;
    let app = app.clone();
    ANDROID_UI_START_STOP_COORDINATOR
        .clear_for_logout(&ANDROID_DESIRED_ACTIVE_PROJECTION, deadline, move || {
            // At most one JNI request can be outstanding, even after timeout.
            static IN_FLIGHT: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _active = IN_FLIGHT.try_lock().map_err(|_| PrivateError::Timeout)?;
            app.tunnel_android()
                .clear_logout_quick_plan(deadline_elapsed_ms)
                .map_err(|error| match error.rejection_code() {
                    Some("tunnel_service_timeout") => PrivateError::Timeout,
                    _ => PrivateError::RecoveryRequired,
                })
        })
        .inspect_err(|error| {
            let code = (*error == PrivateError::Timeout).then_some("quick_plan_clear_timeout");
            diagnostics.record_named("native.logout.quick_plan_clear_failed", None, None, code);
        })
}

#[tauri::command]
pub async fn app_logout(
    app: AppHandle,
    application: State<'_, Arc<NativeApplication>>,
    diagnostics: State<'_, Arc<AppDiagnostics>>,
    push_registration_scheduler: State<'_, Arc<PushRegistrationScheduler>>,
) -> Result<(), CommandError> {
    #[cfg(target_os = "android")]
    let logout_result =
        route_android_logout(push_registration_scheduler.logout(application.logout())).await;
    #[cfg(desktop)]
    let _uploads = diagnostics.suspend_uploads_for_logout();
    #[cfg(desktop)]
    let logout_result = Box::pin(route_desktop_logout(
        push_registration_scheduler.logout(application.logout()),
        cancel_desktop_connection_intent(&app),
        prepare_desktop_logout(&app, &application, &diagnostics),
    ))
    .await;
    #[cfg(all(not(desktop), not(target_os = "android")))]
    let logout_result = push_registration_scheduler
        .logout(application.logout())
        .await;
    #[cfg(not(target_os = "android"))]
    let quick_plan_result = app.tunnel_android().clear_quick_plan();
    #[cfg(not(target_os = "android"))]
    let background_result = app.tunnel_android().clear_background();
    #[cfg(target_os = "android")]
    if logout_result.is_err() {
        // The old runtime can still persist an intent using its cached scope.
        // Report EOF only after giving Logout a chance to do so.
        if application.runtime_channel_closed() {
            return Err(runtime_channel_closed_error());
        }
        // Wake the existing runtime worker to resume durable logout or cleanup.
        app.state::<Arc<crate::runtime_startup::RuntimeStartup>>()
            .request_recovery();
    }

    logout_result.map_err(CommandError::from)?;
    #[cfg(desktop)]
    diagnostics.clear_automatic_device();
    #[cfg(not(desktop))]
    let _ = &diagnostics;
    #[cfg(not(target_os = "android"))]
    if quick_plan_result.is_err() {
        return Err(CommandError::new(
            "quick_state_persist_failed",
            "Не удалось очистить данные быстрого подключения",
        ));
    }
    #[cfg(not(target_os = "android"))]
    background_result.map_err(|_| {
        CommandError::new(
            "background_storage_unavailable",
            "Не удалось очистить данные фонового подключения",
        )
    })?;
    Ok(())
}

#[cfg(desktop)]
async fn route_desktop_logout<E>(
    owner: impl std::future::Future<Output = Result<(), E>>,
    cancel: impl std::future::Future<Output = bool>,
    prepare: impl std::future::Future<Output = ()>,
) -> Result<(), E> {
    // Enter the protected owner before any scheduler/native/diagnostic waits.
    // A later helper retry cannot turn an owner physical-stop error into ACK.
    let result = owner.await;
    cancel.await;
    prepare.await;
    result
}

fn observe_and_schedule_update(
    application: Arc<NativeApplication>,
    updater: Arc<NativeUpdater>,
    bootstrap: &Bootstrap,
) {
    let _ = (application, bootstrap);
    tauri::async_runtime::spawn(async move {
        let _ = updater.refresh().await;
    });
}

fn schedule_push_registration(
    app: AppHandle,
    application: Arc<NativeApplication>,
    scheduler: Arc<PushRegistrationScheduler>,
) {
    tauri::async_runtime::spawn(async move {
        scheduler.synchronize(&app, &application).await;
    });
}

async fn split_tunnel_state(
    application: &NativeApplication,
) -> Result<SplitTunnelStateResponse, CommandError> {
    let epoch = application.start_cancellation_epoch();
    let capabilities = application
        .split_tunnel_capabilities()
        .await
        .map_err(CommandError::from)?;
    let warning = application.split_tunnel_warning().await;
    let policy = application
        .saved_split_tunnel_policy(capabilities.platform)
        .await
        .map_err(CommandError::from)?;
    application.check_start_cancellation(epoch)?;
    Ok(split_tunnel_state_response(policy, capabilities, warning))
}

fn split_tunnel_state_response(
    policy: Option<SplitTunnelPolicy>,
    capabilities: TunnelCapabilities,
    warning: Option<String>,
) -> SplitTunnelStateResponse {
    match policy {
        Some(policy) => SplitTunnelStateResponse {
            available: true,
            enabled: policy.enabled,
            mode: policy.mode,
            exclude_local_networks: policy.exclude_local_networks,
            mandatory_excluded_packages: policy.mandatory_excluded_packages,
            suggested_name_fragments: policy.suggested_name_fragments,
            selected_packages: policy.selected_packages,
            address_rules: policy.address_rules,
            warning,
            capabilities: capabilities.into(),
        },
        None => SplitTunnelStateResponse {
            available: false,
            enabled: false,
            mode: SplitTunnelMode::ExcludeSelected,
            exclude_local_networks: true,
            mandatory_excluded_packages: Vec::new(),
            suggested_name_fragments: Vec::new(),
            selected_packages: Vec::new(),
            address_rules: Vec::new(),
            warning,
            capabilities: capabilities.into(),
        },
    }
}

impl From<TunnelCapabilities> for SplitTunnelCapabilitiesResponse {
    fn from(capabilities: TunnelCapabilities) -> Self {
        Self {
            platform: match capabilities.platform {
                TunnelPlatform::Android => "android",
                TunnelPlatform::Windows => "windows",
                TunnelPlatform::Linux => "linux",
                TunnelPlatform::Macos => "macos",
                TunnelPlatform::Unknown => "unknown",
            },
            android_api_level: capabilities.android_api_level,
            address_split_tunnel: capabilities.address_split_tunnel,
            application_split_tunnel: capabilities.application_split_tunnel,
        }
    }
}

fn refresh_installed_applications(
    app: &AppHandle,
    application: &NativeApplication,
) -> Result<Vec<InstalledApplicationResponse>, CommandError> {
    let response = app.tunnel_android().installed_applications().map_err(|_| {
        CommandError::new(
            "installed_applications_unavailable",
            "Не удалось получить список приложений",
        )
    })?;
    application.set_split_tunnel_installed_packages(
        response
            .applications
            .iter()
            .map(|application| SplitTunnelSelectedPackage {
                package_id: application.package_id.clone(),
                display_name: application.display_name.clone(),
            })
            .collect(),
    );
    Ok(response
        .applications
        .into_iter()
        .map(|application| InstalledApplicationResponse {
            package_id: application.package_id,
            display_name: application.display_name,
            system: application.system,
        })
        .collect())
}

#[cfg(target_os = "macos")]
async fn schedule_startup_split_tunnel_refresh(
    _: AppHandle,
    _: Arc<NativeApplication>,
    _: Arc<AppDiagnostics>,
    scheduler: Arc<SplitTunnelScheduler>,
    _: Bootstrap,
) {
    // The background worker uses the same wake and native admission for a
    // bootstrap refresh as for a periodic refresh, including its wake retry.
    scheduler.startup_refresh.notify_one();
}

#[cfg(not(target_os = "macos"))]
async fn schedule_startup_split_tunnel_refresh(
    app: AppHandle,
    application: Arc<NativeApplication>,
    diagnostics: Arc<AppDiagnostics>,
    scheduler: Arc<SplitTunnelScheduler>,
    bootstrap: Bootstrap,
    #[cfg(target_os = "android")] ticket: AndroidUiStartTicket,
) {
    let wait_for_initial_policy = cfg!(windows)
        && application
            .cached_split_tunnel_policy()
            .is_ok_and(|policy| policy.is_none());
    let sync_scheduler = scheduler.clone();
    let sync = async move {
        #[cfg(target_os = "android")]
        {
            diagnostics.record_named("startup.application_inventory.scheduled", None, None, None);
            let inventory_app = app.clone();
            let inventory_application = application.clone();
            let inventory_diagnostics = diagnostics.clone();
            let inventory_refreshed = match tauri::async_runtime::spawn_blocking(move || {
                let started = Instant::now();
                match refresh_installed_applications(&inventory_app, &inventory_application) {
                    Ok(applications) => {
                        inventory_diagnostics.record_timed_named(
                            "startup.application_inventory.completed",
                            None,
                            None,
                            Some(&format!("applications={}", applications.len())),
                            started.elapsed(),
                        );
                        true
                    }
                    Err(error) => {
                        inventory_diagnostics.record_timed_named(
                            "startup.application_inventory.failed",
                            None,
                            None,
                            Some(error.code()),
                            started.elapsed(),
                        );
                        false
                    }
                }
            })
            .await
            {
                Ok(refreshed) => refreshed,
                Err(_) => {
                    diagnostics.record_named(
                        "startup.application_inventory.failed",
                        None,
                        None,
                        Some("worker_unavailable"),
                    );
                    false
                }
            };
            if !inventory_refreshed {
                return;
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = (&app, &diagnostics, &bootstrap);
        let synchronized = sync_scheduler.synchronize(&application, false).await;
        #[cfg(target_os = "android")]
        if synchronized.is_ok() {
            // A first login may have prepared a fallback before policy and
            // package inventory arrived. Refresh only future, unused plans.
            let _guard = ANDROID_BACKGROUND_PROVISION_GATE.lock().await;
            if let Err(error) =
                prepare_android_quick_plan(&app, &application, &bootstrap, ticket).await
            {
                diagnostics.record_named(
                    "background.quick_plan_refresh_failed",
                    None,
                    None,
                    Some(error.code()),
                );
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = synchronized;
    };
    scheduler
        .schedule_startup_sync(wait_for_initial_policy, sync)
        .await;
}

pub(crate) async fn refresh_installed_applications_before_start(
    app: &AppHandle,
    application: &NativeApplication,
    layer: Layer,
    route_mode: RouteMode,
) -> Result<(), ApplicationError> {
    if cfg!(windows) {
        let epoch = application.start_cancellation_epoch();
        app.state::<Arc<SplitTunnelScheduler>>()
            .wait_for_startup_sync()
            .await;
        application.check_start_cancellation(epoch)?;
    }
    let capabilities = application.split_tunnel_capabilities().await?;
    let policy = application.cached_split_tunnel_policy()?;
    let inventory_required = capabilities.application_split_tunnel
        && policy.as_ref().is_some_and(|policy| {
            split_tunnel_active(SplitTunnelContext {
                global_enabled: policy.enabled,
                platform: capabilities.platform,
                android_api_level: capabilities.android_api_level,
                layer,
                route_mode,
            })
        });
    if inventory_required {
        let applications = refresh_installed_applications(app, application).map_err(|_| {
            ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                code: "installed_applications_unavailable".to_string(),
                message: "Не удалось получить список приложений".to_string(),
                retry_after_seconds: None,
            }))
        })?;
        if applications.is_empty() {
            return Err(ApplicationError::Core(CoreError::Api(
                CoreApiError::Rejected {
                    code: "installed_applications_unavailable".to_string(),
                    message: "Не удалось получить список приложений".to_string(),
                    retry_after_seconds: None,
                },
            )));
        }
    } else {
        let _ = refresh_installed_applications(app, application);
    }
    Ok(())
}

fn update_command_error(error: String) -> CommandError {
    CommandError::new("update_failed", update_error_message(&error))
}

fn update_error_message(error: &str) -> &'static str {
    if error.contains("backend is unavailable") {
        "На этом устройстве обновление устанавливается вручную"
    } else if error.contains("install_permission_denied") {
        "Разрешите Nelomai устанавливать обновления и повторите попытку"
    } else if error.contains("preference") {
        "Не удалось сохранить настройки обновлений"
    } else {
        "Не удалось установить обновление"
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or_default()
}

#[cfg(target_os = "android")]
pub(crate) fn current_platform() -> Platform {
    Platform::Android
}

#[cfg(windows)]
pub(crate) fn current_platform() -> Platform {
    Platform::Windows
}

#[cfg(target_os = "macos")]
pub(crate) fn current_platform() -> Platform {
    Platform::Macos
}

#[cfg(target_os = "linux")]
pub(crate) fn current_platform() -> Platform {
    Platform::Linux
}

#[cfg(test)]
mod tests {
    #[cfg(desktop)]
    fn enabled_killswitch_test_store() -> (tempfile::TempDir, super::KillSwitchStore) {
        use super::{KillSwitchCommit, KillSwitchPreference, KillSwitchStore};

        let directory = tempfile::tempdir().unwrap();
        let store = KillSwitchStore::open(directory.path().join("killswitch.json")).unwrap();
        assert_eq!(
            store
                .set_if_current(
                    0,
                    KillSwitchPreference {
                        enabled: true,
                        disclosed: true
                    },
                    |_| {}
                )
                .unwrap(),
            KillSwitchCommit::Durable
        );
        (directory, store)
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_enable_failure_respects_stop_cancellation() {
        use super::{killswitch_enable_failure, ApplicationError, CoreError};
        use std::cell::Cell;

        for (error, current, should_stop) in [
            (CoreError::StartCancelled, true, false),
            (
                CoreError::Tunnel("desktop_killswitch_unavailable".into()),
                false,
                false,
            ),
            (
                CoreError::Tunnel("desktop_killswitch_unavailable".into()),
                true,
                true,
            ),
        ] {
            let vpn_running = Cell::new(true);
            let response =
                killswitch_enable_failure(ApplicationError::Core(error), current, async {
                    vpn_running.set(false);
                    Ok(None)
                })
                .await;
            assert_ne!(vpn_running.get(), should_stop, "{}", response.code());
            if !should_stop {
                assert_ne!(response.code(), "desktop_killswitch_enable_unconfirmed");
            }
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_failed_enable_identifies_committed_consent_and_keeps_the_explanation() {
        use super::{killswitch_enable_failure, ApplicationError, CommandError, CoreError};
        let arm_error = || CoreError::Tunnel("desktop_killswitch_unconfirmed".into());
        let before_commit = CommandError::from_core(arm_error());
        assert_eq!(before_commit.code(), "desktop_killswitch_unconfirmed");
        for refusal in [
            None,
            Some("stop_pending"),
            Some("desktop_killswitch_stop_unconfirmed"),
        ] {
            let reason =
                killswitch_enable_failure(ApplicationError::Core(arm_error()), true, async {
                    match refusal {
                        Some(code) => Err(CommandError::new(code, "Остановка ещё не подтверждена")),
                        None => Ok(None),
                    }
                })
                .await;
            assert_eq!(
                reason.code(),
                if refusal == Some("desktop_killswitch_stop_unconfirmed") {
                    "desktop_killswitch_stop_unconfirmed"
                } else {
                    "desktop_killswitch_enable_unconfirmed"
                }
            );
            assert_eq!(
                reason.message,
                if refusal.is_some() {
                    "Остановка ещё не подтверждена"
                } else {
                    &before_commit.message
                }
            );
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_disable_requiring_stop_preserves_vpn_until_confirmed() {
        use super::{
            commit_disabled_killswitch, disable_desktop_killswitch, ApplicationError, CoreError,
        };
        use std::cell::Cell;

        let (_directory, store) = enabled_killswitch_test_store();
        let stop_revision = store.stop_revision();
        let vpn_running = Cell::new(true);
        let enabled = Cell::new(true);
        let apply = || async {
            if vpn_running.get() {
                return Err(ApplicationError::Core(CoreError::Tunnel(
                    "desktop_killswitch_requires_stop".into(),
                )));
            }
            commit_disabled_killswitch(&store, stop_revision, |value| enabled.set(value))?;
            Ok(None)
        };
        let stop = || async {
            vpn_running.set(false);
            Ok(None)
        };

        let unconfirmed =
            disable_desktop_killswitch(&store, stop_revision, false, apply, stop).await;
        assert!(vpn_running.get());
        assert!(enabled.get());
        assert_eq!(
            unconfirmed.unwrap_err().code(),
            "killswitch_disable_confirmation_required"
        );

        assert!(matches!(
            disable_desktop_killswitch(&store, stop_revision, true, apply, stop).await,
            Ok(true)
        ));
        assert!(!vpn_running.get());
        assert!(!enabled.get());
        assert!(!store.get().enabled);
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_disable_rechecks_current_path_when_confirmation_arrives() {
        use super::{
            commit_disabled_killswitch, disable_desktop_killswitch, ApplicationError, CoreError,
        };
        use std::cell::Cell;

        let (_directory, store) = enabled_killswitch_test_store();
        let stop_revision = store.stop_revision();
        let path_healthy = Cell::new(false);
        let enabled = Cell::new(true);
        let apply = || async {
            if !path_healthy.get() {
                return Err(ApplicationError::Core(CoreError::Tunnel(
                    "desktop_killswitch_requires_stop".into(),
                )));
            }
            commit_disabled_killswitch(&store, stop_revision, |value| enabled.set(value))?;
            Ok(None)
        };
        let stop = || async { panic!("a healthy path must keep running") };

        let unconfirmed = disable_desktop_killswitch(&store, stop_revision, false, apply, stop)
            .await
            .unwrap_err();
        assert_eq!(
            unconfirmed.code(),
            "killswitch_disable_confirmation_required"
        );
        path_healthy.set(true);
        assert!(matches!(
            disable_desktop_killswitch(&store, stop_revision, true, apply, stop).await,
            Ok(false)
        ));
        assert!(!enabled.get());

        enabled.set(true);
        assert!(matches!(
            disable_desktop_killswitch(&store, stop_revision, false, apply, stop).await,
            Ok(false)
        ));
        assert!(!enabled.get());
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn desktop_stop_with_journal_failure_requires_a_native_receipt() {
        use super::{desktop_stop_with_fallback, ApplicationError, CommandError, CoreError};
        use std::cell::Cell;

        for confirmed in [true, false] {
            let forced = Cell::new(0);
            let result = desktop_stop_with_fallback(
                async { Err(ApplicationError::Core(CoreError::Storage)) },
                async {
                    forced.set(forced.get() + 1);
                    if confirmed {
                        Ok(())
                    } else {
                        Err(CommandError::new(
                            "desktop_killswitch_stop_unconfirmed",
                            "native shutdown was not confirmed",
                        ))
                    }
                },
            )
            .await;

            assert_eq!(forced.get(), 1);
            if confirmed {
                assert!(matches!(result, Ok(Ok(None))));
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "desktop_killswitch_stop_unconfirmed"
                );
            }
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_confirmed_disable_overtaken_by_user_stop_keeps_committed_preference() {
        use super::{
            commit_disabled_killswitch, disable_desktop_killswitch, ApplicationError, CommandError,
            CoreError, KillSwitchStore,
        };
        use std::cell::Cell;

        for internal_stop_succeeds in [true, false] {
            let (directory, store) = enabled_killswitch_test_store();
            let revision = store.stop_revision();
            let published = Cell::new(true);
            let apply_calls = Cell::new(0);
            let error = disable_desktop_killswitch(
                &store,
                revision,
                true,
                || async {
                    apply_calls.set(apply_calls.get() + 1);
                    if apply_calls.get() == 1 {
                        return Err(ApplicationError::Core(CoreError::Tunnel(
                            "desktop_killswitch_requires_stop".into(),
                        )));
                    }
                    commit_disabled_killswitch(&store, revision, |value| published.set(value))?;
                    Ok(None)
                },
                || async {
                    store.note_user_stop();
                    if internal_stop_succeeds {
                        Ok(None)
                    } else {
                        Err(CommandError::new(
                            "desktop_killswitch_stop_unconfirmed",
                            "failed Stop",
                        ))
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.code(),
                if internal_stop_succeeds {
                    "connection_intent_cancelled"
                } else {
                    "desktop_killswitch_stop_unconfirmed"
                }
            );
            assert_eq!(apply_calls.get(), 1);
            assert!(published.get());
            assert!(store.get().enabled);
            assert!(
                KillSwitchStore::open(directory.path().join("killswitch.json"))
                    .unwrap()
                    .get()
                    .enabled
            );
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_stopped_release_requires_explicit_confirmation_and_failed_stop() {
        use super::{finish_stopped_killswitch_disable, ApplicationError, CommandError, CoreError};

        let failed_stop = || {
            Err(CommandError::new(
                "desktop_killswitch_stop_unconfirmed",
                "failed Stop",
            ))
        };
        for (result, confirmed, expected) in [
            (Ok(false), true, None),
            (
                failed_stop(),
                false,
                Some("desktop_killswitch_stop_unconfirmed"),
            ),
            (
                Err(CommandError::new(
                    "connection_intent_cancelled",
                    "cancelled",
                )),
                true,
                Some("connection_intent_cancelled"),
            ),
        ] {
            let result = finish_stopped_killswitch_disable(result, confirmed, async {
                panic!("the recovery release must only follow a confirmed, failed Stop")
            })
            .await;
            assert_eq!(result.as_ref().err().map(CommandError::code), expected);
        }
        assert!(matches!(
            finish_stopped_killswitch_disable(failed_stop(), true, async { Ok(()) }).await,
            Ok(true)
        ));
        let error = finish_stopped_killswitch_disable(failed_stop(), true, async {
            Err(ApplicationError::Core(CoreError::StartCancelled))
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), "connection_intent_cancelled");
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_failed_restoration_stops_only_the_current_disable_operation() {
        use super::{finish_failed_killswitch_disable, CommandError};

        let failed_restore = || {
            CommandError::new(
                "desktop_killswitch_restore_unconfirmed",
                "failed to restore the prior protection",
            )
        };
        for (error, current) in [
            (
                CommandError::new("desktop_killswitch_unconfirmed", "native reply was lost"),
                true,
            ),
            (failed_restore(), false),
        ] {
            let expected = error.code().to_owned();
            let actual = finish_failed_killswitch_disable(Err(error), current, async {
                panic!("generic or superseded errors must not stop the tunnel")
            })
            .await
            .unwrap_err();
            assert_eq!(actual.code(), expected);
        }

        let stopped = std::cell::Cell::new(false);
        let error = finish_failed_killswitch_disable(Err(failed_restore()), true, async {
            stopped.set(true);
            Ok(None)
        })
        .await
        .unwrap_err();
        assert!(stopped.get());
        assert_eq!(error.code(), "desktop_killswitch_restore_unconfirmed");

        let error = finish_failed_killswitch_disable(Err(failed_restore()), true, async {
            Err(CommandError::new(
                "desktop_killswitch_stop_unconfirmed",
                "cleanup still pending",
            ))
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), "desktop_killswitch_stop_unconfirmed");
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_unconfirmed_healthy_disable_cannot_commit_after_user_stop() {
        use super::{commit_disabled_killswitch, disable_desktop_killswitch, KillSwitchStore};
        use std::cell::Cell;

        let (directory, store) = enabled_killswitch_test_store();
        let revision = store.stop_revision();
        let published = Cell::new(true);
        let error = disable_desktop_killswitch(
            &store,
            revision,
            false,
            || async {
                store.note_user_stop();
                commit_disabled_killswitch(&store, revision, |value| published.set(value))?;
                Ok(None)
            },
            || async { panic!("a healthy path must keep running") },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "connection_intent_cancelled");
        assert!(published.get());
        assert!(store.get().enabled);
        assert!(
            KillSwitchStore::open(directory.path().join("killswitch.json"))
                .unwrap()
                .get()
                .enabled
        );
    }

    #[test]
    fn retired_native_start_is_presented_as_cancellation_without_hiding_other_failures() {
        use nelomai_client_core::CoreError;

        for (native, expected) in [
            ("tunnel_start_cancelled", "connection_intent_cancelled"),
            ("tunnel_start_timeout", "tunnel_start_timeout"),
            ("tunnel_handshake_timeout", "tunnel_handshake_timeout"),
            ("unknown_native_failure", "tunnel_failed"),
        ] {
            let error = super::CommandError::from_core(CoreError::Tunnel(native.into()));
            assert_eq!(error.code(), expected, "native error: {native}");
        }
    }

    fn support_records(directory: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(directory.join("application.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn support_sign_in_failure_records_native_start_cancelled_without_changing_presentation() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = crate::diagnostics::AppDiagnostics::new(
            directory.path().into(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let error = super::diagnose_sign_in_failure(
            nelomai_client_application::ApplicationError::Core(
                nelomai_client_core::CoreError::StartCancelled,
            ),
            &diagnostics,
        );
        assert_eq!(error.code(), "connection_intent_cancelled");
        assert_eq!(error.message, "Подключение отменено");
        let records = support_records(directory.path());
        let record = records
            .iter()
            .find(|record| record["kind"] == "native.sign_in.login_failed")
            .unwrap();
        assert_eq!(record["code"], "core_start_cancelled");
    }

    #[test]
    fn support_sign_in_failure_never_logs_server_error_codes_or_messages() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = crate::diagnostics::AppDiagnostics::new(
            directory.path().into(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let error = super::diagnose_sign_in_failure(
            nelomai_client_application::ApplicationError::Api(
                nelomai_client_core::CoreApiError::Rejected {
                    code: "password_secret".into(),
                    message: "support-code-secret".into(),
                    retry_after_seconds: None,
                },
            ),
            &diagnostics,
        );
        assert_eq!(error.code(), "password_secret"); // Presentation remains unchanged.
        let log = std::fs::read_to_string(directory.path().join("application.jsonl")).unwrap();
        assert!(!log.contains("password_secret"));
        assert!(!log.contains("support-code-secret"));
        assert!(support_records(directory.path())
            .iter()
            .any(|record| record["code"] == "api_rejected"));
    }

    #[test]
    fn support_private_login_records_distinct_causes_and_stages_in_report_log() {
        use nelomai_client_container::ipc::{PrivateError, PrivateLoginStage};
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = crate::diagnostics::AppDiagnostics::new(
            directory.path().into(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        for (stage, error, event, code) in [
            (
                PrivateLoginStage::State,
                PrivateError::Closed,
                "native.sign_in.private_state_failed",
                "private_closed",
            ),
            (
                PrivateLoginStage::Request,
                PrivateError::Closed,
                "native.sign_in.private_request_failed",
                "private_closed",
            ),
            (
                PrivateLoginStage::Request,
                PrivateError::Cancelled,
                "native.sign_in.private_request_failed",
                "private_cancelled",
            ),
            (
                PrivateLoginStage::Admission,
                PrivateError::Cancelled,
                "native.sign_in.private_admission_failed",
                "private_cancelled",
            ),
            (
                PrivateLoginStage::Response,
                PrivateError::Protocol,
                "native.sign_in.private_response_failed",
                "private_protocol",
            ),
        ] {
            super::record_private_login_failure(&diagnostics, stage, error);
            let records = support_records(directory.path());
            let last = records.last().unwrap();
            assert_eq!(last["kind"], event);
            assert_eq!(last["code"], code);
        }
        assert_eq!(support_records(directory.path()).len(), 6); // Startup + five diagnostic failures.
    }

    #[test]
    fn support_private_stage_observation_preserves_success_and_exact_error() {
        use super::{observe_private_auth_result, SupportAuthStage};
        use nelomai_client_container::ipc::PrivateError;
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = crate::diagnostics::AppDiagnostics::new(
            directory.path().into(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        assert_eq!(
            observe_private_auth_result(Ok(42), &diagnostics, SupportAuthStage::Recover),
            Ok(42)
        );
        for (stage, error, event, code) in [
            (
                SupportAuthStage::Recover,
                PrivateError::RefreshPending,
                "startup.auth_recovery.failed",
                "private_refresh_pending",
            ),
            (
                SupportAuthStage::Provision,
                PrivateError::Cancelled,
                "background.provision_owner_failed",
                "private_cancelled",
            ),
            (
                SupportAuthStage::SignInRuntimeReady,
                PrivateError::RecoveryRequired,
                "native.sign_in.runtime_ready_failed",
                "private_recovery_required",
            ),
        ] {
            assert_eq!(
                observe_private_auth_result::<()>(Err(error), &diagnostics, stage),
                Err(error)
            );
            assert!(support_records(directory.path())
                .iter()
                .any(|record| record["kind"] == event && record["code"] == code));
        }
        assert_eq!(support_records(directory.path()).len(), 4); // Startup + three actual failures only.
    }

    #[test]
    fn prepared_quick_plan_keeps_legacy_available_without_recovery_capability() {
        let original: nelomai_contracts::Bootstrap = serde_json::from_str(include_str!(
            "../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        for state in ["absent", "disabled", "expired", "invalid_revision"] {
            let mut bootstrap = original.clone();
            match state {
                "absent" => bootstrap.capabilities = None,
                "disabled" => {
                    bootstrap
                        .capabilities
                        .as_mut()
                        .unwrap()
                        .connection_intent_recovery_v1 = false
                }
                "invalid_revision" => bootstrap.capabilities.as_mut().unwrap().revision = 0,
                _ => {
                    bootstrap.capabilities.as_mut().unwrap().expires_at =
                        "1970-01-01T00:00:00Z".into()
                }
            }
            for reserve in [false, true] {
                let request = super::quick_plan_preparation(
                    &bootstrap,
                    crate::preferences::AppPreferences {
                        use_reserve_connection: reserve,
                        ..Default::default()
                    },
                    nelomai_contracts::EgressMode::Ipv4,
                    Default::default(),
                    1_000,
                );
                let wire = serde_json::to_value(request).unwrap();
                assert!(wire["reserveEnabled"].is_null(), "{state}: {wire}");
            }
        }
    }

    #[test]
    fn quick_plan_preparation_uses_current_defaults_without_copying_a_lease() {
        let bootstrap: nelomai_contracts::Bootstrap = serde_json::from_str(include_str!(
            "../../contracts/fixtures/valid/bootstrap.json"
        ))
        .unwrap();
        let request = super::quick_plan_preparation(
            &bootstrap,
            crate::preferences::AppPreferences {
                use_reserve_connection: true,
                ..Default::default()
            },
            nelomai_contracts::EgressMode::Ipv4,
            Default::default(),
            1_000,
        );
        assert_eq!(request.device_id, bootstrap.device.id);
        assert!(request.connection.lease_id.is_empty());
        assert_eq!(request.reserve_enabled, Some(true));
        let wire = serde_json::to_value(request).unwrap();
        assert!(wire.get("configuration").is_none());
        assert!(wire.get("token").is_none());
    }

    #[test]
    fn android_start_dispatch_preserves_only_the_known_cleanup_rejection() {
        let pending = super::android_start_dispatch_error(Some("connection_cleanup_pending"));
        assert_eq!(pending.code(), "connection_cleanup_pending");
        assert_eq!(
            pending.message,
            "Завершается очистка предыдущей попытки подключения. Повторите запуск позже"
        );
        for unknown in [
            None,
            Some(""),
            Some("private-token"),
            Some("connection_cleanup_pending: secret"),
        ] {
            let error = super::android_start_dispatch_error(unknown);
            assert_eq!(error.code(), "android_service_dispatch_unavailable");
            assert_eq!(
                error.message,
                "Не удалось передать намерение службе подключения"
            );
        }
    }

    #[test]
    fn start_preflight_failure_records_stage_and_safe_code_not_error_message() {
        for code in [
            "connection_intent_cancelled",
            "private_timeout",
            "auth_refresh_pending",
            "quick_plan_preparation_failed",
            "runtime_channel_closed",
        ] {
            assert_eq!(super::safe_start_preflight_code(code), code);
        }
        assert_eq!(
            super::safe_start_preflight_code("unknown private detail"),
            "other"
        );
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = crate::diagnostics::AppDiagnostics::new(
            directory.path().to_owned(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        super::record_start_preflight_failure(
            &diagnostics,
            "bootstrap",
            &super::CommandError::new("temporarily_unavailable", "secret response"),
        );
        super::record_start_preflight_failure(
            &diagnostics,
            "background_provision",
            &super::CommandError::new("private_recovery_required", "secret response"),
        );
        super::record_start_preflight_failure(
            &diagnostics,
            "status",
            &super::CommandError::new("private-token", "secret response"),
        );
        super::record_start_preflight_failure(
            &diagnostics,
            "dispatch",
            &super::CommandError::new("connection_cleanup_pending", "secret response"),
        );
        let logs: String = std::fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_file())
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .collect();
        assert!(logs.contains("connection.start.background_provision_failed"));
        assert!(logs.contains("private_recovery_required"));
        assert!(logs.contains("connection.start.bootstrap_failed"));
        assert!(logs.contains("temporarily_unavailable"));
        assert!(logs.contains("connection.start.status_failed"));
        assert!(logs.contains("connection.start.dispatch_failed"));
        assert!(logs.contains("connection_cleanup_pending"));
        assert!(!logs.contains("secret response"));
        assert!(!logs.contains("private-token"));
    }

    #[test]
    fn runtime_readiness_transients_request_startup_retry_without_relogin() {
        use nelomai_client_container::ipc::PrivateError;
        for error in [
            PrivateError::RecoveryRequired,
            PrivateError::Timeout,
            PrivateError::Service,
        ] {
            assert_eq!(
                runtime_readiness_error(error).code,
                "runtime_startup_pending",
                "{error:?}"
            );
        }
        assert_eq!(
            runtime_readiness_error(PrivateError::RefreshPending).code,
            "auth_refresh_pending"
        );
    }

    #[test]
    fn runtime_readiness_does_not_mask_definitive_or_ambiguous_auth_failures() {
        use nelomai_client_container::ipc::PrivateError;
        for error in [
            PrivateError::Closed,
            PrivateError::RefreshRejected,
            PrivateError::Protocol,
            PrivateError::Cancelled,
            PrivateError::OutcomeUnknown,
            PrivateError::AccessUnavailable,
        ] {
            assert_eq!(
                runtime_readiness_error(error).code,
                "auth_recovery_required",
                "{error:?}"
            );
        }
    }

    #[test]
    fn runtime_selection_boolean_maps_only_to_the_verified_slot_enum() {
        assert_eq!(runtime_slot_for_selection(false), RuntimeSlot::Latest);
        assert_eq!(runtime_slot_for_selection(true), RuntimeSlot::Stable);
    }

    #[tokio::test]
    async fn android_quick_plan_dispatch_is_ordered_with_clear_but_reply_is_not() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let ticket = coordinator.start_ticket();
        let (ack, reply) = tokio::sync::oneshot::channel::<()>();
        let events = std::cell::RefCell::new(Vec::new());
        let publish = coordinator.publish_quick_plan(ticket, async {
            // The first poll queues JNI. Clear cannot pass between admission and enqueue.
            assert!(coordinator.side_effect_gate.try_lock().is_err());
            events.borrow_mut().push("prepare");
            reply.await.unwrap();
            Ok(())
        });
        tokio::pin!(publish);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                std::future::Future::poll(publish.as_mut(), cx).is_pending()
            ))
            .await
        );
        assert!(coordinator.side_effect_gate.try_lock().is_ok());
        coordinator.dispatch_projected_clear(|| events.borrow_mut().push("clear"));
        ack.send(()).unwrap();
        assert!(publish.await.is_ok());
        assert_eq!(*events.borrow(), ["prepare", "clear"]);

        // The opposite order must reject the stale write, even on first poll.
        let stale = coordinator.publish_quick_plan(coordinator.start_ticket(), async {
            panic!("dispatched a plan from before unbind")
        });
        coordinator.dispatch_projected_clear(|| ());
        assert!(stale.await.is_err());
        assert!(coordinator
            .publish_quick_plan(coordinator.start_ticket(), async {
                events.borrow_mut().push("new");
                Ok(())
            })
            .await
            .is_ok());
        assert_eq!(*events.borrow(), ["prepare", "clear", "new"]);
    }

    #[tokio::test]
    async fn android_delayed_bootstrap_cannot_provision_after_unbind() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let (ticket, ()) = coordinator
            .bootstrap_with_ticket(async {
                coordinator.dispatch_projected_clear(|| ());
            })
            .await;
        assert!(coordinator.ensure_current(ticket).is_err());
        let (current, ()) = coordinator.bootstrap_with_ticket(async {}).await;
        assert!(coordinator.ensure_current(current).is_ok());
    }

    #[test]
    fn background_provision_stops_after_cancel_or_logout() {
        for code in [
            "private_cancelled",
            "private_recovery_required",
            "private_closed",
            "private_outcome_unknown",
            "connection_intent_cancelled",
            "private_access_unavailable",
        ] {
            assert!(!retry_background_provision(code));
        }
        for error in [
            CommandError::from_core(CoreError::Storage),
            CommandError::from_core(CoreError::Tunnel("android_probe_failed".into())),
            CommandError::new("private_timeout", "timeout"),
        ] {
            assert!(retry_background_provision(error.code()), "{}", error.code());
        }
        let coordinator = AndroidUiStartStopCoordinator::new();
        let ticket = coordinator.start_ticket();
        coordinator.dispatch_projected_clear(|| ());
        assert!(coordinator.ensure_current(ticket).is_err());
    }

    #[tokio::test]
    async fn android_retries_settled_provision_after_slow_transport_timeout() {
        let calls = std::cell::Cell::new(0);
        retry_start_provision(
            || async {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    return Err(CommandError::new(
                        "private_timeout",
                        "transport unavailable",
                    ));
                }
                Ok(())
            },
            || Ok(()),
        )
        .await
        .unwrap_or_else(|e| panic!("unexpected failure: {}", e.code()));
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn android_retries_only_transient_provision_and_only_before_start() {
        use std::cell::Cell;
        for (code, cancelled, persistent, expected) in [
            ("private_timeout", false, false, 2),
            ("private_timeout", false, true, 2),
            ("private_timeout", true, false, 1),
            ("private_cancelled", false, false, 1),
            ("private_closed", false, false, 1),
            ("private_outcome_unknown", false, false, 1),
            ("private_recovery_required", false, false, 1),
        ] {
            let calls = Cell::new(0);
            let result = retry_start_provision(
                || async {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 || persistent {
                        Err(CommandError::new(code, "test"))
                    } else {
                        Ok(())
                    }
                },
                || {
                    if cancelled {
                        Err(CommandError::new("connection_intent_cancelled", "test"))
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
            assert_eq!(calls.get(), expected);
            assert_eq!(result.is_ok(), expected == 2 && !persistent);
            if cancelled {
                assert_eq!(result.unwrap_err().code(), "connection_intent_cancelled");
            }
        }
    }

    #[tokio::test]
    async fn android_start_recovers_once_before_dispatch_and_respects_stop() {
        use std::cell::Cell;
        for stop in ["before", "during", "never"] {
            let attempts = Cell::new(0);
            let recovered = Cell::new(false);
            let cancelled = Cell::new(stop == "before");
            let result = android_start_bootstrap(
                || async {
                    attempts.set(attempts.get() + 1);
                    if recovered.get() {
                        Ok(42)
                    } else {
                        Err(ApplicationError::Core(CoreError::AuthRecoveryRequired))
                    }
                },
                || {
                    if cancelled.get() {
                        Err(ApplicationError::Core(CoreError::StartCancelled))
                    } else {
                        Ok(())
                    }
                },
                async {
                    cancelled.set(stop == "during");
                    tokio::task::yield_now().await;
                    recovered.set(true);
                    Ok(())
                },
            )
            .await;
            assert_eq!(recovered.get(), stop != "before");
            if stop == "never" {
                assert_eq!(result.ok(), Some(42));
                assert_eq!(attempts.get(), 2);
            } else {
                assert_eq!(result.err().unwrap().code, "connection_intent_cancelled");
                assert_eq!(attempts.get(), 1);
            }
        }
    }

    #[tokio::test]
    async fn android_start_never_recovers_an_ordinary_rejection_or_loops_on_a_fence() {
        use std::cell::Cell;
        for error in [
            CoreError::Api(CoreApiError::Retryable),
            CoreError::SignedOut,
            CoreError::Api(CoreApiError::Unauthorized),
            CoreError::AuthenticationOutcomeUnknown,
        ] {
            let first = Cell::new(Some(error));
            let result = android_start_bootstrap(
                || std::future::ready(Err::<(), _>(ApplicationError::Core(first.take().unwrap()))),
                || Ok(()),
                async { panic!("must not recover a rejected login") },
            )
            .await;
            assert!(result.is_err());
        }
        let attempts = Cell::new(0);
        let result = android_start_bootstrap(
            || async {
                attempts.set(attempts.get() + 1);
                Err::<(), _>(ApplicationError::Core(CoreError::AuthRecoveryRequired))
            },
            || Ok(()),
            async { Ok(()) },
        )
        .await;
        assert_eq!(result.err().unwrap().code, "auth_recovery_required");
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test]
    async fn android_startup_confirmed_logout_skips_auth_recovery() {
        use std::cell::Cell;

        let recovery_attempted = Cell::new(false);
        let bootstrap_attempted = Cell::new(false);
        let result = route_android_startup_recovery(
            ApplicationError::Core(CoreError::SignedOut),
            async {
                recovery_attempted.set(true);
                Err(nelomai_client_container::ipc::PrivateError::Cancelled)
            },
            async {
                bootstrap_attempted.set(true);
                Ok::<_, ApplicationError>(())
            },
        )
        .await;
        assert_eq!(
            result.err().map(|error| error.code).as_deref(),
            Some("signed_out")
        );
        assert!(!recovery_attempted.get());
        assert!(!bootstrap_attempted.get());
    }

    #[tokio::test]
    async fn android_startup_http_unauthorized_uses_ordinary_bootstrap() {
        use std::cell::Cell;

        for ordinary_result in [Ok(42), Err(CoreError::SignedOut)] {
            let completed = ordinary_result.is_ok();
            let recovery_attempted = Cell::new(false);
            let ordinary_attempts = Cell::new(0);
            let result = route_android_startup_recovery(
                ApplicationError::Core(CoreError::Api(CoreApiError::Unauthorized)),
                async {
                    recovery_attempted.set(true);
                    Ok(())
                },
                async {
                    ordinary_attempts.set(ordinary_attempts.get() + 1);
                    ordinary_result.map_err(Into::into)
                },
            )
            .await;
            if completed {
                assert_eq!(result.ok(), Some(42));
            } else {
                assert_eq!(
                    result.err().map(|error| error.code).as_deref(),
                    Some("signed_out")
                );
            }
            assert!(!recovery_attempted.get());
            assert_eq!(ordinary_attempts.get(), 1);
        }
    }

    #[tokio::test]
    async fn android_startup_owner_rejection_never_falls_through_after_logout_or_access_expiry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for rejection in [
            nelomai_client_container::ipc::PrivateError::Cancelled,
            nelomai_client_container::ipc::PrivateError::AccessUnavailable,
        ] {
            let fallbacks = AtomicUsize::new(0);
            let result = route_android_startup_recovery(
                ApplicationError::Core(CoreError::AuthRecoveryRequired),
                async { Err(rejection) },
                async {
                    fallbacks.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ApplicationError>(42)
                },
            )
            .await;
            assert!(result.is_err());
            assert_eq!(fallbacks.load(Ordering::SeqCst), 0);
        }
        let entered = AtomicUsize::new(0);
        let result = route_android_startup_recovery(
            ApplicationError::Core(CoreError::Api(CoreApiError::Retryable)),
            async {
                entered.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            async {
                entered.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ApplicationError>(42)
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(entered.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn android_startup_known_refusal_can_retry_ordinary_bootstrap() {
        use nelomai_client_container::ipc::PrivateError;
        for recovery in [Ok(()), Err(PrivateError::RecoveryRequired)] {
            let result = route_android_startup_recovery(
                ApplicationError::Core(CoreError::AuthRecoveryRequired),
                async { recovery },
                async { Ok::<_, ApplicationError>(42) },
            )
            .await;
            assert_eq!(result.ok(), Some(42));
        }
    }

    #[tokio::test]
    async fn android_startup_owner_errors_keep_retryability_without_ordinary_auth_fallback() {
        use nelomai_client_container::ipc::PrivateError;
        use std::sync::atomic::{AtomicUsize, Ordering};
        for (failure, expected) in [
            (PrivateError::Timeout, "temporarily_unavailable"),
            (PrivateError::Service, "temporarily_unavailable"),
            (PrivateError::RefreshPending, "temporarily_unavailable"),
            (PrivateError::Closed, "runtime_channel_closed"),
            (PrivateError::Protocol, "auth_recovery_required"),
            (PrivateError::RefreshRejected, "auth_recovery_required"),
            (
                PrivateError::OutcomeUnknown,
                "authentication_outcome_unknown",
            ),
        ] {
            let fallbacks = AtomicUsize::new(0);
            let result = route_android_startup_recovery(
                ApplicationError::Core(CoreError::AuthRecoveryRequired),
                async { Err(failure) },
                async {
                    fallbacks.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ApplicationError>(42)
                },
            )
            .await;
            assert_eq!(result.err().map(|error| error.code), Some(expected.into()));
            assert_eq!(fallbacks.load(Ordering::SeqCst), 0);
        }
    }
    use super::*;
    use nelomai_contracts::{ApiVersion, LeaseStatus, PeerBinding};

    #[tokio::test]
    async fn login_owner_eof_is_not_an_account_recovery_request() {
        use nelomai_client_container::{host::HostRequestV1, ipc::PrivateError};
        use nelomai_client_core::RuntimeAuthProvider;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;
        // Closed before dispatch, EOF during password Login, EOF at the
        // subsequent ready admission. Both IPC waits use the real client.
        for stage in 0..3 {
            let (owner, mut peer) = crate::runtime_control::tests::private_peer();
            let disconnect = tokio::spawn(async move {
                if stage != 0 {
                    peer.read_u8().await.unwrap();
                }
                drop(peer);
            });
            if stage == 0 {
                tokio::time::timeout(std::time::Duration::from_secs(1), async {
                    while !owner.is_channel_closed() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            let logins = AtomicUsize::new(0);
            let admissions = AtomicUsize::new(0);
            let result = route_runtime_login(
                || owner.is_channel_closed(),
                async {
                    logins.fetch_add(1, Ordering::SeqCst);
                    if stage == 2 {
                        return Ok(42);
                    } // Isolate EOF in post-login admission.
                    owner
                        .login(nelomai_client_api::RuntimeLogin {
                            login: "synthetic".into(),
                            password: "synthetic".into(),
                            device_name: "synthetic".into(),
                        })
                        .await
                        .map(|_| 42)
                        .map_err(ApplicationError::Core)
                },
                async {
                    admissions.fetch_add(1, Ordering::SeqCst);
                    match owner.owner_request(HostRequestV1::RuntimeReady).await? {
                        nelomai_client_container::host::HostResponseV1::Done => Ok(()),
                        _ => Err(PrivateError::Protocol),
                    }
                },
            )
            .await;
            disconnect.await.unwrap();
            assert_eq!(
                result.unwrap_err().code(),
                "runtime_channel_closed",
                "stage {stage}"
            );
            assert_eq!(logins.load(Ordering::SeqCst), usize::from(stage != 0));
            assert_eq!(admissions.load(Ordering::SeqCst), usize::from(stage == 2));
        }
    }

    #[tokio::test]
    async fn login_account_rejection_keeps_its_code_and_does_not_run_ready_admission() {
        use nelomai_client_container::ipc::{
            read_frame, write_frame, AuthRequestV1, AuthResponseV1, FrameV1, MessageV1,
        };
        use nelomai_client_core::RuntimeAuthProvider;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (owner, mut peer) = crate::runtime_control::tests::private_peer();
        let release = Arc::new(tokio::sync::Notify::new());
        let shutdown = release.clone();
        let server = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
            let state = read_frame(&mut peer, deadline).await.unwrap();
            assert!(matches!(
                state.message,
                MessageV1::Request(AuthRequestV1::State)
            ));
            write_frame(
                &mut peer,
                FrameV1::new(
                    state.id,
                    MessageV1::Response(AuthResponseV1::State {
                        stamp: serde_json::from_value(
                            serde_json::json!({"epoch":1,"family":"synthetic","identity":null}),
                        )
                        .unwrap(),
                        state: nelomai_client_api::RuntimeAuthState::LoggedOut,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            let login = read_frame(&mut peer, deadline).await.unwrap();
            assert!(matches!(
                login.message,
                MessageV1::Request(AuthRequestV1::Login {
                    supports_login_rejection: true,
                    ..
                })
            ));
            write_frame(
                &mut peer,
                FrameV1::new(
                    login.id,
                    MessageV1::Response(AuthResponseV1::LoginRejected {
                        reason: nelomai_client_api::LoginRejection::InvalidCredentials,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            shutdown.notified().await;
        });
        let admitted = AtomicBool::new(false);
        let result = route_runtime_login(
            || owner.is_channel_closed(),
            async {
                owner
                    .login(nelomai_client_api::RuntimeLogin {
                        login: "synthetic".into(),
                        password: "synthetic".into(),
                        device_name: "synthetic".into(),
                    })
                    .await
                    .map_err(ApplicationError::Core)
            },
            async {
                admitted.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert_eq!(result.unwrap_err().code(), "invalid_credentials");
        assert!(!owner.is_channel_closed());
        assert!(!admitted.load(Ordering::SeqCst));
        release.notify_one();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn bootstrap_owner_eof_is_not_an_account_recovery_request() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncReadExt;
        let (owner, mut peer) = crate::runtime_control::tests::private_peer();
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().join("diagnostics"),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let launched = Arc::new(AtomicBool::new(false));
        let count = launched.clone();
        let startup = crate::runtime_startup::RuntimeStartup::new(move || {
            count.store(true, Ordering::SeqCst);
        });
        let disconnect = tokio::spawn(async move {
            peer.read_u8().await.unwrap();
            drop(peer);
        });
        let polled = AtomicBool::new(false);
        let result = route_runtime_bootstrap(&owner, &startup, &diagnostics, async {
            polled.store(true, Ordering::SeqCst);
            Ok::<_, CommandError>(42)
        })
        .await;
        disconnect.await.unwrap();
        assert_eq!(result.unwrap_err().code, "runtime_channel_closed");
        assert!(!launched.load(Ordering::SeqCst));
        assert!(!polled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn bootstrap_preserves_account_errors_only_while_owner_channel_is_open() {
        use nelomai_client_container::ipc::{
            read_frame, write_frame, AuthResponseV1, FrameV1, MessageV1,
        };
        use nelomai_client_core::RuntimeAuthProvider;
        for close_after_ready in [false, true] {
            let (owner, mut peer) = crate::runtime_control::tests::private_peer();
            let directory = tempfile::tempdir().unwrap();
            let diagnostics = AppDiagnostics::new(
                directory.path().join("diagnostics"),
                crate::resource_usage::ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            let release = Arc::new(tokio::sync::Notify::new());
            let shutdown = release.clone();
            let server = tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                let request = read_frame(&mut peer, deadline).await.unwrap();
                write_frame(
                    &mut peer,
                    FrameV1::new(
                        request.id,
                        MessageV1::Response(AuthResponseV1::Owner {
                            response: nelomai_client_container::host::HostResponseV1::Done,
                        }),
                    ),
                    deadline,
                )
                .await
                .unwrap();
                shutdown.notified().await;
            });
            let startup = crate::runtime_startup::RuntimeStartup::new(|| {});
            let result = route_runtime_bootstrap(&owner, &startup, &diagnostics, async {
                if close_after_ready {
                    release.notify_one();
                    tokio::time::timeout(std::time::Duration::from_secs(1), async {
                        while !owner.is_channel_closed() {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                }
                Err::<(), _>(CommandError::from_core(CoreError::AuthRecoveryRequired))
            })
            .await;
            assert_eq!(
                result.unwrap_err().code,
                if close_after_ready {
                    "runtime_channel_closed"
                } else {
                    "auth_recovery_required"
                }
            );
            release.notify_one();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn nlm071_state_command_rejects_closed_owner_before_and_after_polling() {
        use std::cell::Cell;
        let closed = Cell::new(true);
        let polled = Cell::new(false);
        let result = runtime_state_if_channel_open(|| closed.get(), async {
            polled.set(true);
            Ok(42)
        })
        .await;
        assert_eq!(result.unwrap_err().code, "runtime_channel_closed");
        assert!(!polled.get(), "closed owner must not be polled again");

        closed.set(false);
        let result = runtime_state_if_channel_open(|| closed.get(), async {
            closed.set(true);
            Ok(42)
        })
        .await;
        assert_eq!(
            result.unwrap_err().code,
            "runtime_channel_closed",
            "an in-flight green reply cannot survive owner closure"
        );

        closed.set(false);
        let result = runtime_state_if_channel_open(|| closed.get(), async {
            Err::<(), _>(CommandError::new("temporarily_unavailable", "network"))
        })
        .await;
        assert_eq!(result.unwrap_err().code, "temporarily_unavailable");
        assert!(matches!(
            runtime_state_if_channel_open(|| false, async { Ok(42) }).await,
            Ok(42)
        ));
    }

    #[tokio::test]
    async fn login_eof_overrides_cancel_and_auth_recovery_but_keeps_open_channel_errors() {
        use std::cell::Cell;
        for error in [
            CommandError::from_core(CoreError::StartCancelled),
            CommandError::from_core(CoreError::AuthRecoveryRequired),
            CommandError::new("invalid_credentials", "Неверный логин или пароль"),
            CommandError::new("temporarily_unavailable", "Не удалось связаться с панелью"),
        ] {
            let original_code = error.code.clone();
            let original_message = error.message.clone();
            let closed = Cell::new(false);
            let result = runtime_state_if_channel_open(|| closed.get(), async {
                closed.set(true);
                Err::<(), _>(error)
            })
            .await;
            assert_eq!(result.unwrap_err().code, "runtime_channel_closed");

            let result = runtime_state_if_channel_open(|| false, async {
                Err::<(), _>(CommandError::new(
                    original_code.clone(),
                    original_message.clone(),
                ))
            })
            .await
            .unwrap_err();
            assert_eq!(result.code, original_code);
            assert_eq!(result.message, original_message);
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn desktop_logout_enters_owner_before_native_prelude_and_retains_stop_error() {
        let entered = std::sync::atomic::AtomicBool::new(false);
        let release = tokio::sync::Notify::new();
        let result = route_desktop_logout(
            async {
                entered.store(true, std::sync::atomic::Ordering::SeqCst);
                Err::<(), _>("physical_stop_failed")
            },
            async {
                assert!(
                    entered.load(std::sync::atomic::Ordering::SeqCst),
                    "native cancel must follow owner cancellation"
                );
                false
            },
            async {
                release.notified().await;
            },
        );
        tokio::pin!(result);
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut result)
            .await
            .is_err());
        assert!(entered.load(std::sync::atomic::Ordering::SeqCst));
        release.notify_one();
        assert_eq!(result.await, Err("physical_stop_failed"));
    }

    fn background_capability_snapshot(
        revision: i64,
        enabled: bool,
        expires_at_unix: i64,
    ) -> AndroidBackgroundCapabilitySnapshot {
        AndroidBackgroundCapabilitySnapshot {
            revision,
            enabled,
            expires_at: if enabled {
                "2099-01-01T00:00:00Z".to_string()
            } else {
                ANDROID_DISABLED_CAPABILITY_EXPIRES_AT.to_string()
            },
            expires_at_unix,
        }
    }

    #[test]
    fn manual_diagnostics_uses_only_an_unchanged_connection_lease() {
        assert_eq!(
            stable_diagnostics_connection_lease(
                Some("lease-1".to_string()),
                Some("lease-1".to_string()),
            ),
            Some("lease-1".to_string()),
        );
        assert_eq!(
            stable_diagnostics_connection_lease(
                Some("lease-1".to_string()),
                Some("lease-2".to_string()),
            ),
            None,
        );
        assert_eq!(
            stable_diagnostics_connection_lease(Some("lease-1".to_string()), None),
            None,
        );
        assert_eq!(
            stable_diagnostics_connection_lease(None, Some("lease-1".to_string())),
            None,
        );
    }

    #[test]
    fn binding_response_never_serializes_wireguard_configuration() {
        let response = SafePeerBindingResponse::from(PeerBindingResponse {
            api_version: ApiVersion::V1,
            request_id: "request-1".to_string(),
            binding: None::<PeerBinding>,
            configuration: Some("PrivateKey = secret".to_string()),
        });

        let json = serde_json::to_string(&response).unwrap();

        assert!(!json.contains("PrivateKey"));
        assert!(!json.contains("configuration"));
    }

    #[test]
    fn connection_intent_state_projection_masks_only_recovering_as_connecting() {
        let recovering = AppStateResponse::new(
            CoreState {
                phase: Phase::ServerUnavailable,
                connection: None,
            },
            None,
            None,
            nelomai_client_core::ConnectionIntentStatus::Recovering,
            Some(1_700_000_123),
            Some("warming".to_string()),
        );
        let value = serde_json::to_value(recovering).unwrap();
        assert_eq!(value["phase"], "connecting");
        assert_eq!(value["connectionIntentStatus"], "recovering");
        assert_eq!(value["nextRetryAtUnix"], 1_700_000_123_i64);
        assert_eq!(value["reserveState"], "warming");

        let blocked = AppStateResponse::new(
            CoreState {
                phase: Phase::Error,
                connection: None,
            },
            None,
            None,
            nelomai_client_core::ConnectionIntentStatus::BlockedTerminal,
            None,
            None,
        );
        let value = serde_json::to_value(blocked).unwrap();
        assert_eq!(value["phase"], "error");
        assert_eq!(value["connectionIntentStatus"], "blocked_terminal");
        assert!(value["nextRetryAtUnix"].is_null());
        assert_eq!(value["localStopPendingCleanup"], false);
    }

    #[test]
    fn cached_connected_keeps_stop_without_claiming_a_verified_path() {
        let response = |phase, confirmed, warning: Option<&str>| {
            AppStateResponse::new(
                CoreState {
                    phase,
                    connection: None,
                },
                warning.map(str::to_owned),
                None,
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                Some("ready".into()),
            )
            .with_running_confirmation(confirmed)
        };
        let cached = response(Phase::Connected, false, None);
        assert_eq!(cached.phase, "connected");
        assert!(
            cached.warning.is_none(),
            "skipping a poll is not an IPC failure"
        );
        assert!(cached.reserve_state.is_none());
        assert_eq!(
            serde_json::to_value(cached).unwrap()["connectionCheckPending"],
            true
        );
        let failed = response(Phase::Connected, false, Some("tunnel_status_unavailable"));
        assert_eq!(failed.warning.as_deref(), Some("tunnel_status_unavailable"));
        assert!(failed.reserve_state.is_none());
        let running = response(Phase::Connected, true, None);
        assert!(running.warning.is_none());
        assert_eq!(running.reserve_state.as_deref(), Some("ready"));
        assert_eq!(
            serde_json::to_value(running).unwrap()["connectionCheckPending"],
            false
        );
        let idle = response(Phase::Ready, false, None);
        assert!(idle.warning.is_none());
        assert_eq!(
            serde_json::to_value(idle).unwrap()["connectionCheckPending"],
            false
        );
    }

    #[test]
    fn local_stop_projection_preserves_cleanup_and_recovery_intent() {
        use nelomai_client_core::ConnectionIntentStatus;
        for (phase, intent, confirmed, expected) in [
            (Phase::Stopping, ConnectionIntentStatus::None, true, true),
            (Phase::Ready, ConnectionIntentStatus::None, true, true),
            (Phase::Stopping, ConnectionIntentStatus::None, false, false),
            (Phase::Connected, ConnectionIntentStatus::None, true, false),
            (Phase::SignedOut, ConnectionIntentStatus::None, true, false),
            (
                Phase::Stopping,
                ConnectionIntentStatus::Recovering,
                true,
                true,
            ),
        ] {
            let response = AppStateResponse::new(
                CoreState {
                    phase,
                    connection: None,
                },
                None,
                None,
                intent,
                None,
                None,
            )
            .with_local_stop_pending_cleanup(confirmed);
            assert_eq!(response.local_stop_pending_cleanup, expected);
            assert_eq!(
                response.connection_intent_status,
                connection_intent_status_name(intent)
            );
            if expected {
                assert!(matches!(
                    response.phase,
                    "stopping" | "ready" | "connecting"
                ));
                assert!(response.metrics.is_none());
            }
        }
    }

    #[test]
    fn android_idle_owner_preserves_confirmed_core_cleanup() {
        for (desired_active, redundant_owned, lease_phase, expected) in [
            (false, false, None, true),
            (true, false, None, false),
            (false, true, None, false),
            (false, false, Some("start_pending"), false),
        ] {
            let owner = tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                desired_active,
                redundant_session_owned: redundant_owned,
                lease_phase: lease_phase.map(str::to_owned),
                status: "none".into(),
                ..Default::default()
            };
            let response = AppStateResponse::new(
                CoreState {
                    phase: Phase::Stopping,
                    connection: None,
                },
                None,
                None,
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                None,
            )
            .with_local_stop_pending_cleanup(true)
            .with_android_owner(&owner);
            assert_eq!(response.local_stop_pending_cleanup, expected);
        }
    }

    #[test]
    fn android_active_owner_does_not_expose_start_from_an_idle_snapshot() {
        for (desired_active, phase, expected) in [
            (true, Phase::Ready, "connecting"),
            (false, Phase::Ready, "ready"),
            (true, Phase::SignedOut, "signed_out"),
            (true, Phase::UpdateRequired, "update_required"),
            (true, Phase::Connected, "connected"),
        ] {
            let response = AppStateResponse::new(
                CoreState {
                    phase,
                    connection: None,
                },
                None,
                None,
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                None,
            )
            .with_android_owner(
                &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                    desired_active,
                    status: "none".into(),
                    ..Default::default()
                },
            );
            assert_eq!(response.phase, expected);
        }
    }

    #[test]
    fn android_cancelled_owner_never_projects_a_stale_connecting_or_connected_core() {
        let owner = tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
            desired_active: false,
            status: "stopping".into(),
            lease_phase: Some("start_pending".into()),
            ..Default::default()
        };
        for phase in [
            Phase::Connecting,
            Phase::Connected,
            Phase::SignedOut,
            Phase::UpdateRequired,
        ] {
            let response = AppStateResponse::new(
                CoreState {
                    phase,
                    connection: None,
                },
                None,
                None,
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                None,
            )
            .with_android_owner(&owner);
            assert_eq!(
                response.phase,
                if matches!(phase, Phase::Connecting | Phase::Connected) {
                    "stopping"
                } else {
                    phase_name(phase)
                }
            );
            assert!(!response.local_stop_pending_cleanup);
        }
    }

    #[test]
    fn android_foreground_stopped_keeps_start_barrier_until_native_cleanup_finishes() {
        for lease_phase in ["cleanup_pending", "stale_cleanup"] {
            let owner = tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                generation: 3,
                desired_active: false,
                status: "stopping".into(),
                lease_phase: Some(lease_phase.into()),
                ..Default::default()
            };
            let response = AppStateResponse::new(
                CoreState {
                    phase: Phase::Ready,
                    connection: None,
                },
                None,
                None,
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                None,
            )
            .with_android_owner(&owner);
            assert!(response.local_stop_pending_cleanup, "{lease_phase}");
        }
        let stopped = tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
            generation: 3,
            desired_active: false,
            status: "none".into(),
            ..Default::default()
        };
        let response = AppStateResponse::new(
            CoreState {
                phase: Phase::Ready,
                connection: None,
            },
            None,
            None,
            nelomai_client_core::ConnectionIntentStatus::None,
            None,
            None,
        )
        .with_android_owner(&stopped);
        assert!(!response.local_stop_pending_cleanup);
    }

    #[test]
    fn android_ready_reuses_only_its_own_ui_provision_once() {
        use sha2::{Digest, Sha256};
        for case in [
            "matching",
            "device",
            "lease",
            "stop",
            "new_action",
            "expired",
            "no_change",
        ] {
            let coordinator = AndroidUiStartStopCoordinator::new();
            let projection =
                AndroidProjectionTicket(coordinator.projection_ticket().projection_epoch);
            let fence = AndroidEnrichmentFence {
                projection,
                quick_revision: if case == "no_change" { 0 } else { 4 },
                lease_hash: Some(format!("{:x}", Sha256::digest(b"active"))),
                generation: 1,
                desired_active: case != "stop",
            };
            assert!(!coordinator.consume_ui_provision(&fence, "device"));
            coordinator.remember_ui_provision(
                projection,
                "device".into(),
                if case == "lease" { "old" } else { "active" },
            );
            if case == "expired" {
                coordinator
                    .ui_provision
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .completed -= STARTUP_BOOTSTRAP_TIMEOUT;
            }
            if case == "new_action" {
                coordinator.next_projection_ticket();
            }
            assert_eq!(
                coordinator.consume_ui_provision(
                    &fence,
                    if case == "device" { "other" } else { "device" }
                ),
                case == "matching",
                "{case}"
            );
            assert!(!coordinator.consume_ui_provision(&fence, "device"));
        }
    }

    #[tokio::test]
    async fn android_foreground_returns_local_state_while_network_enrichment_is_stalled() {
        let (release, waiting) = tokio::sync::oneshot::channel::<()>();
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            android_foreground_snapshot(
                async {
                    CoreState {
                        phase: Phase::Connected,
                        connection: None,
                    }
                },
                async {
                    let _ = waiting.await;
                },
                Arc::new(tokio::sync::Mutex::new(())),
            ),
        )
        .await
        .expect("state polling must not await the panel");
        assert_eq!(result.phase, Phase::Connected);
        let _ = release.send(());
    }

    #[tokio::test]
    async fn android_foreground_enrichment_is_single_flight_and_releases_its_gate() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let (release, waiting) = tokio::sync::oneshot::channel::<()>();
        let (entered, entering) = tokio::sync::oneshot::channel::<()>();
        let first_calls = calls.clone();
        android_foreground_snapshot(
            async { 1 },
            async move {
                first_calls.fetch_add(1, Ordering::SeqCst);
                entered.send(()).unwrap();
                let _ = waiting.await;
            },
            gate.clone(),
        )
        .await;
        entering.await.unwrap();
        let duplicate_calls = calls.clone();
        assert_eq!(
            android_foreground_snapshot(
                async { 2 },
                async move {
                    duplicate_calls.fetch_add(1, Ordering::SeqCst);
                },
                gate.clone()
            )
            .await,
            2
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        release.send(()).unwrap();
        drop(
            tokio::time::timeout(Duration::from_secs(1), gate.lock())
                .await
                .unwrap(),
        );
        let next_calls = calls.clone();
        android_foreground_snapshot(
            async { 3 },
            async move {
                next_calls.fetch_add(1, Ordering::SeqCst);
            },
            gate.clone(),
        )
        .await;
        drop(
            tokio::time::timeout(Duration::from_secs(1), gate.lock())
                .await
                .unwrap(),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn android_foreground_old_enrichment_cannot_provision_or_ack_after_start_or_stop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for stopping in [false, true] {
            let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
            let epoch = coordinator.projection_ticket().projection_epoch;
            let provisions = Arc::new(AtomicUsize::new(0));
            let acknowledgements = Arc::new(AtomicUsize::new(0));
            let (release, waiting) = tokio::sync::oneshot::channel::<()>();
            let (entered, entering) = tokio::sync::oneshot::channel::<()>();
            let work = {
                let coordinator = coordinator.clone();
                let provisions = provisions.clone();
                let acknowledgements = acknowledgements.clone();
                tokio::spawn(async move {
                    enrich_android_foreground_if_current(
                        || coordinator.projection_is_current(AndroidProjectionTicket(epoch)),
                        async {
                            entered.send(()).unwrap();
                            waiting.await.unwrap();
                            Ok(())
                        },
                        |_| async {
                            provisions.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                        || {
                            acknowledgements.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                    )
                    .await
                })
            };
            entering.await.unwrap();
            if stopping {
                coordinator.begin_projected_stop();
            } else {
                assert!(coordinator
                    .begin_projected_start(
                        coordinator.start_ticket(),
                        &AndroidDesiredActiveProjection::new()
                    )
                    .is_ok());
            }
            release.send(()).unwrap();
            assert!(matches!(work.await.unwrap(), Ok(false)));
            assert_eq!(provisions.load(Ordering::SeqCst), 0);
            assert_eq!(acknowledgements.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn android_foreground_enrichment_fences_native_changes_but_not_normal_polling() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        };
        for change in [
            "generation",
            "desire",
            "revision",
            "unavailable",
            "poll_only",
        ] {
            let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
            let fence = AndroidEnrichmentFence {
                projection: AndroidProjectionTicket(
                    coordinator.projection_ticket().projection_epoch,
                ),
                quick_revision: 10,
                lease_hash: None,
                generation: 7,
                desired_active: true,
            };
            let native = Arc::new(Mutex::new((
                tauri_plugin_tunnel_android::QuickStateChangeResponse {
                    changed: true,
                    revision: 10,
                    desired_active: Some(true),
                },
                Some(
                    tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                        generation: 7,
                        desired_active: true,
                        status: "none".into(),
                        ..Default::default()
                    },
                ),
            )));
            let provisions = Arc::new(AtomicUsize::new(0));
            let acknowledgements = Arc::new(AtomicUsize::new(0));
            let (release, waiting) = tokio::sync::oneshot::channel::<()>();
            let (entered, entering) = tokio::sync::oneshot::channel::<()>();
            let work = {
                let coordinator = coordinator.clone();
                let native = native.clone();
                let provisions = provisions.clone();
                let acknowledgements = acknowledgements.clone();
                tokio::spawn(async move {
                    enrich_android_foreground_if_current(
                        || {
                            let snapshot = native.lock().unwrap();
                            fence.is_current(&coordinator, Some(&snapshot.0), snapshot.1.as_ref())
                        },
                        async {
                            entered.send(()).unwrap();
                            waiting.await.unwrap();
                            Ok(())
                        },
                        |_| async {
                            provisions.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                        || {
                            acknowledgements.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                    )
                    .await
                })
            };
            entering.await.unwrap();
            {
                let mut snapshot = native.lock().unwrap();
                match change {
                    "generation" => snapshot.1.as_mut().unwrap().generation += 1,
                    "desire" => snapshot.1.as_mut().unwrap().desired_active = false,
                    "revision" => snapshot.0.revision += 1,
                    "unavailable" => snapshot.1 = None,
                    _ => {}
                }
            }
            // Ordinary foreground polls advance observation sequence, never the
            // owner fence. They must not starve a slow, valid bootstrap.
            coordinator.finalize_projected_status(
                coordinator.projection_ticket(),
                &AndroidDesiredActiveProjection::new(),
                Some(true),
            );
            release.send(()).unwrap();
            let expected = change == "poll_only";
            assert!(
                matches!(work.await.unwrap(), Ok(applied) if applied == expected),
                "{change}"
            );
            assert_eq!(
                provisions.load(Ordering::SeqCst),
                usize::from(expected),
                "{change}"
            );
            assert_eq!(
                acknowledgements.load(Ordering::SeqCst),
                usize::from(expected),
                "{change}"
            );
        }
    }

    #[test]
    fn unavailable_android_service_preserves_recovery_without_a_confirmed_quick_stop() {
        let projection = AndroidDesiredActiveProjection::new();
        let fallback = projection.status_unavailable_fallback();
        assert_eq!(
            project_android_connection_intent_status(None, fallback),
            (
                nelomai_client_core::ConnectionIntentStatus::Recovering,
                None,
                None,
            ),
        );
    }

    #[test]
    fn confirmed_android_stop_remains_idle_across_status_failures() {
        let projection = AndroidDesiredActiveProjection::new();
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );

        projection.observe_snapshot(true, Some(false));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );

        projection.observe_snapshot(false, None);
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );

        projection.observe_snapshot(true, None);
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );

        projection.observe_confirmed(true);
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[test]
    fn confirmed_android_quick_stop_clears_an_unavailable_service_status() {
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let fallback = projection.status_unavailable_fallback();
        assert_eq!(
            project_android_connection_intent_status(None, fallback),
            (
                nelomai_client_core::ConnectionIntentStatus::None,
                None,
                None
            ),
        );
        assert_eq!(
            project_android_connection_intent_status(
                Some(("recovering", Some(42), Some("ready".to_string()))),
                nelomai_client_core::ConnectionIntentStatus::None,
            ),
            (
                nelomai_client_core::ConnectionIntentStatus::Recovering,
                Some(42),
                Some("ready".to_string()),
            ),
        );
        assert_eq!(
            project_android_connection_intent_status(
                Some(("blocked_terminal", None, None)),
                nelomai_client_core::ConnectionIntentStatus::None,
            ),
            (
                nelomai_client_core::ConnectionIntentStatus::BlockedTerminal,
                None,
                None,
            ),
        );
    }

    #[test]
    fn connection_intent_start_response_distinguishes_recovery_from_success() {
        let value = serde_json::to_value(StartCommandResponse::recovering(Some(42))).unwrap();
        assert_eq!(value["status"], "recovering");
        assert!(value["connection"].is_null());
        assert_eq!(value["nextRetryAtUnix"], 42);
    }

    #[tokio::test]
    async fn shutdown_stops_a_blocked_connection_even_after_core_enters_error() {
        let state = async {
            CoreState {
                phase: Phase::Error,
                connection: None,
            }
        };
        assert!(shutdown_checks_application(state, true).await);
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn desktop_shutdown_checks_durable_work_without_a_visible_connection() {
        let mut state_polled = false;
        let state = async {
            state_polled = true;
            CoreState {
                phase: Phase::Ready,
                connection: None,
            }
        };
        assert!(shutdown_checks_application(state, false).await);
        assert!(!state_polled);
    }

    #[test]
    fn split_tunnel_command_models_use_camel_case_without_application_icons() {
        let request: SplitTunnelSaveRequest = serde_json::from_value(serde_json::json!({
            "mode": "exclude_selected",
            "excludeLocalNetworks": true,
            "selectedPackages": [{
                "packageId": "com.example.browser",
                "displayName": "Browser"
            }]
        }))
        .unwrap();
        let update = SplitTunnelSettingsUpdate::from(request);
        assert_eq!(update.mode, SplitTunnelMode::ExcludeSelected);
        assert!(update.exclude_local_networks);
        assert_eq!(
            update.selected_packages[0].package_id,
            "com.example.browser"
        );

        let response = InstalledApplicationResponse {
            package_id: "com.example.browser".to_string(),
            display_name: "Browser".to_string(),
            system: false,
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["packageId"], "com.example.browser");
        assert!(value.get("icon").is_none());
    }

    #[test]
    fn route_errors_do_not_look_like_a_missing_tunnel_service() {
        let error = CommandError::from_core(CoreError::Tunnel("route_conflict".to_string()));

        assert_eq!(error.code, "route_conflict");
        assert!(error.message.contains("маршрут"));
        assert!(!error.message.contains("Переустановите"));

        let endpoint =
            CommandError::from_core(CoreError::Tunnel("endpoint_route_lost".to_string()));
        assert_eq!(endpoint.code, "endpoint_route_lost");
        assert!(endpoint.message.contains("остановлен для защиты"));

        let handshake =
            CommandError::from_core(CoreError::Tunnel("tunnel_handshake_timeout".to_string()));
        assert_eq!(handshake.code, "tunnel_handshake_timeout");
        assert!(handshake.message.contains("Stray-сервер"));
    }

    #[test]
    fn adapter_loss_is_not_an_installer_failure() {
        let code = "tunnel_adapter_lost";
        assert_eq!(
            CommandError::from_core(CoreError::Tunnel(code.into())).code,
            code
        );
        assert_eq!(
            CommandError::from_tunnel(nelomai_client_tunnel::TunnelError::Backend(code.into()))
                .code,
            code
        );
    }

    #[test]
    fn uncertain_start_reply_preserves_the_reason_without_offering_installer_repair() {
        for code in [
            "service_start_reply_timeout",
            "service_start_reply_eof",
            "service_start_reply_io",
        ] {
            let core = CommandError::from_core(CoreError::Tunnel(code.into()));
            let native =
                CommandError::from_tunnel(nelomai_client_tunnel::TunnelError::Backend(code.into()));
            assert_eq!(core.code, code);
            assert_eq!(native.code, code);
            assert!(!core.message.contains("Переустановите"));
            assert_eq!(
                nelomai_client_core::classify_recovery(code, Default::default()),
                nelomai_client_core::RecoveryDecision::Terminal,
            );
            assert!(!repairable_stop_error(&ApplicationError::Core(
                CoreError::Tunnel(code.into())
            )));
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn killswitch_rechecks_both_enforcement_and_path_after_uncertain_observations() {
        use super::killswitch_observation;
        use nelomai_client_tunnel::KillSwitchState;
        let failure = || ApplicationError::Core(CoreError::Tunnel("private detail".into()));
        assert_eq!(
            killswitch_observation(Err(failure()), async { panic!("no enforcement receipt") })
                .await,
            (false, "unknown", Some("status_read_failed"))
        );
        let enforced = || Ok(Some(KillSwitchState::Enforced));
        for (path, expected) in [
            (Ok(None), ("unknown", Some("path_pending"))),
            (Err(failure()), ("unknown", Some("path_read_failed"))),
            (Ok(Some(false)), ("blocked", None)),
            (Ok(Some(true)), ("armed", None)),
        ] {
            assert_eq!(
                killswitch_observation(enforced(), std::future::ready(path)).await,
                (true, expected.0, expected.1)
            );
        }
    }

    #[test]
    fn startup_timeout_is_not_classified_as_a_broken_service() {
        let core = CommandError::from_core(CoreError::Tunnel("tunnel_start_timeout".into()));
        let native = CommandError::from_tunnel(nelomai_client_tunnel::TunnelError::Backend(
            "tunnel_start_timeout".into(),
        ));
        assert_eq!(core.code, "tunnel_start_timeout");
        assert_eq!(native.code, "tunnel_start_timeout");
        assert!(!core.message.contains("Переустановите"));
    }

    #[test]
    fn split_tunnel_stop_failure_keeps_its_actionable_error() {
        let error = CommandError::from_core(CoreError::SplitTunnel(
            "split_tunnel_stop_failed".to_string(),
        ));

        assert_eq!(error.code, "split_tunnel_stop_failed");
        assert!(error.message.contains("остановить подключение"));
    }

    #[test]
    fn tunnel_service_failures_are_repairable_before_stop_retry() {
        for code in [
            "service_unavailable",
            "service_outdated",
            "udp_rebind_failed",
            "udp_rebind_timeout",
            "service_stopping",
            "unsupported_protocol",
            "unauthorized_client",
            "truncated_frame",
            "missing_service_version",
        ] {
            let error = ApplicationError::Core(CoreError::Tunnel(code.to_string()));
            assert!(repairable_stop_error(&error), "{code}");
        }
        let route_error = ApplicationError::Core(CoreError::Tunnel("route_conflict".to_string()));
        assert!(!repairable_stop_error(&route_error));
    }

    #[test]
    fn dispatcher_cleanup_pending_keeps_its_error_without_repair() {
        let error = ApplicationError::Core(CoreError::Tunnel("dispatcher_recovery_pending".into()));
        assert!(!repairable_stop_error(&error));
        assert_eq!(
            CommandError::from(error).code(),
            "dispatcher_recovery_pending"
        );
    }

    #[test]
    fn udp_rebind_failures_keep_the_service_recovery_message() {
        for code in ["udp_rebind_failed", "udp_rebind_timeout"] {
            let error = CommandError::from_core(CoreError::Tunnel(code.to_string()));

            assert_eq!(error.code, "tunnel_service_unavailable", "{code}");
            assert!(error.message.contains("Повторите действие"), "{code}");
        }
    }

    #[test]
    fn startup_diagnostics_accept_only_known_frontend_stages() {
        let stage: StartupStage = serde_json::from_str("\"frontend_first_frame\"").unwrap();
        assert_eq!(stage.event_name(), "startup.frontend.first_frame");
        assert!(serde_json::from_str::<StartupStage>("\"arbitrary_event\"").is_err());
    }

    #[test]
    fn update_and_sign_in_diagnostic_stages_are_allowlisted() {
        let update: StartupStage =
            serde_json::from_str("\"update_awaiting_installation\"").unwrap();
        let refresh: StartupStage = serde_json::from_str("\"update_refresh_failed\"").unwrap();
        let sign_in: StartupStage =
            serde_json::from_str("\"sign_in_bootstrap_signed_out\"").unwrap();

        assert_eq!(update.event_name(), "update.phase.awaiting_installation");
        assert_eq!(refresh.event_name(), "update.refresh.failed");
        assert_eq!(sign_in.event_name(), "ui.sign_in.bootstrap_signed_out");
    }

    #[test]
    fn private_provision_errors_keep_their_original_diagnostic_code() {
        use nelomai_client_container::ipc::PrivateError;

        assert_eq!(private_error_code(PrivateError::Timeout), "private_timeout");
        assert_eq!(
            private_error_code(PrivateError::RefreshRejected),
            "private_refresh_rejected"
        );
        assert_eq!(
            private_error_code(PrivateError::RecoveryRequired),
            "private_recovery_required"
        );
    }

    #[test]
    fn enabled_recovery_with_an_expired_device_token_uses_ui_authenticated_provision() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 7,
            mutation_ready: true,
            mutation_pending: false,
            capability_revision: 1,
            capability_enabled: true,
            capability_expires_at_unix: Some(200),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(100),
        };

        assert_eq!(
            android_background_provision_mode(
                &status,
                "device-1",
                &background_capability_snapshot(1, true, 200),
                150,
            ),
            AndroidBackgroundProvisionMode::UiAuthenticatedTwoPhase,
        );
    }

    #[test]
    fn stored_enabled_capability_prevents_stale_desired_legacy_provisioning() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 7,
            mutation_ready: true,
            mutation_pending: false,
            capability_revision: 1,
            capability_enabled: true,
            capability_expires_at_unix: Some(200),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(100),
        };

        assert_eq!(
            android_background_provision_mode(
                &status,
                "device-1",
                &background_capability_snapshot(2, false, 1),
                150,
            ),
            AndroidBackgroundProvisionMode::UiAuthenticatedTwoPhase,
        );
    }

    #[test]
    fn pending_activation_is_replayed_even_while_the_old_local_token_looks_fresh() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 8,
            mutation_ready: true,
            mutation_pending: true,
            capability_revision: 1,
            capability_enabled: true,
            capability_expires_at_unix: Some(300),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(2_000_000),
        };

        assert_eq!(
            android_background_provision_mode(
                &status,
                "device-1",
                &background_capability_snapshot(1, true, 300),
                150,
            ),
            AndroidBackgroundProvisionMode::UiAuthenticatedTwoPhase,
        );
    }

    #[test]
    fn expired_capability_with_a_fresh_device_token_only_refreshes_the_snapshot() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 9,
            mutation_ready: true,
            mutation_pending: false,
            capability_revision: 1,
            capability_enabled: true,
            capability_expires_at_unix: Some(100),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(2_000_000),
        };

        assert_eq!(
            android_background_provision_mode(
                &status,
                "device-1",
                &background_capability_snapshot(2, true, 300),
                150,
            ),
            AndroidBackgroundProvisionMode::RefreshStoredCapability,
        );
    }

    #[test]
    fn newer_same_enabled_capability_refreshes_the_android_snapshot() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 9,
            mutation_ready: true,
            mutation_pending: false,
            capability_revision: 10,
            capability_enabled: true,
            capability_expires_at_unix: Some(200),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(2_000_000),
        };
        let desired = AndroidBackgroundCapabilitySnapshot {
            revision: 11,
            enabled: true,
            expires_at: "1970-01-01T00:05:00Z".to_string(),
            expires_at_unix: 300,
        };

        assert_eq!(
            android_background_provision_mode(&status, "device-1", &desired, 150),
            AndroidBackgroundProvisionMode::RefreshStoredCapability,
        );
    }

    #[test]
    fn changed_enabled_capability_expiry_refreshes_the_android_snapshot() {
        let status = tauri_plugin_tunnel_android::BackgroundCredentialStatusResponse {
            configured: true,
            credential_revision: 9,
            mutation_ready: true,
            mutation_pending: false,
            capability_revision: 10,
            capability_enabled: true,
            capability_expires_at_unix: Some(200),
            device_id: Some("device-1".to_string()),
            expires_at_unix: Some(2_000_000),
        };
        let desired = android_background_capability_snapshot(
            Some(&ConnectionIntentCapability {
                dns46_dot: None,
                revision: 10,
                expires_at: "1970-01-01T00:05:00Z".to_string(),
                connection_intent_recovery_v1: true,
            }),
            150,
        );

        assert_eq!(
            android_background_provision_mode(&status, "device-1", &desired, 150),
            AndroidBackgroundProvisionMode::RefreshStoredCapability,
        );
    }

    #[test]
    fn capability_expiring_now_is_disabled_for_android_provisioning() {
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 7,
            expires_at: "1970-01-01T00:02:30Z".to_string(),
            connection_intent_recovery_v1: true,
        };

        let snapshot = android_background_capability_snapshot(Some(&capability), 150);

        assert_eq!(snapshot.revision, 7);
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.expires_at, "1970-01-01T00:00:01Z");
    }

    #[test]
    fn malformed_capability_expiry_is_disabled_for_android_provisioning() {
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 8,
            expires_at: "not-a-timestamp".to_string(),
            connection_intent_recovery_v1: true,
        };

        let snapshot = android_background_capability_snapshot(Some(&capability), 150);

        assert_eq!(snapshot.revision, 8);
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.expires_at, "1970-01-01T00:00:01Z");
    }

    #[test]
    fn invalid_capability_revision_uses_the_disabled_android_sentinel() {
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: -1,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };

        let snapshot = android_background_capability_snapshot(Some(&capability), 150);

        assert_eq!(snapshot.revision, 0);
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.expires_at, ANDROID_DISABLED_CAPABILITY_EXPIRES_AT);
    }

    #[tokio::test]
    async fn android_ui_start_waits_for_durable_service_ack_without_panel_start() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        assert!(android_start_epoch_is_current(7, 7));
        assert!(!android_start_epoch_is_current(7, 8));

        let service_calls = Arc::new(AtomicUsize::new(0));
        let panel_start_calls = Arc::new(AtomicUsize::new(0));
        let durable = Arc::new(AtomicBool::new(false));
        let request = tauri_plugin_tunnel_android::BeginConnectionIntentRequest {
            api_version: tauri_plugin_tunnel_android::TUNNEL_API_VERSION,
            template: tauri_plugin_tunnel_android::ConnectionIntentTemplateRequest {
                device_id: "11111111-1111-4111-8111-111111111111".to_string(),
                account_scope: "11111111-1111-4111-8111-111111111111".to_string(),
                layer: "stray".to_string(),
                tic_connection_mode: "dynamic".to_string(),
                route_mode: "standalone".to_string(),
                egress_mode: "ipv4".to_string(),
                allow_alternate: true,
                sync_binding_preferences: false,
                options: Default::default(),
            },
        };
        let calls = service_calls.clone();
        let acknowledged = durable.clone();
        let panel_calls = panel_start_calls.clone();

        let response = route_android_app_start(
            request,
            move |_| async move {
                calls.fetch_add(1, Ordering::SeqCst);
                acknowledged.store(true, Ordering::SeqCst);
                Ok(
                    tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                        generation: 1,
                        desired_active: true,
                        status: "recovering".to_string(),
                        lease_phase: Some("start_pending".to_string()),
                        next_retry_at_unix: None,
                        last_error_code: None,
                        reserve_state: None,
                        redundant_session_owned: false,
                        local_stop_pending_cleanup: false,
                        probe_lease_sha256: None,
                    },
                )
            },
            move || async move {
                panel_calls.fetch_add(1, Ordering::SeqCst);
                Err(CommandError::new("unexpected_panel_start", "unexpected"))
            },
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => panic!("unexpected Android service rejection: {}", error.code()),
        };

        assert!(durable.load(Ordering::SeqCst));
        assert_eq!(service_calls.load(Ordering::SeqCst), 1);
        assert_eq!(panel_start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(response.status, "recovering");
    }

    #[tokio::test]
    async fn android_new_ui_start_uses_legacy_contract_without_a_fresh_enabled_capability() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for capability in [
            None,
            Some(ConnectionIntentCapability {
                dns46_dot: None,
                revision: 7,
                expires_at: "2099-01-01T00:00:00Z".to_string(),
                connection_intent_recovery_v1: false,
            }),
            Some(ConnectionIntentCapability {
                dns46_dot: None,
                revision: 8,
                expires_at: "1970-01-01T00:01:40Z".to_string(),
                connection_intent_recovery_v1: true,
            }),
        ] {
            let service_calls = Arc::new(AtomicUsize::new(0));
            let legacy_calls = Arc::new(AtomicUsize::new(0));
            let recovery_request_calls = Arc::new(AtomicUsize::new(0));
            let service_observer = Arc::clone(&service_calls);
            let legacy_observer = Arc::clone(&legacy_calls);
            let recovery_request_observer = Arc::clone(&recovery_request_calls);

            let response = route_android_app_start_with_capability(
                &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse::default(),
                capability.as_ref(),
                100,
                move || async move {
                    recovery_request_observer.fetch_add(1, Ordering::SeqCst);
                    Ok(android_begin_request())
                },
                move |_| async move {
                    service_observer.fetch_add(1, Ordering::SeqCst);
                    Err(CommandError::new("unexpected_service_begin", "unexpected"))
                },
                move || async move {
                    legacy_observer.fetch_add(1, Ordering::SeqCst);
                    Ok(test_connection("legacy-lease"))
                },
            )
            .await;
            let response = match response {
                Ok(response) => response,
                Err(error) => panic!("unexpected legacy route error: {}", error.code()),
            };

            assert_eq!(response.status, "connected");
            assert_eq!(
                response
                    .connection
                    .as_ref()
                    .map(|value| value.lease_id.as_str()),
                Some("legacy-lease")
            );
            assert_eq!(service_calls.load(Ordering::SeqCst), 0);
            assert_eq!(legacy_calls.load(Ordering::SeqCst), 1);
            assert_eq!(recovery_request_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn android_selects_v2_only_for_a_new_supported_dynamic_session() {
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 1,
            expires_at: "2030-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };
        let now = 1_700_000_000;

        let use_v2 =
            |mode, phase, capability| should_use_android_recovery_v2(mode, phase, capability, now);
        assert!(use_v2(TicConnectionMode::Dynamic, None, Some(&capability)));
        assert!(!use_v2(
            TicConnectionMode::Personal,
            None,
            Some(&capability)
        ));
        for phase in [
            "start_pending",
            "lease_acquired",
            "active_checkpoint",
            "cleanup_pending",
        ] {
            assert!(!use_v2(
                TicConnectionMode::Dynamic,
                Some(phase),
                Some(&capability)
            ));
        }
        assert!(!use_v2(TicConnectionMode::Dynamic, None, None));
    }

    #[tokio::test]
    async fn android_fresh_enabled_capability_selects_service_without_legacy_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let service_calls = Arc::new(AtomicUsize::new(0));
        let legacy_calls = Arc::new(AtomicUsize::new(0));
        let service_observer = Arc::clone(&service_calls);
        let legacy_observer = Arc::clone(&legacy_calls);
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 9,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };

        let response = route_android_app_start_with_capability(
            &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse::default(),
            Some(&capability),
            100,
            || async { Ok(android_begin_request()) },
            move |_| async move {
                service_observer.fetch_add(1, Ordering::SeqCst);
                Ok(durable_android_start_status())
            },
            move || async move {
                legacy_observer.fetch_add(1, Ordering::SeqCst);
                Ok(test_connection("unexpected-legacy-lease"))
            },
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => panic!("unexpected recovery route error: {}", error.code()),
        };

        assert_eq!(response.status, "recovering");
        assert_eq!(service_calls.load(Ordering::SeqCst), 1);
        assert_eq!(legacy_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn android_already_durable_operation_stays_service_owned_after_capability_disable() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let service_calls = Arc::new(AtomicUsize::new(0));
        let legacy_calls = Arc::new(AtomicUsize::new(0));
        let service_observer = Arc::clone(&service_calls);
        let legacy_observer = Arc::clone(&legacy_calls);
        let disabled = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 10,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: false,
        };

        let response = route_android_app_start_with_capability(
            &durable_android_start_status(),
            Some(&disabled),
            100,
            || async { Ok(android_begin_request()) },
            move |_| async move {
                service_observer.fetch_add(1, Ordering::SeqCst);
                Ok(durable_android_start_status())
            },
            move || async move {
                legacy_observer.fetch_add(1, Ordering::SeqCst);
                Ok(test_connection("unexpected-legacy-lease"))
            },
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => panic!("unexpected durable replay route error: {}", error.code()),
        };

        assert_eq!(response.status, "recovering");
        assert_eq!(service_calls.load(Ordering::SeqCst), 1);
        assert_eq!(legacy_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn android_selected_recovery_failure_never_falls_back_to_duplicate_legacy_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let legacy_calls = Arc::new(AtomicUsize::new(0));
        let legacy_observer = Arc::clone(&legacy_calls);
        let capability = ConnectionIntentCapability {
            dns46_dot: None,
            revision: 11,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };

        let error = route_android_app_start_with_capability(
            &tauri_plugin_tunnel_android::ConnectionIntentStatusResponse::default(),
            Some(&capability),
            100,
            || async { Ok(android_begin_request()) },
            |_| async {
                Err(CommandError::new(
                    "background_transport_unavailable",
                    "temporarily unavailable",
                ))
            },
            move || async move {
                legacy_observer.fetch_add(1, Ordering::SeqCst);
                Ok(test_connection("unsafe-duplicate-legacy-lease"))
            },
        )
        .await;
        let error = match error {
            Ok(_) => panic!("a selected recovery path must return its own error"),
            Err(error) => error,
        };

        assert_eq!(error.code(), "background_transport_unavailable");
        assert_eq!(legacy_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn android_ui_start_accepts_every_valid_durable_service_phase_and_projection() {
        for (phase, status) in [
            ("start_pending", "recovering"),
            ("lease_acquired", "recovering"),
            ("cleanup_pending", "stopping"),
            ("stale_cleanup", "stopping"),
            ("active_checkpoint", "none"),
        ] {
            let response = route_android_app_start(
                android_begin_request(),
                move |_| async move {
                    Ok(
                        tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                            generation: 9,
                            desired_active: true,
                            status: status.to_string(),
                            lease_phase: Some(phase.to_string()),
                            next_retry_at_unix: None,
                            last_error_code: None,
                            reserve_state: None,
                            redundant_session_owned: false,
                            local_stop_pending_cleanup: false,
                            probe_lease_sha256: None,
                        },
                    )
                },
                || async { Err(CommandError::new("unexpected_panel_start", "unexpected")) },
            )
            .await;
            assert!(response.is_ok(), "phase={phase} status={status}");
        }
    }

    #[tokio::test]
    async fn android_ui_start_rejects_idle_or_inconsistent_service_acknowledgement() {
        for (desired_active, phase, status) in [
            (true, None, "none"),
            (false, Some("start_pending"), "recovering"),
            (true, Some("lease_acquired"), "none"),
            (true, Some("cleanup_pending"), "recovering"),
            (true, Some("active_checkpoint"), "blocked_terminal"),
            (true, Some("invalid"), "recovering"),
        ] {
            let response = route_android_app_start(
                android_begin_request(),
                move |_| async move {
                    Ok(
                        tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                            generation: 9,
                            desired_active,
                            status: status.to_string(),
                            lease_phase: phase.map(str::to_string),
                            next_retry_at_unix: None,
                            last_error_code: None,
                            reserve_state: None,
                            redundant_session_owned: false,
                            local_stop_pending_cleanup: false,
                            probe_lease_sha256: None,
                        },
                    )
                },
                || async { Err(CommandError::new("unexpected_panel_start", "unexpected")) },
            )
            .await;
            assert!(response.is_err(), "phase={phase:?} status={status}");
        }
    }

    #[test]
    fn android_service_start_invalidates_a_stopped_projection_before_acknowledgement() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let ticket = coordinator.start_ticket();

        let projection_ticket = match coordinator.begin_projected_start(ticket, &projection) {
            Ok(projection_ticket) => projection_ticket,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };

        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
        if let Err(error) =
            coordinator.commit_projected_start(ticket, projection_ticket, &projection, true)
        {
            panic!(
                "unexpected projected start commit failure: {}",
                error.code()
            );
        }
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[tokio::test]
    async fn late_android_start_acknowledgement_cannot_override_a_completed_stop() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let ticket = coordinator.start_ticket();
        let projection_ticket = match coordinator.begin_projected_start(ticket, &projection) {
            Ok(projection_ticket) => projection_ticket,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };

        let stop_ticket = coordinator.begin_projected_stop();
        assert!(coordinator.commit_projected_action(stop_ticket, &projection, false));

        let error = coordinator
            .commit_projected_start(ticket, projection_ticket, &projection, true)
            .expect_err("a cancelled start must not publish its late acknowledgement");
        assert_eq!(error.code(), "connection_intent_cancelled");
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn stale_android_status_cannot_override_a_completed_stop() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let stale_status_ticket = coordinator.projection_ticket();

        let stop_ticket = coordinator.begin_projected_stop();
        assert!(coordinator.commit_projected_action(stop_ticket, &projection, false));
        assert!(!coordinator.observe_projected_status(stale_status_ticket, &projection, true,));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn older_android_status_poll_cannot_override_a_newer_completed_poll() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let older_status_ticket = coordinator.projection_ticket();
        let newer_status_ticket = coordinator.projection_ticket();

        assert!(coordinator.observe_projected_status(newer_status_ticket, &projection, false,));
        assert!(!coordinator.observe_projected_status(older_status_ticket, &projection, true,));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn late_android_stop_acknowledgement_cannot_override_a_new_start() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let stop_ticket = coordinator.begin_projected_stop();
        let start_ticket = coordinator.start_ticket();
        let projected_start = match coordinator.begin_projected_start(start_ticket, &projection) {
            Ok(projected_start) => projected_start,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };

        assert!(coordinator.commit_projected_action(projected_start, &projection, true));
        assert!(!coordinator.commit_projected_action(stop_ticket, &projection, false));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[test]
    fn android_status_cannot_restore_stopped_while_start_is_pending() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let start_ticket = coordinator.start_ticket();
        let projected_start = match coordinator.begin_projected_start(start_ticket, &projection) {
            Ok(projected_start) => projected_start,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };
        let status_ticket = coordinator.projection_ticket();

        assert!(!coordinator.observe_projected_status(status_ticket, &projection, false));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
        assert!(coordinator.commit_projected_action(projected_start, &projection, true));
    }

    #[test]
    fn android_quick_snapshot_invalidates_an_older_status_poll() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let stale_status_ticket = coordinator.projection_ticket();
        let quick_snapshot_ticket = coordinator.projection_ticket();

        assert!(coordinator.observe_projected_snapshot(
            quick_snapshot_ticket,
            &projection,
            true,
            Some(false),
        ));

        assert!(!coordinator.observe_projected_status(stale_status_ticket, &projection, true,));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn stale_android_quick_snapshot_cannot_override_a_completed_stop() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let stale_snapshot_ticket = coordinator.projection_ticket();
        let stop_ticket = coordinator.begin_projected_stop();
        assert!(coordinator.commit_projected_action(stop_ticket, &projection, false));

        assert!(!coordinator.observe_projected_snapshot(
            stale_snapshot_ticket,
            &projection,
            true,
            Some(true),
        ));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn android_quick_snapshot_cannot_override_a_pending_start() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let start_ticket = coordinator.start_ticket();
        let projected_start = match coordinator.begin_projected_start(start_ticket, &projection) {
            Ok(projected_start) => projected_start,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };
        let quick_snapshot_ticket = coordinator.projection_ticket();

        assert!(!coordinator.observe_projected_snapshot(
            quick_snapshot_ticket,
            &projection,
            true,
            Some(false),
        ));
        assert!(coordinator.commit_projected_action(projected_start, &projection, true));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[test]
    fn newer_android_quick_snapshot_supersedes_an_older_completed_snapshot() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let older_snapshot_ticket = coordinator.projection_ticket();
        let newer_snapshot_ticket = coordinator.projection_ticket();

        assert!(coordinator.observe_projected_snapshot(
            older_snapshot_ticket,
            &projection,
            true,
            Some(true),
        ));
        assert!(coordinator.observe_projected_snapshot(
            newer_snapshot_ticket,
            &projection,
            true,
            Some(false),
        ));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[test]
    fn android_status_failure_uses_projection_after_a_concurrent_start() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let stale_status_ticket = coordinator.projection_ticket();
        let start_ticket = coordinator.start_ticket();
        if let Err(error) = coordinator.begin_projected_start(start_ticket, &projection) {
            panic!("unexpected projected start failure: {}", error.code());
        }

        assert_eq!(
            coordinator.projected_status_fallback(stale_status_ticket, &projection),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[test]
    fn android_status_finalization_discards_a_reply_that_precedes_start() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let status_ticket = coordinator.projection_ticket();
        let start_ticket = coordinator.start_ticket();
        if let Err(error) = coordinator.begin_projected_start(start_ticket, &projection) {
            panic!("unexpected projected start failure: {}", error.code());
        }

        let (status_is_current, fallback) =
            coordinator.finalize_projected_status(status_ticket, &projection, Some(false));
        assert!(!status_is_current);
        assert_eq!(
            project_android_connection_intent_status(
                status_is_current.then_some(("none", None, None)),
                fallback,
            ),
            (
                nelomai_client_core::ConnectionIntentStatus::Recovering,
                None,
                None,
            ),
        );
    }

    #[test]
    fn android_logout_clear_returns_before_late_native_reply() {
        use nelomai_client_container::ipc::PrivateError;
        use std::{sync::mpsc, time::Duration};
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let (release, stalled) = mpsc::channel();
        let (done, drained) = mpsc::channel();
        let started = tokio::time::Instant::now();
        let result = coordinator.clear_for_logout(
            &projection,
            started + Duration::from_millis(150),
            move || {
                let _ = stalled.recv_timeout(Duration::from_secs(2));
                done.send(()).unwrap();
                Ok(())
            },
        );
        assert_eq!(result, Err(PrivateError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(coordinator.side_effect_gate.try_lock().is_ok());
        release.send(()).unwrap();
        drained.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering
        );
    }

    #[test]
    fn android_logout_clear_preserves_projection_until_a_timely_ack() {
        use nelomai_client_container::ipc::PrivateError;
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let busy = coordinator.side_effect_gate.lock().unwrap();
        assert_eq!(
            coordinator.clear_for_logout(&projection, deadline, || unreachable!()),
            Err(PrivateError::Timeout)
        );
        drop(busy);
        assert_eq!(
            coordinator.clear_for_logout(
                &projection,
                tokio::time::Instant::now(),
                || unreachable!()
            ),
            Err(PrivateError::Timeout)
        );
        assert_eq!(
            coordinator.clear_for_logout(&projection, deadline, || Err(PrivateError::Timeout)),
            Err(PrivateError::Timeout)
        );
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering
        );
        coordinator
            .clear_for_logout(&projection, deadline, || Ok(()))
            .unwrap();
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None
        );
    }

    #[test]
    fn late_android_clear_cannot_override_a_new_start() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(true);
        let clear_ticket = coordinator.begin_projected_clear();
        let start_ticket = coordinator.start_ticket();
        let projected_start = match coordinator.begin_projected_start(start_ticket, &projection) {
            Ok(projected_start) => projected_start,
            Err(error) => panic!("unexpected projected start failure: {}", error.code()),
        };

        assert!(coordinator.commit_projected_action(projected_start, &projection, true));
        assert!(!coordinator.commit_projected_action(clear_ticket, &projection, false));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::Recovering,
        );
    }

    #[test]
    fn android_projected_mutations_dispatch_in_ticket_order() {
        use std::sync::{mpsc, Arc, Mutex};
        use std::time::Duration;

        let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
        let projection = Arc::new(AndroidDesiredActiveProjection::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (clear_entered_tx, clear_entered_rx) = mpsc::channel();
        let (release_clear_tx, release_clear_rx) = mpsc::channel();
        let clear_coordinator = Arc::clone(&coordinator);
        let clear_events = Arc::clone(&events);
        let clear = std::thread::spawn(move || {
            clear_coordinator.dispatch_projected_clear(|| {
                clear_entered_tx.send(()).unwrap();
                release_clear_rx.recv().unwrap();
                clear_events.lock().unwrap().push("clear");
                Ok::<_, CommandError>(())
            })
        });
        clear_entered_rx.recv().unwrap();

        let (toggle_entered_tx, toggle_entered_rx) = mpsc::channel();
        let toggle_coordinator = Arc::clone(&coordinator);
        let toggle_projection = Arc::clone(&projection);
        let toggle_events = Arc::clone(&events);
        let toggle = std::thread::spawn(move || {
            toggle_coordinator.dispatch_projected_toggle(&toggle_projection, || {
                toggle_entered_tx.send(()).unwrap();
                toggle_events.lock().unwrap().push("toggle");
                Ok::<_, CommandError>(())
            })
        });

        assert!(
            toggle_entered_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "a newer mutation must not dispatch before the ticket-owning clear",
        );
        release_clear_tx.send(()).unwrap();
        let (_, clear_result) = clear.join().unwrap();
        let (_, toggle_result) = toggle.join().unwrap();
        assert!(clear_result.is_ok());
        assert!(toggle_result.is_ok());
        assert_eq!(events.lock().unwrap().as_slice(), &["clear", "toggle"]);
    }

    #[tokio::test]
    async fn android_start_and_stop_dispatch_in_ticket_order() {
        use std::sync::{Arc, Mutex};

        let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
        let projection = Arc::new(AndroidDesiredActiveProjection::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (start_entered_tx, start_entered_rx) = tokio::sync::oneshot::channel();
        let (release_start_tx, release_start_rx) = tokio::sync::oneshot::channel();
        let start_ticket = coordinator.start_ticket();
        let start_coordinator = Arc::clone(&coordinator);
        let start_projection = Arc::clone(&projection);
        let start_events = Arc::clone(&events);
        let start = tokio::spawn(async move {
            start_coordinator
                .run_projected_start_side_effect(start_ticket, &start_projection, async move {
                    start_events.lock().unwrap().push("start");
                    let _ = start_entered_tx.send(());
                    let _ = release_start_rx.await;
                    Ok(())
                })
                .await
        });
        start_entered_rx.await.unwrap();

        let stop_events = Arc::clone(&events);
        let (stop_projection_ticket, stop_result) =
            coordinator.dispatch_projected_stop(move || {
                stop_events.lock().unwrap().push("stop");
                Ok::<_, CommandError>(())
            });
        assert!(stop_result.is_ok());
        let _ = release_start_tx.send(());
        let (projected_start_ticket, ()) = match start.await.unwrap() {
            Ok(result) => result,
            Err(error) => panic!("unexpected projected Start failure: {}", error.code()),
        };

        assert!(coordinator.commit_projected_action(stop_projection_ticket, &projection, false,));
        let error = coordinator
            .commit_projected_start(start_ticket, projected_start_ticket, &projection, true)
            .expect_err("Stop must invalidate a Start dispatched immediately before it");
        assert_eq!(error.code(), "connection_intent_cancelled");
        assert_eq!(events.lock().unwrap().as_slice(), &["start", "stop"]);
    }

    #[test]
    fn android_toggle_and_clear_fence_contradictory_status_polls() {
        let coordinator = AndroidUiStartStopCoordinator::new();
        let projection = AndroidDesiredActiveProjection::new();
        projection.observe_confirmed(false);
        let toggle_ticket = coordinator.begin_projected_toggle(&projection);
        let toggle_status_ticket = coordinator.projection_ticket();

        assert!(!coordinator.observe_projected_status(toggle_status_ticket, &projection, false,));
        coordinator.finish_projected_action(toggle_ticket);
        let recovered_status_ticket = coordinator.projection_ticket();
        assert!(coordinator.observe_projected_status(recovered_status_ticket, &projection, true,));

        let stale_status_ticket = coordinator.projection_ticket();
        let clear_ticket = coordinator.begin_projected_clear();
        assert!(coordinator.commit_projected_action(clear_ticket, &projection, false));
        assert!(!coordinator.observe_projected_status(stale_status_ticket, &projection, true,));
        assert_eq!(
            projection.status_unavailable_fallback(),
            nelomai_client_core::ConnectionIntentStatus::None,
        );
    }

    #[tokio::test]
    async fn android_stop_invalidates_a_blocked_start_before_its_late_ack() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
        let begin_calls = Arc::new(AtomicUsize::new(0));
        let (begin_entered_tx, begin_entered_rx) = tokio::sync::oneshot::channel();
        let (release_begin_tx, release_begin_rx) = tokio::sync::oneshot::channel();
        let first_ticket = coordinator.start_ticket();
        let first_coordinator = Arc::clone(&coordinator);
        let first_side_effect_coordinator = Arc::clone(&coordinator);
        let first_begin_calls = Arc::clone(&begin_calls);
        let first = tokio::spawn(async move {
            first_coordinator
                .run_start(first_ticket, || async move {
                    first_side_effect_coordinator
                        .run_start_side_effect(first_ticket, async move {
                            route_android_app_start(
                                android_begin_request(),
                                move |_| async move {
                                    first_begin_calls.fetch_add(1, Ordering::SeqCst);
                                    let _ = begin_entered_tx.send(());
                                    let _ = release_begin_rx.await;
                                    Ok(
                                        tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                                            generation: 1,
                                            desired_active: true,
                                            status: "recovering".to_string(),
                                            lease_phase: Some("start_pending".to_string()),
                                            next_retry_at_unix: None,
                                            last_error_code: None,
                                            reserve_state: None,
                                            redundant_session_owned: false,
                                            local_stop_pending_cleanup: false,
                                            probe_lease_sha256: None,
                                        },
                                    )
                                },
                                || async {
                                    Err(CommandError::new("unexpected_panel_start", "unexpected"))
                                },
                            )
                            .await
                        })
                        .await
                })
                .await
        });
        begin_entered_rx.await.unwrap();

        let second_ticket = coordinator.start_ticket();
        let second_coordinator = Arc::clone(&coordinator);
        let second_side_effect_coordinator = Arc::clone(&coordinator);
        let second_begin_calls = Arc::clone(&begin_calls);
        let (second_waiting_tx, second_waiting_rx) = tokio::sync::oneshot::channel();
        let second = tokio::spawn(async move {
            let _ = second_waiting_tx.send(());
            second_coordinator
                .run_start(second_ticket, || async move {
                    second_side_effect_coordinator
                        .run_start_side_effect(second_ticket, async move {
                            route_android_app_start(
                                android_begin_request(),
                                move |_| async move {
                                    second_begin_calls.fetch_add(1, Ordering::SeqCst);
                                    Ok(
                                        tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                                            generation: 2,
                                            desired_active: true,
                                            status: "recovering".to_string(),
                                            lease_phase: Some("start_pending".to_string()),
                                            next_retry_at_unix: None,
                                            last_error_code: None,
                                            reserve_state: None,
                                            redundant_session_owned: false,
                                            local_stop_pending_cleanup: false,
                                            probe_lease_sha256: None,
                                        },
                                    )
                                },
                                || async {
                                    Err(CommandError::new("unexpected_panel_start", "unexpected"))
                                },
                            )
                            .await
                        })
                        .await
                })
                .await
        });
        second_waiting_rx.await.unwrap();

        let (cancel_dispatched_tx, cancel_dispatched_rx) = tokio::sync::oneshot::channel();
        let stop_coordinator = Arc::clone(&coordinator);
        let cancellation_observer = Arc::clone(&coordinator);
        let observed_start_ticket = coordinator.start_ticket();
        let stop = tokio::spawn(async move {
            stop_coordinator
                .run_stop(|| async move {
                    route_android_connection_stop(|| async move {
                        let invalidated = cancellation_observer
                            .ensure_current(observed_start_ticket)
                            .expect_err("Stop must invalidate its epoch before service dispatch");
                        assert_eq!(invalidated.code(), "connection_intent_cancelled");
                        let _ = cancel_dispatched_tx.send(());
                        Ok(
                            tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                                generation: 2,
                                desired_active: false,
                                status: "stopping".to_string(),
                                lease_phase: Some("start_pending".to_string()),
                                next_retry_at_unix: None,
                                last_error_code: None,
                                reserve_state: None,
                                redundant_session_owned: false,
                                local_stop_pending_cleanup: false,
                                probe_lease_sha256: None,
                            },
                        )
                    })
                    .await
                })
                .await
        });

        tokio::time::timeout(Duration::from_secs(1), cancel_dispatched_rx)
            .await
            .expect("Stop must dispatch cancellation without waiting for the occupied start gate")
            .unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(1), stop)
            .await
            .expect("Stop must complete before the blocked begin acknowledgement is released")
            .unwrap();
        assert!(stopped.is_ok());
        let _ = release_begin_tx.send(());

        for result in [first.await.unwrap(), second.await.unwrap()] {
            let error = match result {
                Ok(_) => panic!("a Stop-invalidated start must not project recovering"),
                Err(error) => error,
            };
            assert_eq!(error.code(), "connection_intent_cancelled");
        }
        assert_eq!(begin_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn android_stop_before_true_side_effect_prevents_recovery_and_legacy_dispatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for branch in ["recovery", "legacy"] {
            let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
            let side_effects = Arc::new(AtomicUsize::new(0));
            let (preflight_entered_tx, preflight_entered_rx) = tokio::sync::oneshot::channel();
            let (release_preflight_tx, release_preflight_rx) = tokio::sync::oneshot::channel();
            let ticket = coordinator.start_ticket();
            let start_coordinator = Arc::clone(&coordinator);
            let side_effect_coordinator = Arc::clone(&coordinator);
            let side_effect_observer = Arc::clone(&side_effects);
            let start = tokio::spawn(async move {
                start_coordinator
                    .run_start(ticket, || async move {
                        let _ = preflight_entered_tx.send(());
                        let _ = release_preflight_rx.await;
                        side_effect_coordinator
                            .run_start_side_effect(ticket, async move {
                                side_effect_observer.fetch_add(1, Ordering::SeqCst);
                                Ok(branch)
                            })
                            .await
                    })
                    .await
            });
            preflight_entered_rx.await.unwrap();

            if let Err(error) = coordinator.run_stop(|| async { Ok(()) }).await {
                panic!("unexpected Stop failure: {}", error.code());
            }
            let _ = release_preflight_tx.send(());

            let error = start
                .await
                .unwrap()
                .expect_err("Stop completed before dispatch must own both start branches");
            assert_eq!(error.code(), "connection_intent_cancelled");
            assert_eq!(
                side_effects.load(Ordering::SeqCst),
                0,
                "stale {branch} side effect dispatched after Stop",
            );
        }
    }

    #[tokio::test]
    async fn android_ui_starts_remain_serialized() {
        let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
        let (first_entered_tx, first_entered_rx) = tokio::sync::oneshot::channel();
        let (release_first_tx, release_first_rx) = tokio::sync::oneshot::channel();
        let first_ticket = coordinator.start_ticket();
        let first_coordinator = Arc::clone(&coordinator);
        let first = tokio::spawn(async move {
            first_coordinator
                .run_start(first_ticket, || async move {
                    let _ = first_entered_tx.send(());
                    let _ = release_first_rx.await;
                    Ok(1)
                })
                .await
        });
        first_entered_rx.await.unwrap();

        let (second_entered_tx, mut second_entered_rx) = tokio::sync::oneshot::channel();
        let second_ticket = coordinator.start_ticket();
        let second_coordinator = Arc::clone(&coordinator);
        let second = tokio::spawn(async move {
            second_coordinator
                .run_start(second_ticket, || async move {
                    let _ = second_entered_tx.send(());
                    Ok(2)
                })
                .await
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second_entered_rx)
                .await
                .is_err(),
            "a second Start must wait for the first Start acknowledgement",
        );
        let _ = release_first_tx.send(());

        match first.await.unwrap() {
            Ok(value) => assert_eq!(value, 1),
            Err(error) => panic!("unexpected first Start error: {}", error.code()),
        }
        tokio::time::timeout(Duration::from_secs(1), &mut second_entered_rx)
            .await
            .expect("the second Start must run after the first acknowledgement")
            .unwrap();
        match second.await.unwrap() {
            Ok(value) => assert_eq!(value, 2),
            Err(error) => panic!("unexpected second Start error: {}", error.code()),
        }
    }

    #[tokio::test]
    async fn android_logout_bypasses_busy_native_provision_and_preserves_owner_failure() {
        let _busy = ANDROID_BACKGROUND_PROVISION_GATE.lock().await;
        let entered = std::sync::atomic::AtomicBool::new(false);
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            route_android_logout(async {
                entered.store(true, std::sync::atomic::Ordering::SeqCst);
                Err::<(), _>(CommandError::new(
                    "physical_stop_failed",
                    "synthetic failure",
                ))
            }),
        )
        .await
        .expect("owner cancellation must not wait for native provision");
        assert!(entered.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(result.unwrap_err().code(), "physical_stop_failed");
    }
    fn android_begin_request() -> tauri_plugin_tunnel_android::BeginConnectionIntentRequest {
        tauri_plugin_tunnel_android::BeginConnectionIntentRequest {
            api_version: tauri_plugin_tunnel_android::TUNNEL_API_VERSION,
            template: tauri_plugin_tunnel_android::ConnectionIntentTemplateRequest {
                device_id: "11111111-1111-4111-8111-111111111111".to_string(),
                account_scope: "11111111-1111-4111-8111-111111111111".to_string(),
                layer: "stray".to_string(),
                tic_connection_mode: "dynamic".to_string(),
                route_mode: "standalone".to_string(),
                egress_mode: "ipv4".to_string(),
                allow_alternate: true,
                sync_binding_preferences: false,
                options: Default::default(),
            },
        }
    }

    fn durable_android_start_status() -> tauri_plugin_tunnel_android::ConnectionIntentStatusResponse
    {
        tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
            generation: 1,
            desired_active: true,
            status: "recovering".to_string(),
            lease_phase: Some("start_pending".to_string()),
            next_retry_at_unix: None,
            last_error_code: None,
            reserve_state: None,
            redundant_session_owned: false,
            local_stop_pending_cleanup: false,
            probe_lease_sha256: None,
        }
    }

    fn test_connection(lease_id: &str) -> Connection {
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
            probe_url: None,
            status: LeaseStatus::Issued,
            pinned: false,
            stopped_at: None,
        }
    }

    #[tokio::test]
    async fn android_quick_toggle_routes_only_to_service_without_rust_bootstrap_or_start() {
        use std::sync::{Arc, Mutex};

        let events = Arc::new(Mutex::new(Vec::new()));
        let service_events = events.clone();
        let bootstrap_events = events.clone();
        let start_events = events.clone();

        let status = route_android_quick_toggle(
            move || async move {
                service_events.lock().unwrap().push("service");
                Ok(
                    tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                        generation: 7,
                        desired_active: true,
                        status: "recovering".to_string(),
                        lease_phase: Some("start_pending".to_string()),
                        next_retry_at_unix: None,
                        last_error_code: None,
                        reserve_state: None,
                        redundant_session_owned: false,
                        local_stop_pending_cleanup: false,
                        probe_lease_sha256: None,
                    },
                )
            },
            move || async move {
                bootstrap_events.lock().unwrap().push("rust_bootstrap");
                Ok(())
            },
            move || async move {
                start_events.lock().unwrap().push("rust_start");
                Ok(())
            },
        )
        .await;
        let status = match status {
            Ok(status) => status,
            Err(error) => panic!("unexpected route failure: {}", error.code()),
        };

        assert_eq!(status.generation, 7);
        assert_eq!(*events.lock().unwrap(), vec!["service"]);
    }

    #[tokio::test]
    async fn android_stop_routes_directly_to_atomic_service_cancel() {
        use std::sync::Mutex;

        let calls = Arc::new(Mutex::new(Vec::new()));
        let service_observed = Arc::clone(&calls);
        let legacy_observed = Arc::clone(&calls);

        let status = route_android_connection_stop_with_legacy(
            {
                let calls = Arc::clone(&calls);
                move || calls.lock().unwrap().push("cancel_pending_legacy_start")
            },
            move || async move {
                service_observed.lock().unwrap().push("cancel_current");
                Ok(
                    tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                        generation: 42,
                        desired_active: false,
                        status: "stopping".to_string(),
                        lease_phase: Some("cleanup_pending".to_string()),
                        next_retry_at_unix: None,
                        last_error_code: None,
                        reserve_state: None,
                        redundant_session_owned: false,
                        local_stop_pending_cleanup: false,
                        probe_lease_sha256: None,
                    },
                )
            },
            move || async move {
                legacy_observed
                    .lock()
                    .unwrap()
                    .push("unexpected_legacy_stop");
                Ok(())
            },
        )
        .await;
        let status = match status {
            Ok(status) => status,
            Err(error) => panic!("unexpected route failure: {}", error.code()),
        };

        assert_eq!(status.generation, 42);
        assert_eq!(
            *calls.lock().unwrap(),
            vec!["cancel_pending_legacy_start", "cancel_current"]
        );
    }

    #[tokio::test]
    async fn android_service_owned_stop_cancels_an_already_dispatched_legacy_start() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let coordinator = Arc::new(AndroidUiStartStopCoordinator::new());
        let ui_start_ticket = coordinator.start_ticket();
        let legacy_cancel_epoch = Arc::new(AtomicU64::new(0));
        let captured_legacy_epoch = legacy_cancel_epoch.load(Ordering::SeqCst);
        let legacy_start_side_effects = Arc::new(AtomicUsize::new(0));
        let legacy_stops = Arc::new(AtomicUsize::new(0));
        let (legacy_entered_tx, legacy_entered_rx) = tokio::sync::oneshot::channel();
        let (release_legacy_tx, release_legacy_rx) = tokio::sync::oneshot::channel();
        let late_epoch = Arc::clone(&legacy_cancel_epoch);
        let late_side_effects = Arc::clone(&legacy_start_side_effects);
        let legacy_start = tokio::spawn(async move {
            let _ = legacy_entered_tx.send(());
            let _ = release_legacy_rx.await;
            if late_epoch.load(Ordering::SeqCst) != captured_legacy_epoch {
                return Err(CommandError::new(
                    "connection_intent_cancelled",
                    "Подключение отменено",
                ));
            }
            late_side_effects.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        legacy_entered_rx.await.unwrap();

        let stop_coordinator = Arc::clone(&coordinator);
        let cancellation_observer = Arc::clone(&coordinator);
        let stop_epoch = Arc::clone(&legacy_cancel_epoch);
        let stop_calls = Arc::clone(&legacy_stops);
        let stopped = stop_coordinator
            .run_stop(|| async move {
                route_android_connection_stop_with_legacy(
                    move || {
                        let invalidated = cancellation_observer
                            .ensure_current(ui_start_ticket)
                            .expect_err("UI epoch must be invalidated before core cancellation");
                        assert_eq!(invalidated.code(), "connection_intent_cancelled");
                        stop_epoch.fetch_add(1, Ordering::SeqCst);
                    },
                    || async {
                        Ok(
                            tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                                generation: 9,
                                desired_active: false,
                                status: "stopping".to_string(),
                                lease_phase: Some("cleanup_pending".to_string()),
                                next_retry_at_unix: None,
                                last_error_code: None,
                                reserve_state: None,
                                redundant_session_owned: false,
                                local_stop_pending_cleanup: false,
                                probe_lease_sha256: None,
                            },
                        )
                    },
                    move || async move {
                        stop_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await
            })
            .await;
        assert!(stopped.is_ok());
        assert_eq!(legacy_stops.load(Ordering::SeqCst), 0);

        let _ = release_legacy_tx.send(());
        let error = legacy_start
            .await
            .unwrap()
            .expect_err("a completed mixed-control Stop must invalidate the legacy start epoch");
        assert_eq!(error.code(), "connection_intent_cancelled");
        assert_eq!(legacy_start_side_effects.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn android_stop_cancels_service_before_stopping_a_legacy_connection() {
        use std::sync::Mutex;

        let events = Arc::new(Mutex::new(Vec::new()));
        let service_events = Arc::clone(&events);
        let legacy_events = Arc::clone(&events);

        let status = route_android_connection_stop_with_legacy(
            {
                let events = Arc::clone(&events);
                move || events.lock().unwrap().push("cancel_pending_legacy_start")
            },
            move || async move {
                service_events.lock().unwrap().push("cancel_current");
                Ok(
                    tauri_plugin_tunnel_android::ConnectionIntentStatusResponse {
                        generation: 7,
                        desired_active: false,
                        status: "none".to_string(),
                        lease_phase: None,
                        next_retry_at_unix: None,
                        last_error_code: None,
                        reserve_state: None,
                        redundant_session_owned: false,
                        local_stop_pending_cleanup: false,
                        probe_lease_sha256: None,
                    },
                )
            },
            move || async move {
                legacy_events.lock().unwrap().push("legacy_stop");
                Ok(())
            },
        )
        .await;
        let status = match status {
            Ok(status) => status,
            Err(error) => panic!("unexpected legacy stop route error: {}", error.code()),
        };

        assert_eq!(status.generation, 7);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "cancel_pending_legacy_start",
                "cancel_current",
                "legacy_stop"
            ]
        );
    }
}

#[cfg(any(test, target_os = "android"))]
#[path = "ipc_stack_budget.rs"]
mod ipc_stack_budget;

#[test]
fn manual_diagnostics_failure_never_logs_unrecognised_server_codes() {
    for code in [
        "bearer-private",
        "diagnostics_http_500\nsecret",
        "diagnostics_http_999",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            dir.path().into(),
            crate::resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        record_manual_diagnostics_failure(
            &diagnostics,
            &ApplicationError::Api(CoreApiError::Rejected {
                code: code.into(),
                message: "secret".into(),
                retry_after_seconds: None,
            }),
            42,
        );
        let text = std::fs::read_to_string(dir.path().join("application.jsonl")).unwrap();
        assert!(!text.contains("secret") && !text.contains("bearer-private"));
        let event = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|e| e["kind"] == "diagnostics.upload_failed")
            .unwrap();
        assert_eq!(event["code"], "diagnostics_upload_failed");
    }
}
