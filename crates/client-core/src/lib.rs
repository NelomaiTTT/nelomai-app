use async_trait::async_trait;
use nelomai_client_api::{
    AccessSnapshot, BackgroundTokenResponse, ClientApi, ClientApiError, RuntimeAuthState,
    RuntimeLogin, SessionStopHint,
};
#[cfg(not(target_os = "android"))]
use nelomai_client_storage::StoredPendingStalledStop;
use nelomai_client_storage::{
    MemorySplitTunnelStore, RuntimeStateStore, SplitTunnelStore, StoredCompatibility,
    StoredConnection, StoredConnectionKind, StoredPendingCompensationStop, StoredPendingStart,
};
use nelomai_client_tunnel::{
    KillSwitchAction, KillSwitchState, QuickConnection, QuickReconnect, RedundantTunnelMemberStart,
    RedundantTunnelStandbyStart, RedundantTunnelStart, TunnelConfiguration, TunnelController,
    TunnelError, TunnelOptions, TunnelStartRequest, TunnelStatus, TunnelTransport,
};
use nelomai_contracts::{
    AccessState, Bootstrap, Connection, ConnectionOperationRequest, ConnectionOperationResponse,
    ConnectionStartRequest, ConnectionStartResponse, EgressMode, Layer, LeaseStatus, OperationKind,
    OperationReconcileRequest, OperationReconcileResponse, OperationState, ProbeResult,
    RecoveryContractV2, RedundancyMemberSlot, RedundancyState, RedundantCandidateCommitRequest,
    RedundantRoleRequest, RedundantRoleResponse, RedundantSessionResponse,
    RedundantStandbyAcquireRequest, RedundantStandbyAcquireResponse,
    RedundantStandbyReleaseRequest, RedundantStopRequest, RouteMode, SplitTunnelAddressRuleScope,
    SplitTunnelAddressRuleUpdate, SplitTunnelApplyResult, SplitTunnelPolicy, SplitTunnelRevision,
    SplitTunnelSelectedPackage, SplitTunnelSettingsUpdate, TicConnectionMode,
};
use split_tunnel::RestoredSplitOwner;
use std::collections::HashSet;
use std::future::Future;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{watch, Mutex, Notify};
use uuid::Uuid;

pub const DESKTOP_KILLSWITCH_RESTORE_UNCONFIRMED: &str = "desktop_killswitch_restore_unconfirmed";
const DATA_PLANE_STALLED: &str = "tunnel_data_plane_stalled";

fn killswitch_unavailable() -> CoreError {
    CoreError::Tunnel("desktop_killswitch_unavailable".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartingKillSwitch {
    Off,
    Retained,
}

pub fn is_killswitch_error_code(code: &str) -> bool {
    matches!(
        code,
        "desktop_killswitch_unconfirmed"
            | "desktop_killswitch_unsupported"
            | "desktop_killswitch_unavailable"
            | "desktop_killswitch_restore_unconfirmed"
            | "desktop_killswitch_requires_stop"
            | "desktop_killswitch_stop_unconfirmed"
            | "desktop_killswitch_split_busy"
            | "killswitch_preference_failed"
            | "killswitch_preference_not_durable"
    )
}

fn record_killswitch(logger: &dyn CoreLogger, kind: &'static str, code: &str) {
    logger.record(CoreLogEvent {
        kind,
        operation_id: None,
        request_id: None,
        code: Some(code.to_owned()),
    });
}

pub fn is_killswitch_service_code(code: &str) -> bool {
    matches!(
        code,
        "truncated_frame"
            | "frame_too_large"
            | "missing_redundancy_snapshot"
            | "invalid_redundant_command"
            | "redundancy_scope_mismatch"
            | "engine_channel_failed"
            | "engine_not_running"
            | "engine_stopping"
            | "service_stopping"
            | "service_outdated"
            | "tunnel_service_unavailable"
            | "tunnel_service_timeout"
            | "missing_service_version"
            | "udp_rebind_failed"
            | "udp_rebind_timeout"
    )
}

fn killswitch_tunnel_diagnostic_code(code: &str) -> &str {
    if is_killswitch_error_code(code)
        || is_killswitch_service_code(code)
        || matches!(
            code,
            "service_unavailable"
                | "service_timeout"
                | "missing_killswitch_receipt"
                | "tunnel_handshake_timeout"
                | "redundant_actor_failed"
                | "unauthorized_client"
                | "unsupported_protocol"
                | "invalid_request"
        )
    {
        code
    } else {
        "unclassified_failure"
    }
}

async fn release_killswitch(
    tunnel: &impl TunnelController,
    logger: Option<&dyn CoreLogger>,
) -> Result<(), TunnelError> {
    let result = async {
        if !tunnel.desktop_killswitch_supported().await? {
            return Ok("unsupported");
        }
        if tunnel.desktop_killswitch(KillSwitchAction::Release).await? != KillSwitchState::Off {
            return Err(TunnelError::Backend(
                "desktop_killswitch_unconfirmed".into(),
            ));
        }
        Ok("off")
    }
    .await;
    if let Some(logger) = logger {
        let code = match &result {
            Ok(code) => code,
            Err(TunnelError::Backend(code)) => killswitch_tunnel_diagnostic_code(code),
            Err(TunnelError::InvalidOptions { .. }) => "invalid_options",
        };
        record_killswitch(logger, "kill_switch.release", code);
    }
    result.map(|_| ())
}

mod connection_intent;
#[cfg(not(target_os = "android"))]
mod desktop_endpoint;
#[cfg(not(target_os = "android"))]
mod desktop_redundancy;
#[cfg(not(target_os = "android"))]
mod desktop_runtime;
mod split_tunnel;

/// Access-only runtime port. Implementations live in the common credential
/// owner or an authenticated private-channel client, never in a runtime store.
#[async_trait]
pub trait RuntimeAuthProvider: Send + Sync {
    /// A durable Logout can still own cleanup after its local Stop ACK.
    fn logout_recovery_pending(&self) -> bool {
        false
    }

    /// Confirmed local channel closure, not a network timeout or revoked login.
    fn is_channel_closed(&self) -> bool {
        false
    }
    async fn state(&self) -> Result<RuntimeAuthState, CoreError>;
    /// Wait for any in-flight issuance, then check admission without issuing credentials.
    async fn state_after_issuance(&self) -> Result<RuntimeAuthState, CoreError> {
        self.state().await
    }
    async fn login(&self, request: RuntimeLogin) -> Result<AccessSnapshot, CoreError>;
    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError>;
    /// Optional read by the admitted Common owner, scoped to this Start only.
    async fn start_bootstrap(
        &self,
        _access: &AccessSnapshot,
    ) -> Result<Option<Bootstrap>, CoreError> {
        Ok(None)
    }
    async fn logout(&self) -> Result<(), CoreError>;
}

/// The actual Core writer gates, shared with the common owner before Core is
/// constructed. This is not a cross-process lock or a logout prerequisite.
#[derive(Default)]
pub struct RuntimeWriterGates {
    lifecycle: Arc<Mutex<()>>,
    intent: Arc<Mutex<()>>,
    split: Arc<Mutex<()>>,
    connection: Arc<Mutex<()>>,
    transition_stop_pending: AtomicBool,
}
pub struct RuntimeWriterQuiescence {
    _lifecycle: tokio::sync::OwnedMutexGuard<()>,
    _intent: tokio::sync::OwnedMutexGuard<()>,
    _split: tokio::sync::OwnedMutexGuard<()>,
    _connection: tokio::sync::OwnedMutexGuard<()>,
}
impl RuntimeWriterGates {
    pub async fn quiesce(&self) -> RuntimeWriterQuiescence {
        RuntimeWriterQuiescence {
            _lifecycle: self.lifecycle.clone().lock_owned().await,
            _intent: self.intent.clone().lock_owned().await,
            _split: self.split.clone().lock_owned().await,
            _connection: self.connection.clone().lock_owned().await,
        }
    }
    pub fn lifecycle(&self) -> Arc<Mutex<()>> {
        self.lifecycle.clone()
    }

    pub fn set_transition_stop_pending(&self, pending: bool) {
        self.transition_stop_pending
            .store(pending, Ordering::Release);
    }
}

/// Construct before the broker and Core. It owns only local cancellation and
/// presentation, and never waits for authentication or lifecycle gates. It does
/// not erase operational cleanup references or assert remote cleanup success.
pub struct CoreLocalStop<T> {
    tunnel: Arc<T>,
    state: Arc<Mutex<CoreState>>,
    epoch: Arc<AtomicU64>,
    runtime_stop_epoch: Arc<AtomicU64>,
    wake: Arc<Notify>,
    writers: Arc<RuntimeWriterGates>,
    stop_gate: Arc<tokio::sync::RwLock<()>>,
    killswitch_requested: Arc<AtomicBool>,
    user_stop_pending: Arc<AtomicBool>,
}

enum LocalStopKind {
    Explicit,
    User,
    Disconnect,
    PeerEof,
}

impl<T: TunnelController> CoreLocalStop<T> {
    pub fn new(tunnel: Arc<T>) -> Arc<Self> {
        Arc::new(Self {
            tunnel,
            state: Arc::new(Mutex::new(CoreState::default())),
            epoch: Arc::new(AtomicU64::new(0)),
            runtime_stop_epoch: Arc::new(AtomicU64::new(0)),
            wake: Arc::new(Notify::new()),
            writers: Arc::new(RuntimeWriterGates::default()),
            stop_gate: Arc::new(tokio::sync::RwLock::new(())),
            killswitch_requested: Arc::new(AtomicBool::new(false)),
            user_stop_pending: Arc::new(AtomicBool::new(false)),
        })
    }
    pub fn runtime_writer_gates(&self) -> Arc<RuntimeWriterGates> {
        self.writers.clone()
    }
    pub async fn stop_local(&self) -> Result<(), CoreError>
    where
        T: 'static,
    {
        self.stop_local_with_success_phase(Phase::SignedOut, LocalStopKind::Explicit)
            .await
    }
    /// Channel loss stops native IO without claiming a confirmed logout.
    pub async fn stop_local_on_disconnect(&self) -> Result<(), CoreError>
    where
        T: 'static,
    {
        self.stop_local_with_success_phase(Phase::Error, LocalStopKind::Disconnect)
            .await
    }
    pub async fn stop_local_for_transition(&self) -> Result<(), CoreError>
    where
        T: 'static,
    {
        self.stop_local_with_success_phase(Phase::Ready, LocalStopKind::Explicit)
            .await
    }
    pub async fn stop_local_on_peer_eof(&self) -> Result<(), CoreError>
    where
        T: 'static,
    {
        self.stop_local_with_success_phase(Phase::Error, LocalStopKind::PeerEof)
            .await
    }

    /// Release local protection while retaining the legacy connection identity
    /// for the pending Stop worker. This path does not wait on panel access.
    pub async fn stop_local_for_user(&self) -> Result<(), CoreError>
    where
        T: 'static,
    {
        self.stop_local_with_success_phase(Phase::Ready, LocalStopKind::User)
            .await
    }

    async fn stop_local_with_success_phase(
        &self,
        success_phase: Phase,
        kind: LocalStopKind,
    ) -> Result<(), CoreError>
    where
        T: 'static,
    {
        let preserve_connection = matches!(kind, LocalStopKind::User);
        if !preserve_connection {
            self.runtime_stop_epoch.fetch_add(1, Ordering::SeqCst);
        }
        let epoch = {
            let mut state = self.state.lock().await;
            let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
            self.wake.notify_waiters();
            let connection = if preserve_connection {
                state.connection.clone()
            } else {
                None
            };
            self.user_stop_pending.store(
                preserve_connection
                    && (self.user_stop_pending.load(Ordering::SeqCst)
                        || connection.as_ref().is_some_and(|c| c.session_id.is_none())
                        || (connection.is_none() && state.phase == Phase::Connecting)),
                Ordering::SeqCst,
            );
            *state = CoreState {
                phase: Phase::Stopping,
                connection,
            };
            epoch
        };
        // Waiting callers can be cancelled without dispatch. Once dispatched,
        // retain the stop and its ordering gate until the native reply, even if
        // the owner/IPC waiter disappears. A later stop cannot overtake it.
        let gate = self.stop_gate.clone().write_owned().await;
        let tunnel = self.tunnel.clone();
        let state = self.state.clone();
        let current_epoch = self.epoch.clone();
        let killswitch = self.killswitch_requested.clone();
        tokio::spawn(async move {
            let _gate = gate;
            // An earlier stop may have completed while this caller waited.
            // The retained task now owns the stopping projection and native IO.
            {
                let mut state = state.lock().await;
                state.phase = Phase::Stopping;
                if !preserve_connection {
                    state.connection = None;
                }
            }
            let mut result = match kind {
                LocalStopKind::PeerEof => tunnel.stop_on_owner_eof().await,
                // An unavailable status cannot authorize dropping protection.
                LocalStopKind::Disconnect if tunnel.retains_protection().await.unwrap_or(true) => {
                    tunnel.stop_if_unowned().await
                }
                _ => tunnel.stop().await,
            };
            if result.is_ok() && success_phase == Phase::Ready && killswitch.load(Ordering::Acquire)
            {
                result = release_killswitch(tunnel.as_ref(), None).await;
            }
            let mut state = state.lock().await;
            // A later cancelled waiter may advance the epoch without ever
            // dispatching. Complete its orphaned projection too. The held gate
            // prevents a new Start from succeeding during this native stop.
            if current_epoch.load(Ordering::SeqCst) == epoch
                || (state.phase == Phase::Stopping && state.connection.is_none())
            {
                if result.is_ok() {
                    if preserve_connection && state.connection.is_some() {
                        state.phase = Phase::Stopping;
                    } else {
                        *state = CoreState {
                            phase: success_phase,
                            connection: None,
                        };
                    }
                } else {
                    state.phase = Phase::Error;
                }
            }
            result.map_err(CoreError::from)
        })
        .await
        .map_err(|_| CoreError::Tunnel("local_stop_task_failed".into()))?
    }
}

pub use connection_intent::{
    classify_recovery, stall_recovery_plan, ConnectionIntentStatus, IntentGeneration,
    RecoveryDecision, RecoveryPolicyContext, RecoveryTransport, RetrySchedule, StallRecoveryPlan,
    StallTrigger,
};
#[cfg(not(target_os = "android"))]
pub use connection_intent::{ConnectionIntentCoordinator, ConnectionIntentError, StartDisposition};

// AWG retries its handshake after 5 s plus up to 334 ms jitter. Each gate must
// leave room for one protocol-level retransmission before changing strategy.
const INITIAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(7);
const UDP_REBIND_TIMEOUT: Duration = Duration::from_millis(3_500);
const POST_REBIND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(7);
const HANDSHAKE_STATUS_TIMEOUT: Duration = Duration::from_secs(1);
const HANDSHAKE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const PINNED_HANDSHAKE_RETRY_COOLDOWN_SECONDS: i64 = 30;

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

fn saved_matches_connection(saved: &StoredConnection, active: &Connection) -> bool {
    saved.lease_id == active.lease_id
        && match &saved.kind {
            StoredConnectionKind::SessionOnly(id) => active.session_id.as_ref() == Some(id),
            StoredConnectionKind::PinReference => false,
            _ => true,
        }
}

fn pinned_connection_retry_allowed(connection: &StoredConnection, now_unix: i64) -> bool {
    connection
        .valid_until_unix
        .is_none_or(|retry_not_before| retry_not_before <= now_unix)
}

fn pinned_connection_offline_allowed(connection: &StoredConnection) -> bool {
    !matches!(
        connection.kind,
        StoredConnectionKind::SessionOnly(_) | StoredConnectionKind::PinReference
    ) && connection.valid_until_unix.is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeWaitOutcome {
    Established,
    MetricsUnsupported,
    TimedOut,
}

pub use split_tunnel::{
    split_tunnel_active, validate_split_tunnel_policy, EffectiveSplitTunnelPolicy,
    PhysicalNetworkPollOutcome, SavedSplitTunnelAddressRules, SplitTunnelContext,
    SplitTunnelPolicyError, SplitTunnelSyncOutcome,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    SignedOut,
    Authenticating,
    NeedsPeerBinding,
    AccessExpired,
    Ready,
    Measuring,
    Connecting,
    Connected,
    Stopping,
    UpdateRequired,
    ServerUnavailable,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreState {
    pub phase: Phase,
    pub connection: Option<Connection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMetricsContext {
    /// Native dispatcher lifetime shared by the members of a redundant connection.
    pub traffic_session_id: Option<String>,
    pub session_id: String,
    pub layer: Layer,
    pub probe_url: Option<String>,
}

impl ConnectionMetricsContext {
    pub fn android_traffic_key(&self) -> &str {
        self.traffic_session_id
            .as_deref()
            .unwrap_or(&self.session_id)
    }
}

// Only retain probe metadata, never configurations. A bootstrap from an older
// panel can name the standby even while the local VPN still routes through A.
#[cfg(any(target_os = "android", test))]
#[derive(Default)]
struct AndroidProbeMembers {
    session: String,
    members: Vec<ConnectionMetricsContext>,
    last_lookup: Option<Instant>,
}

#[cfg(any(target_os = "android", test))]
impl AndroidProbeMembers {
    fn new(primary: &Connection, pair: &nelomai_contracts::RedundancySession) -> Self {
        let members = std::iter::once(primary)
            .chain(pair.standby.iter().map(|member| &member.connection))
            .filter(|c| {
                c.layer == primary.layer
                    && c.session_id
                        .as_ref()
                        .is_none_or(|id| id == &pair.session_id)
                    && c.stopped_at.is_none()
            })
            .map(|c| ConnectionMetricsContext {
                traffic_session_id: Some(pair.session_id.clone()),
                session_id: c.lease_id.clone(),
                layer: c.layer,
                probe_url: c.probe_url.clone(),
            })
            .collect();
        Self {
            session: pair.session_id.clone(),
            members,
            last_lookup: None,
        }
    }

    fn begin_lookup(&mut self, reported: &Connection, hash: &str, now: Instant) -> bool {
        use sha2::{Digest, Sha256};
        let Some(session) = reported.session_id.as_ref() else {
            return false;
        };
        if reported.stopped_at.is_some()
            || format!("{:x}", Sha256::digest(reported.lease_id.as_bytes())) == hash
            || self.resolve(reported, hash).is_some()
        {
            return false;
        }
        if session != &self.session {
            self.session.clone_from(session);
            self.members.clear();
            self.last_lookup = None;
        }
        if self
            .last_lookup
            .is_some_and(|at| now.duration_since(at) < Duration::from_secs(10))
        {
            return false;
        }
        self.last_lookup = Some(now);
        true
    }

    fn remember(&mut self, reported: &Connection, hash: &str, active: &Connection) {
        use sha2::{Digest, Sha256};
        if reported.session_id.as_deref() != Some(self.session.as_str())
            || reported.stopped_at.is_some()
            || active.session_id != reported.session_id
            || active.layer != reported.layer
            || active.stopped_at.is_some()
            || active.probe_url.is_none()
            || format!("{:x}", Sha256::digest(active.lease_id.as_bytes())) != hash
        {
            return;
        }
        self.members = [reported, active]
            .into_iter()
            .map(|member| ConnectionMetricsContext {
                traffic_session_id: member.session_id.clone(),
                session_id: member.lease_id.clone(),
                layer: member.layer,
                probe_url: member.probe_url.clone(),
            })
            .collect();
    }

    fn resolve(&self, reported: &Connection, hash: &str) -> Option<ConnectionMetricsContext> {
        use sha2::{Digest, Sha256};
        if reported.session_id.as_deref()? != self.session || reported.stopped_at.is_some() {
            return None;
        }
        // Prefer a fresh URL from the panel for the confirmed member.
        if format!("{:x}", Sha256::digest(reported.lease_id.as_bytes())) == hash {
            return None;
        }
        self.members
            .iter()
            .find(|c| {
                c.layer == reported.layer
                    && format!("{:x}", Sha256::digest(c.session_id.as_bytes())) == hash
            })
            .cloned()
    }
}

#[derive(Debug)]
pub struct ConnectionIntentAttemptResult {
    pub connection: Connection,
    #[cfg(not(target_os = "android"))]
    pub compensation: Option<StaleStartCompensation>,
}

impl From<Connection> for ConnectionIntentAttemptResult {
    fn from(connection: Connection) -> Self {
        Self {
            connection,
            #[cfg(not(target_os = "android"))]
            compensation: None,
        }
    }
}

#[cfg(not(target_os = "android"))]
#[derive(Debug)]
pub struct StaleStartCompensation {
    start_operation_id: String,
    owner_revision: u64,
    auth_scope: Option<nelomai_client_storage::RuntimeAuthScope>,
    lease_id: String,
    session_id: Option<String>,
    stop: StaleStartStop,
}

#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct DesktopConnectionOwner {
    revision: u64,
    connection: Option<Connection>,
    base_ready_report: Option<RedundantRoleRequest>,
    base_ready_confirmed: bool,
}

#[cfg(not(target_os = "android"))]
impl DesktopConnectionOwner {
    fn replace(&mut self, connection: Option<&Connection>) -> u64 {
        self.revision += 1;
        self.connection = connection.cloned();
        self.base_ready_report = None;
        self.base_ready_confirmed = false;
        self.revision
    }

    fn admit_local_restart(&mut self, connection: &Connection) {
        // A repair can install a foreign Bootstrap connection with a reused
        // lease ID. Only a repair of the original execution keeps its authority.
        if self
            .connection
            .as_ref()
            .is_some_and(|owner| !split_tunnel::same_local_recovery_execution(connection, owner))
        {
            self.replace(None);
        }
    }
}

#[cfg(not(target_os = "android"))]
#[derive(Debug)]
enum StaleStartStop {
    Undispatched,
    NativeOnly,
    Panel(String),
}

struct ActiveRecoveryEpisode {
    metrics: ConnectionMetricsContext,
    options: ConnectOptions,
    armed: bool,
    #[cfg(not(target_os = "android"))]
    stop_operation_id: String,
    local_restart: Option<split_tunnel::StalledLocalRestart>,
}

// Shared by the recovery coordinator and the independent pending Stop worker.
// The panel rechecks its budget on the first exact replay after process exit.
struct StalledSessionRetry {
    operation_id: String,
    deadline: tokio::time::Instant,
    error: CoreApiError,
}

impl StalledSessionRetry {
    fn remaining(&self, operation_id: &str) -> Option<CoreApiError> {
        let left = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if self.operation_id != operation_id || left.is_zero() {
            return None;
        }
        let mut error = self.error.clone();
        if let CoreApiError::Rejected {
            retry_after_seconds,
            ..
        } = &mut error
        {
            *retry_after_seconds = Some(left.as_secs() + u64::from(left.subsec_nanos() != 0));
        }
        Some(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionStartContract {
    Legacy,
    RecoveryV1,
    RecoveryV2,
}

enum PendingStartResolution<'a> {
    Admitted(&'a str),
    Retired(Option<&'a str>),
    Cancelled {
        lease_id: Option<&'a str>,
        invalidated_lease_ids: Option<&'a [String]>,
        previous_warm_releases_unknown: bool,
    },
}

impl<'a> PendingStartResolution<'a> {
    fn cancelled(response: &'a OperationReconcileResponse) -> Self {
        Self::Cancelled {
            lease_id: response.lease_id.as_deref(),
            invalidated_lease_ids: if response.state == OperationState::NotFound {
                Some(&[])
            } else {
                response.invalidated_lease_ids.as_deref()
            },
            previous_warm_releases_unknown: response.state != OperationState::NotFound
                && response.previous_warm_releases_unknown,
        }
    }
}

fn inferred_pair_stop_matches(
    stored: &nelomai_client_storage::RuntimeStateV1,
    pending: &StoredPendingCompensationStop,
) -> bool {
    stored.desktop_redundancy.as_ref().is_some_and(|pair| {
        pending.inferred_release
            && pending.recovery_contract_version == Some(2)
            && pending.redundant_session_id.as_deref() == Some(pair.session.session_id.as_str())
            && pending.lease_id == pair.connection.lease_id
            && !pending.accept_warm
            && pending.failure_code.is_none()
            && pair.stop.as_ref().is_some_and(|stop| {
                stop.operation_id == pending.operation_id
                    && stop.active_lease_id == pending.lease_id
                    && !stop.retain_active_peer
            })
    })
}

/// Scoped to one UI Start. Only a fresh V2 dispatch can arm this receipt.
/// Never allow owner recovery to turn a lost journal into a second issuance.
#[cfg(any(target_os = "android", test))]
#[derive(Default)]
pub struct AndroidAuthReplay {
    interrupted:
        std::sync::OnceLock<(nelomai_client_storage::RuntimeAuthScope, StoredPendingStart)>,
}

#[cfg(any(target_os = "android", test))]
impl AndroidAuthReplay {
    pub fn interrupted(&self) -> bool {
        self.interrupted.get().is_some()
    }

    fn capture(
        &self,
        stored: &nelomai_client_storage::RuntimeStateV1,
        operation: &str,
        access: &AccessSnapshot,
    ) {
        let (Some(scope), Some(pending)) = (&stored.auth_scope, &stored.pending_start) else {
            return;
        };
        if scope.family == access.family()
            && scope.auth_epoch == access.auth_epoch()
            && &scope.identity == access.identity()
            && pending.operation_id == operation
            && pending.recovery_contract_version == Some(2)
            && pending.cancel_operation_id.is_none()
            && pending.issued_lease_id.is_none()
            && pending.native_start_attempted != Some(true)
            && !pending.refresh_probes_on_retry
            && stored.pending_compensation_stop.is_none()
        {
            let _ = self.interrupted.set((scope.clone(), pending.clone()));
        }
    }

    fn check(&self, stored: &nelomai_client_storage::RuntimeStateV1) -> Result<(), CoreError> {
        if let Some((scope, pending)) = self.interrupted.get() {
            if stored.auth_scope.as_ref() != Some(scope)
                || stored.pending_start.as_ref() != Some(pending)
                || stored.pending_compensation_stop.is_some()
            {
                return Err(CoreError::StartCancelled);
            }
        }
        Ok(())
    }
}

#[cfg(any(target_os = "android", test))]
impl StartAdmission for AndroidAuthReplay {
    fn allows_start(&self) -> bool {
        true
    }
    fn android_auth_replay(&self) -> Option<&AndroidAuthReplay> {
        Some(self)
    }
}

/// Admission for panel work and the eventual local Start. The macOS scheduler
/// can carry its captured wake through the last asynchronous native queue.
pub trait StartAdmission: Sync {
    fn allows_start(&self) -> bool;

    #[cfg(any(target_os = "android", test))]
    fn android_auth_replay(&self) -> Option<&AndroidAuthReplay> {
        None
    }

    #[cfg(not(target_os = "android"))]
    fn desktop_probe_check(&self) -> Option<StartProbeRefresh<'_>> {
        None
    }

    #[cfg(target_os = "macos")]
    fn macos_wake(&self) -> Option<&MacosStartWake> {
        None
    }
}

impl<F: Fn() -> bool + Sync> StartAdmission for F {
    fn allows_start(&self) -> bool {
        self()
    }
}

#[cfg(target_os = "macos")]
pub struct MacosStartWake {
    stamp: Option<i64>,
    allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    handshake_wake: Option<Box<dyn Fn() -> Option<MacosStartWake> + Send + Sync>>,
}

#[cfg(target_os = "macos")]
impl MacosStartWake {
    pub fn new(stamp: Option<i64>, allowed: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            stamp,
            allowed: Arc::new(allowed),
            handshake_wake: None,
        }
    }

    /// Only an already accepted single-member Start may renew admission to
    /// verify its own handshake. The original Start keeps its captured wake.
    pub fn with_handshake_wake(
        mut self,
        current: impl Fn() -> Option<MacosStartWake> + Send + Sync + 'static,
    ) -> Self {
        self.handshake_wake = Some(Box::new(current));
        self
    }
}

#[cfg(target_os = "macos")]
impl StartAdmission for MacosStartWake {
    fn allows_start(&self) -> bool {
        (self.allowed)()
    }

    fn macos_wake(&self) -> Option<&MacosStartWake> {
        Some(self)
    }
}

#[derive(Clone, Copy)]
struct StartPolicy {
    contract: ConnectionStartContract,
    reserve: bool,
    #[cfg(not(target_os = "android"))]
    desktop_pair: bool,
}

/// The application owns the candidate cache and the cancellable probe requests.
pub type StartProbeRefresh<'a> = std::pin::Pin<
    Box<
        dyn Future<Output = Result<(Vec<ProbeResult>, Option<tokio::time::Instant>), CoreError>>
            + Send
            + 'a,
    >,
>;

#[derive(Clone)]
pub struct MeasuredRoute {
    // An unvalidated physical network still has a handoff cursor. It cannot
    // authorize cache reuse, even if it stays unknown throughout measurement.
    id: Option<NonZeroU64>,
    // Only completed latency samples can survive a round trip through our VPN.
    // Sockets and in-flight requests always use the stricter transport id.
    probe_id: Option<NonZeroU64>,
    changes: watch::Receiver<()>,
    pub started: Instant,
}

pub struct StartProbeRetries<'a> {
    pub measured_route: Option<MeasuredRoute>,
    pub valid_until: Option<tokio::time::Instant>,
    pub before_dispatch: Box<dyn Fn() -> StartProbeRefresh<'a> + Send + Sync + 'a>,
    pub after_rejection: StartProbeRefresh<'a>,
}

enum StartRetries<'a> {
    Disabled,
    Standard,
    Android(StartProbeRetries<'a>),
}

enum ProbeStartUpdate {
    NeedsRefresh,
    Retire,
    Dispatch(Option<(String, Vec<ProbeResult>)>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StalledDataPlaneRecovery {
    RebindUdp,
    RestartLocalTunnel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartCancellationEpoch(u64);

// Readers can overlap (Start, split sync, network observers). Only a pending
// or dispatched local Stop is a writer. Check its epoch under the read guard.
fn start_is_current(
    gate: &tokio::sync::RwLock<()>,
    epoch: &AtomicU64,
    expected: StartCancellationEpoch,
) -> bool {
    gate.try_read()
        .is_ok_and(|_guard| epoch.load(Ordering::SeqCst) == expected.0)
}

/// Authorizes a macOS stall observation only while its intent and local route
/// installation are still current. A repair may restart its own tunnel.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacosStallEpoch {
    start: StartCancellationEpoch,
    route_restart: u64,
}

#[cfg(target_os = "macos")]
struct RouteRestartGuard<'a>(&'a AtomicU64);

#[cfg(target_os = "macos")]
impl Drop for RouteRestartGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StalledDataPlaneRecoveryOutcome {
    Busy,
    Skipped,
    Unsupported,
    Rebound,
    Reconnected,
}

#[derive(Debug)]
pub enum StalledDataPlaneRestartOutcome {
    Busy,
    Skipped,
    Reconnected,
    Failed(CoreError),
}

impl Default for CoreState {
    fn default() -> Self {
        Self {
            phase: Phase::SignedOut,
            connection: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SplitTunnelWarningKind {
    Sync,
    Dns,
    Operation,
    Runtime,
    Storage,
}

#[derive(Debug, Default)]
struct SplitTunnelWarnings {
    sync: Option<String>,
    dns: Option<String>,
    operation: Option<String>,
    runtime: Option<String>,
    storage: Option<String>,
}

impl SplitTunnelWarnings {
    fn current(&self) -> Option<String> {
        self.runtime
            .as_ref()
            .or(self.operation.as_ref())
            .or(self.storage.as_ref())
            .or(self.dns.as_ref())
            .or(self.sync.as_ref())
            .cloned()
    }

    fn set(&mut self, kind: SplitTunnelWarningKind, code: String) -> bool {
        let slot = self.slot(kind);
        if slot.as_deref() == Some(code.as_str()) {
            return false;
        }
        *slot = Some(code);
        true
    }

    fn clear(&mut self, kind: SplitTunnelWarningKind) {
        *self.slot(kind) = None;
    }

    fn clear_all(&mut self) {
        *self = Self::default();
    }

    fn slot(&mut self, kind: SplitTunnelWarningKind) -> &mut Option<String> {
        match kind {
            SplitTunnelWarningKind::Sync => &mut self.sync,
            SplitTunnelWarningKind::Dns => &mut self.dns,
            SplitTunnelWarningKind::Operation => &mut self.operation,
            SplitTunnelWarningKind::Runtime => &mut self.runtime,
            SplitTunnelWarningKind::Storage => &mut self.storage,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreEvent {
    AuthStarted,
    Authenticated,
    PeerBound,
    AccessExpired,
    UpdateRequired,
    MeasurementStarted,
    MeasurementFinished,
    ConnectionStarted,
    ConnectionEstablished,
    StopStarted,
    Stopped,
    ServerUnavailable,
    Failed,
    SignedOut,
}

pub fn reduce(mut state: CoreState, event: CoreEvent) -> CoreState {
    state.phase = match event {
        CoreEvent::AuthStarted => Phase::Authenticating,
        CoreEvent::Authenticated => Phase::NeedsPeerBinding,
        CoreEvent::PeerBound | CoreEvent::MeasurementFinished | CoreEvent::Stopped => Phase::Ready,
        CoreEvent::AccessExpired => Phase::AccessExpired,
        CoreEvent::UpdateRequired => Phase::UpdateRequired,
        CoreEvent::MeasurementStarted => Phase::Measuring,
        CoreEvent::ConnectionStarted => Phase::Connecting,
        CoreEvent::ConnectionEstablished => Phase::Connected,
        CoreEvent::StopStarted => Phase::Stopping,
        CoreEvent::ServerUnavailable => Phase::ServerUnavailable,
        CoreEvent::Failed => Phase::Error,
        CoreEvent::SignedOut => Phase::SignedOut,
    };
    state
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryFacts {
    pub signed_in: bool,
    pub peer_bound: bool,
    pub access_active: bool,
    pub update_required: bool,
    pub tunnel_status: TunnelStatus,
}

pub fn recover_phase(_previous: Phase, facts: RecoveryFacts) -> Phase {
    if !facts.signed_in {
        return Phase::SignedOut;
    }
    if facts.update_required {
        return Phase::UpdateRequired;
    }
    if !facts.access_active {
        return Phase::AccessExpired;
    }
    if !facts.peer_bound {
        return Phase::NeedsPeerBinding;
    }
    match facts.tunnel_status {
        TunnelStatus::Running => Phase::Connected,
        TunnelStatus::Starting => Phase::Connecting,
        TunnelStatus::Stopping => Phase::Stopping,
        _ => Phase::Ready,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeScheduler {
    refresh_seconds: i64,
    last_probe_unix: Option<i64>,
    bootstrapped: bool,
    foreground: bool,
    connected: bool,
}

impl ProbeScheduler {
    pub fn new(refresh_seconds: i64) -> Self {
        Self {
            refresh_seconds,
            last_probe_unix: None,
            bootstrapped: false,
            foreground: true,
            connected: false,
        }
    }

    pub fn set_bootstrapped(&mut self, value: bool) {
        self.bootstrapped = value;
    }

    pub fn set_foreground(&mut self, value: bool) {
        self.foreground = value;
    }

    pub fn set_connected(&mut self, value: bool) {
        self.connected = value;
    }

    pub fn mark_probed(&mut self, now_unix: i64) {
        self.last_probe_unix = Some(now_unix);
    }

    pub fn should_probe(&self, now_unix: i64) -> bool {
        self.bootstrapped
            && self.foreground
            && !self.connected
            && self
                .last_probe_unix
                .is_none_or(|last| now_unix.saturating_sub(last) >= self.refresh_seconds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    delays_millis: Vec<u64>,
}

impl RetryPolicy {
    pub fn new(delays_millis: Vec<u64>) -> Self {
        Self {
            delays_millis: delays_millis.into_iter().take(6).collect(),
        }
    }

    pub fn delays_millis(&self) -> Vec<u64> {
        self.delays_millis.clone()
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            delays_millis: vec![250, 500, 1_000],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreLogEvent {
    pub kind: &'static str,
    pub operation_id: Option<String>,
    pub request_id: Option<String>,
    pub code: Option<String>,
}

pub trait CoreLogger: Send + Sync {
    fn record(&self, event: CoreLogEvent);

    fn record_timed(&self, event: CoreLogEvent, _duration_ms: u64) {
        self.record(event);
    }
}

pub struct NoopLogger;

impl CoreLogger for NoopLogger {
    fn record(&self, _event: CoreLogEvent) {}
}

fn elapsed_millis(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectOptions {
    pub layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    pub egress_mode: EgressMode,
    pub probes: Vec<ProbeResult>,
    pub allow_alternate: bool,
}

impl ConnectOptions {
    pub fn normalized_for_layer(mut self) -> Self {
        if self.layer == Layer::Stray {
            self.tic_connection_mode = TicConnectionMode::Dynamic;
            self.route_mode = RouteMode::Standalone;
        }
        if self.layer == Layer::Stray || self.route_mode == RouteMode::Standalone {
            self.egress_mode = EgressMode::Ipv4;
        }
        self
    }

    pub fn android_default() -> Self {
        Self {
            layer: Layer::Tic,
            tic_connection_mode: TicConnectionMode::Personal,
            route_mode: RouteMode::ViaTak,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        }
    }

    pub fn windows_default() -> Self {
        Self::desktop_default()
    }

    pub fn unix_desktop_default() -> Self {
        Self::desktop_default()
    }

    fn desktop_default() -> Self {
        Self {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: true,
        }
    }
}

#[cfg(test)]
mod platform_default_tests {
    use super::*;

    #[test]
    fn android_defaults_to_personal_tic_via_tak() {
        let options = ConnectOptions::android_default();

        assert_eq!(options.layer, Layer::Tic);
        assert_eq!(options.tic_connection_mode, TicConnectionMode::Personal);
        assert_eq!(options.route_mode, RouteMode::ViaTak);
        assert!(options.probes.is_empty());
        assert!(options.allow_alternate);
    }

    #[test]
    fn windows_defaults_to_dynamic_stray() {
        let options = ConnectOptions::windows_default();

        assert_eq!(options.layer, Layer::Stray);
        assert_eq!(options.tic_connection_mode, TicConnectionMode::Dynamic);
        assert_eq!(options.route_mode, RouteMode::Standalone);
        assert!(options.probes.is_empty());
        assert!(options.allow_alternate);
    }

    #[test]
    fn unix_desktop_defaults_to_dynamic_stray() {
        let options = ConnectOptions::unix_desktop_default();

        assert_eq!(options.layer, Layer::Stray);
        assert_eq!(options.tic_connection_mode, TicConnectionMode::Dynamic);
        assert_eq!(options.route_mode, RouteMode::Standalone);
        assert!(options.probes.is_empty());
        assert!(options.allow_alternate);
    }

    #[test]
    fn stray_never_inherits_personal_tic_preferences() {
        let options = ConnectOptions {
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Personal,
            route_mode: RouteMode::ViaTak,
            egress_mode: EgressMode::PreferIpv6,
            probes: Vec::new(),
            allow_alternate: true,
        }
        .normalized_for_layer();

        assert_eq!(options.tic_connection_mode, TicConnectionMode::Dynamic);
        assert_eq!(options.route_mode, RouteMode::Standalone);
        assert_eq!(options.egress_mode, EgressMode::Ipv4);
    }

    #[test]
    fn standalone_tic_never_uses_ipv6_egress_pool() {
        let options = ConnectOptions {
            layer: Layer::Tic,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::PreferIpv6,
            probes: Vec::new(),
            allow_alternate: true,
        }
        .normalized_for_layer();

        assert_eq!(options.egress_mode, EgressMode::Ipv4);
    }

    #[test]
    fn tic_preferences_are_not_changed_by_normalization() {
        let options = ConnectOptions::android_default().normalized_for_layer();

        assert_eq!(options.layer, Layer::Tic);
        assert_eq!(options.tic_connection_mode, TicConnectionMode::Personal);
        assert_eq!(options.route_mode, RouteMode::ViaTak);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreApiError {
    #[error("авторизация истекла")]
    Unauthorized,
    #[error("срок доступа истёк")]
    AccessExpired,
    #[error("временная ошибка сети")]
    Retryable,
    #[error("панель отклонила запрос: {code}: {message}")]
    Rejected {
        code: String,
        message: String,
        retry_after_seconds: Option<u64>,
    },
}

impl From<ClientApiError> for CoreApiError {
    fn from(error: ClientApiError) -> Self {
        match error {
            ClientApiError::Transport(_) | ClientApiError::ControlTransportUnavailable => {
                Self::Retryable
            }
            ClientApiError::Api { code, message, .. } if code == "invalid_credentials" => {
                Self::Rejected {
                    code,
                    message,
                    retry_after_seconds: None,
                }
            }
            ClientApiError::Api { status, .. } if status.as_u16() == 401 => Self::Unauthorized,
            ClientApiError::Api { code, .. } if code == "access_expired" => Self::AccessExpired,
            ClientApiError::Api {
                code,
                message,
                retry_after_seconds,
                ..
            } if preserves_structured_recovery_error(&code) => Self::Rejected {
                code,
                message,
                retry_after_seconds,
            },
            ClientApiError::Api { status, .. } if status.is_server_error() => Self::Retryable,
            ClientApiError::Api {
                code,
                message,
                retry_after_seconds,
                ..
            } => Self::Rejected {
                code,
                message,
                retry_after_seconds,
            },
            ClientApiError::InvalidErrorResponse { status, .. } if status.is_server_error() => {
                Self::Retryable
            }
            ClientApiError::InvalidPayload { code }
            | ClientApiError::PayloadTooLarge { code, .. } => Self::Rejected {
                code: code.to_string(),
                message: "Панель вернула некорректные данные split-tunnel.".to_string(),
                retry_after_seconds: None,
            },
            ClientApiError::InvalidBaseUrl(_)
            | ClientApiError::InvalidAppVersion(_)
            | ClientApiError::InvalidErrorResponse { .. } => Self::Rejected {
                code: "invalid_client_api_response".to_string(),
                message: "Панель вернула некорректный ответ.".to_string(),
                retry_after_seconds: None,
            },
        }
    }
}

fn preserves_structured_recovery_error(code: &str) -> bool {
    matches!(
        code,
        "configuration_fetch_failed"
            | "probe_targets_unreachable"
            | "connection_stall_verification_unavailable"
            | "operation_in_progress"
            | "device_operation_busy"
            | "standby_unavailable"
    )
}

fn start_bootstrap_network_down(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        let io = error.downcast_ref::<std::io::Error>();
        if io.is_some_and(|error| error.kind() == std::io::ErrorKind::NetworkDown) {
            return true;
        }
        cause = io
            .and_then(std::io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| error.source());
    }
    false
}

fn start_api_error(error: ClientApiError, preserve_recovery_delay: bool) -> CoreApiError {
    match error {
        ClientApiError::Api {
            status,
            code,
            message,
            retry_after_seconds,
            ..
        } if preserve_recovery_delay
            && status.as_u16() == 503
            && code == "connection_retryable" =>
        {
            CoreApiError::Rejected {
                code,
                message,
                retry_after_seconds,
            }
        }
        other => other.into(),
    }
}

#[async_trait]
pub trait CoreApi: Send + Sync {
    fn set_killswitch_recovery(&self, _enabled: bool) {}

    fn reset_transport(&self) -> Result<(), CoreApiError> {
        Ok(())
    }

    async fn bootstrap(&self, access_token: &AccessSnapshot) -> Result<Bootstrap, CoreApiError>;

    async fn start_bootstrap(
        &self,
        access_token: &AccessSnapshot,
        _interrupted: &mut bool,
        _status: &AtomicU16,
    ) -> Result<Bootstrap, CoreApiError> {
        self.bootstrap(access_token).await
    }
    async fn start_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError>;
    async fn start_connection_observing_retry_after(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
        _retry_at: Option<&mut Option<tokio::time::Instant>>,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        self.start_connection(access_token, request).await
    }
    async fn stop_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError>;
    async fn report_redundant_role(
        &self,
        _access_token: &AccessSnapshot,
        _request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn release_redundant_standby(
        &self,
        _access_token: &AccessSnapshot,
        _request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn acquire_redundant_standby(
        &self,
        _access_token: &AccessSnapshot,
        _request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn commit_redundant_candidate(
        &self,
        _access_token: &AccessSnapshot,
        _request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn stop_redundant_connection(
        &self,
        _access_token: &AccessSnapshot,
        _request: &RedundantStopRequest,
        _hint: Option<SessionStopHint>,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn pin_stray(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError>;
    async fn unpin_stray(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError>;
    async fn background_token(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<BackgroundTokenResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn reconcile_operation(
        &self,
        _access_token: &AccessSnapshot,
        _request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn reconcile_background_operation(
        &self,
        _background_token: &str,
        _request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_report_redundant_role(
        &self,
        _background_token: &str,
        _request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_start_connection(
        &self,
        _background_token: &str,
        _request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_release_redundant_standby(
        &self,
        _background_token: &str,
        _request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_acquire_redundant_standby(
        &self,
        _background_token: &str,
        _request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_commit_redundant_candidate(
        &self,
        _background_token: &str,
        _request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_stop_redundant_connection(
        &self,
        _background_token: &str,
        _request: &RedundantStopRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn split_tunnel_revision(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<SplitTunnelRevision, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn split_tunnel_policy(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn update_split_tunnel_settings(
        &self,
        _access_token: &AccessSnapshot,
        _request: &SplitTunnelSettingsUpdate,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn add_split_tunnel_address_rule(
        &self,
        _access_token: &AccessSnapshot,
        _request: &SplitTunnelAddressRuleUpdate,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn remove_split_tunnel_address_rule(
        &self,
        _access_token: &AccessSnapshot,
        _rule_id: i64,
        _scope: SplitTunnelAddressRuleScope,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn report_split_tunnel_apply_result(
        &self,
        _access_token: &AccessSnapshot,
        _request: &SplitTunnelApplyResult,
    ) -> Result<(), CoreApiError> {
        Err(CoreApiError::Retryable)
    }
}

#[async_trait]
impl CoreApi for ClientApi {
    fn set_killswitch_recovery(&self, enabled: bool) {
        ClientApi::set_killswitch_recovery(self, enabled);
    }

    fn reset_transport(&self) -> Result<(), CoreApiError> {
        ClientApi::reset_transport(self).map_err(Into::into)
    }

    async fn bootstrap(&self, access_token: &AccessSnapshot) -> Result<Bootstrap, CoreApiError> {
        ClientApi::bootstrap(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn start_bootstrap(
        &self,
        access_token: &AccessSnapshot,
        interrupted: &mut bool,
        status: &AtomicU16,
    ) -> Result<Bootstrap, CoreApiError> {
        let response = ClientApi::bootstrap_observing_status(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            status,
        )
        .await;
        // A ready HTTP refusal still governs the current attempt, even if a
        // validated handoff arrives on the same wake.
        *interrupted = matches!(&response, Err(ClientApiError::Transport(error))
            if error.is_timeout()
                || nelomai_client_api::is_transient_http_io_failure(error)
                || start_bootstrap_network_down(error));
        response.map_err(Into::into)
    }

    async fn start_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        CoreApi::start_connection_observing_retry_after(self, access_token, request, None).await
    }

    async fn start_connection_observing_retry_after(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionStartRequest,
        retry_at: Option<&mut Option<tokio::time::Instant>>,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        ClientApi::start_connection_observing_retry_after(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
            retry_at,
        )
        .await
        .map_err(|error| {
            let preserve_recovery_delay =
                cfg!(not(target_os = "android")) || request.recovery_contract_version == Some(2);
            start_api_error(error, preserve_recovery_delay)
        })
    }

    async fn stop_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        ClientApi::stop_connection(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn report_redundant_role(
        &self,
        access_token: &AccessSnapshot,
        request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, CoreApiError> {
        ClientApi::report_redundant_role(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn release_redundant_standby(
        &self,
        access_token: &AccessSnapshot,
        request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        ClientApi::release_redundant_standby(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn acquire_redundant_standby(
        &self,
        access_token: &AccessSnapshot,
        request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, CoreApiError> {
        ClientApi::acquire_redundant_standby(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn commit_redundant_candidate(
        &self,
        access_token: &AccessSnapshot,
        request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        ClientApi::commit_redundant_candidate(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn stop_redundant_connection(
        &self,
        access_token: &AccessSnapshot,
        request: &RedundantStopRequest,
        hint: Option<SessionStopHint>,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        ClientApi::stop_redundant_connection(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
            hint,
        )
        .await
        .map_err(Into::into)
    }

    async fn pin_stray(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        ClientApi::pin_stray(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn unpin_stray(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        ClientApi::unpin_stray(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn background_token(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<BackgroundTokenResponse, CoreApiError> {
        ClientApi::background_token(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn reconcile_operation(
        &self,
        access_token: &AccessSnapshot,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        ClientApi::reconcile_operation(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
            // Core atomically invalidates cancelled v2 caches and fences
            // offline reuse before accepting logical cleanup without an ACK.
            true,
        )
        .await
        .map_err(Into::into)
    }

    async fn reconcile_background_operation(
        &self,
        background_token: &str,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        ClientApi::reconcile_background_operation(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_report_redundant_role(
        &self,
        background_token: &str,
        request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, CoreApiError> {
        ClientApi::background_report_redundant_role(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_start_connection(
        &self,
        background_token: &str,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, CoreApiError> {
        ClientApi::background_start_connection(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_release_redundant_standby(
        &self,
        background_token: &str,
        request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        ClientApi::background_release_redundant_standby(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_acquire_redundant_standby(
        &self,
        background_token: &str,
        request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, CoreApiError> {
        ClientApi::background_acquire_redundant_standby(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_commit_redundant_candidate(
        &self,
        background_token: &str,
        request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, CoreApiError> {
        ClientApi::background_commit_redundant_candidate(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn background_stop_redundant_connection(
        &self,
        background_token: &str,
        request: &RedundantStopRequest,
    ) -> Result<ConnectionOperationResponse, CoreApiError> {
        ClientApi::background_stop_redundant_connection(self, background_token, request)
            .await
            .map_err(Into::into)
    }

    async fn split_tunnel_revision(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<SplitTunnelRevision, CoreApiError> {
        ClientApi::split_tunnel_revision(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn split_tunnel_policy(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        ClientApi::split_tunnel_policy(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn update_split_tunnel_settings(
        &self,
        access_token: &AccessSnapshot,
        request: &SplitTunnelSettingsUpdate,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        ClientApi::update_split_tunnel_settings(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn add_split_tunnel_address_rule(
        &self,
        access_token: &AccessSnapshot,
        request: &SplitTunnelAddressRuleUpdate,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        ClientApi::add_split_tunnel_address_rule(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn remove_split_tunnel_address_rule(
        &self,
        access_token: &AccessSnapshot,
        rule_id: i64,
        scope: SplitTunnelAddressRuleScope,
    ) -> Result<SplitTunnelPolicy, CoreApiError> {
        ClientApi::remove_split_tunnel_address_rule(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            rule_id,
            scope,
        )
        .await
        .map_err(Into::into)
    }

    async fn report_split_tunnel_apply_result(
        &self,
        access_token: &AccessSnapshot,
        request: &SplitTunnelApplyResult,
    ) -> Result<(), CoreApiError> {
        ClientApi::report_split_tunnel_apply_result(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
}

enum ReconcileScope<'a> {
    Unscoped,
    PendingStart(&'a StoredPendingStart, StartCancellationEpoch),
    Stop(StartCancellationEpoch),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopReplay {
    StartReconciliation,
    Explicit,
    Worker,
}

#[derive(Clone, Copy)]
enum StopIdentity<'a> {
    Direct,
    Passive,
    Journaled(&'a str),
}

#[derive(Clone, Copy)]
enum ConnectionOperation<'a> {
    Stop(
        &'a (dyn Fn() -> bool + Sync),
        Option<StartCancellationEpoch>,
    ),
    PinStray,
    UnpinStray,
}

#[derive(Clone, Copy)]
enum FailedStartStage {
    Preparation,
    Storage,
    Local,
}

#[derive(Clone, Copy)]
struct FailedStartContext<'a> {
    start_guard: Option<StartingKillSwitch>,
    access_token: &'a AccessSnapshot,
    connection: &'a Connection,
    request_id: &'a str,
    operation_id: &'a str,
    redundant_session_id: Option<&'a str>,
    async_stop_v1: bool,
    invalidated_lease_ids: Option<&'a [String]>,
    #[cfg(not(target_os = "android"))]
    desktop_pair: bool,
    cancel_epoch: StartCancellationEpoch,
}

#[derive(Default)]
struct StopJournalOptions<'a> {
    restore_killswitch_off: bool,
    inferred_release: bool,
    background_cleanup: bool,
    start_operation_id: Option<&'a str>,
    invalidated_lease_ids: Option<&'a [String]>,
}

impl FailedStartStage {
    fn log_kind(self) -> &'static str {
        match self {
            Self::Preparation => "connection.start_preparation_failed",
            Self::Storage => "connection.start_storage_failed",
            Self::Local => "connection.local_start_failed",
        }
    }

    fn local_start_may_be_incomplete(self) -> bool {
        matches!(self, Self::Local)
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("исход авторизации неизвестен; требуется явный повторный вход")]
    AuthenticationOutcomeUnknown,
    #[error("требуется восстановление авторизации контейнером")]
    AuthRecoveryRequired,
    #[error("обновление авторизации ещё не завершилось")]
    AuthRefreshPending,
    #[error("требуется вход в приложение")]
    SignedOut,
    #[error("срок доступа истёк")]
    AccessExpired,
    #[error("требуется обязательное обновление приложения")]
    UpdateRequired,
    #[error("сохранённое подключение недоступно")]
    SavedConnectionUnavailable,
    #[error("запуск подключения отменён")]
    StartCancelled,
    #[error("автоматическое восстановление ждёт готовности сети")]
    RecoveryDeferred,
    #[error("защищённое хранилище недоступно")]
    Storage,
    #[error(transparent)]
    Api(CoreApiError),
    #[error("не удалось изменить состояние туннеля: {0}")]
    Tunnel(String),
    #[error("не удалось применить политику split-tunnel: {0}")]
    SplitTunnel(String),
}

#[async_trait]
pub trait RuntimeStartPreflight: Send + Sync {
    async fn before_tunnel_start(&self) -> Result<(), CoreError>;
    /// Recheck admission while holding the actual lifecycle writer gate.
    /// This must not recover, wait for coordinator execution, or acquire writer
    /// quiescence: a transition may already be waiting for this same gate.
    fn check_start_barrier(&self) -> Result<(), CoreError>;
}

pub struct AllowRuntimeStart;

#[async_trait]
impl RuntimeStartPreflight for AllowRuntimeStart {
    async fn before_tunnel_start(&self) -> Result<(), CoreError> {
        Ok(())
    }
    fn check_start_barrier(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

impl From<TunnelError> for CoreError {
    fn from(error: TunnelError) -> Self {
        match error {
            TunnelError::Backend(code) => Self::Tunnel(code),
            TunnelError::InvalidOptions { code } => Self::Tunnel(code.to_string()),
        }
    }
}

impl From<CoreApiError> for CoreError {
    fn from(error: CoreApiError) -> Self {
        match error {
            CoreApiError::Unauthorized => Self::SignedOut,
            CoreApiError::AccessExpired => Self::AccessExpired,
            CoreApiError::Rejected { ref code, .. } if code == "critical_update_required" => {
                Self::UpdateRequired
            }
            other => Self::Api(other),
        }
    }
}

/// Capture before reading the native owner. A reply belongs to this local
/// cancellation epoch and observation order, not to whichever operation is current later.
#[derive(Clone, Debug)]
pub struct ForegroundObservation {
    epoch: u64,
    sequence: u64,
    state: CoreState,
}

impl ForegroundObservation {
    pub fn phase(&self) -> Phase {
        self.state.phase
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeConnectionIntent {
    pub generation: u64,
    pub desired_active: bool,
}

#[derive(Clone)]
struct StartNetworkTransport {
    last_reset: watch::Receiver<()>,
    route: Option<NonZeroU64>,
}

struct StartBootstrapTransport {
    handoff_grace_until: Option<tokio::time::Instant>,
    replayed_handoff: bool,
    replayed_availability: bool,
}

const START_HANDOFF_GRACE: Duration = Duration::from_millis(2_500);
// A default network can take several seconds to reach VALIDATED after
// mobile loss. Keep one absolute limit across warm-pool and auth retries.
const START_BOOTSTRAP_VALIDATION_GRACE: Duration = Duration::from_secs(6);

enum BootstrapRetry {
    Handoff,
    Available,
    WarmPoolExpired,
}

struct BootstrapGet {
    response: Result<Bootstrap, CoreApiError>,
    interrupted: bool,
}

impl BootstrapGet {
    fn is_retryable(&self) -> bool {
        matches!(&self.response, Err(CoreApiError::Retryable))
    }
}

fn bootstrap_refused(status: &AtomicU16) -> bool {
    let status = status.load(Ordering::Relaxed);
    status != 0 && !(200..300).contains(&status)
}

async fn wait_for_start_network(
    handoff: &mut watch::Receiver<()>,
    available: Option<&mut watch::Receiver<()>>,
) -> BootstrapRetry {
    let availability = async {
        match available {
            Some(available) => available.changed().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        Ok(()) = handoff.changed() => BootstrapRetry::Handoff,
        Ok(()) = availability => BootstrapRetry::Available,
        else => std::future::pending().await,
    }
}

// Only the interrupted GET may wait past the warm pool deadline. Keep
// its notification pending until the same poll sees a usable default.
// Never borrow extra time from a delayed executor or a second auth read.
async fn interrupted_bootstrap_wake(
    handoff: &watch::Receiver<()>,
    available: Option<&watch::Receiver<()>>,
    grace: tokio::time::Instant,
    warm: bool,
    route_ready: impl Fn() -> bool,
) -> Option<BootstrapRetry> {
    use tokio::time::{sleep_until, Instant};
    let limit = grace + START_BOOTSTRAP_VALIDATION_GRACE;
    let mut changes = handoff.clone();
    let mut usable = available.cloned();
    let mut pending = None;
    loop {
        let now = Instant::now();
        if now >= limit {
            return None;
        }
        let expired = now >= grace;
        if (expired || pending.is_some()) && route_ready() {
            if Instant::now() >= limit {
                return None;
            }
            if handoff.has_changed().unwrap_or(false) {
                return Some(BootstrapRetry::Handoff);
            }
            if available.is_some_and(|rx| rx.has_changed().unwrap_or(false)) {
                return Some(BootstrapRetry::Available);
            }
            return pending.or_else(|| warm.then_some(BootstrapRetry::WarmPoolExpired));
        }
        let boundary = if expired { limit } else { grace };
        // At the short boundary recheck the route even if Kotlin is
        // still draining the callback that woke us.
        let check = if pending.is_some() {
            boundary.min(now + Duration::from_millis(75))
        } else {
            boundary
        };
        tokio::select! {
            _ = sleep_until(check) => {}
            wake = wait_for_start_network(&mut changes, usable.as_mut()) => pending = Some(wake),
        }
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn interrupted_bootstrap_checks_pending_validation_at_both_deadlines() {
    use std::sync::atomic::AtomicBool;
    use tokio::time::{advance, Instant};
    for late in [false, true] {
        let (_tx, changes) = watch::channel(());
        let (notify, usable) = watch::channel(());
        let ready = AtomicBool::new(false);
        let grace = Instant::now() + START_HANDOFF_GRACE;
        let delta = if late {
            START_BOOTSTRAP_VALIDATION_GRACE
        } else {
            Duration::ZERO
        };
        let wake = interrupted_bootstrap_wake(&changes, Some(&usable), grace, false, || {
            ready.load(Ordering::SeqCst)
        });
        tokio::pin!(wake);
        let poll = |mut future: std::pin::Pin<
            &mut (dyn Future<Output = Option<BootstrapRetry>> + Send),
        >| {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
        };
        poll(wake.as_mut());
        advance(START_HANDOFF_GRACE + delta - Duration::from_millis(40)).await;
        notify.send_replace(());
        poll(wake.as_mut());
        ready.store(true, Ordering::SeqCst);
        advance(Duration::from_millis(40)).await;
        let result = wake.await;
        if late {
            assert!(result.is_none());
        } else {
            assert!(matches!(result, Some(BootstrapRetry::Available)));
        }
    }
}

async fn bootstrap_wake_unless<T>(
    event: impl Future<Output = T>,
    suppress: impl FnOnce() -> bool,
) -> T {
    let event = event.await;
    if suppress() {
        std::future::pending().await
    } else {
        event
    }
}

#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct ForegroundStop {
    waiters: usize,
    confirmed: Option<(
        StoredPendingCompensationStop,
        nelomai_client_tunnel::redundancy::SessionScope,
    )>,
}

pub struct ClientCore<A, S, T, L> {
    api: Arc<A>,
    store: Arc<S>,
    tunnel: Arc<T>,
    logger: Arc<L>,
    auth: Arc<dyn RuntimeAuthProvider>,
    state: Arc<Mutex<CoreState>>,
    intent_recovery_gate: Arc<Mutex<()>>,
    #[cfg(not(target_os = "android"))]
    desktop_sync_gate: Mutex<desktop_runtime::CandidateWatchdog>,
    #[cfg(not(target_os = "android"))]
    unscoped_bootstrap_stop_projection: Mutex<Option<(String, Connection)>>,
    #[cfg(not(target_os = "android"))]
    connection_owner: Mutex<DesktopConnectionOwner>,
    recovered_native_transition: Mutex<Option<(CoreState, StartCancellationEpoch)>>,
    foreground_sequence: AtomicU64,
    foreground_intent: Mutex<Option<(u64, NativeConnectionIntent)>>,
    runtime_writers: Arc<RuntimeWriterGates>,
    start_cancel_epoch: Arc<AtomicU64>,
    runtime_stop_epoch: Arc<AtomicU64>,
    #[cfg(target_os = "macos")]
    route_restart_epoch: AtomicU64,
    local_stop_gate: Arc<tokio::sync::RwLock<()>>,
    killswitch_requested: Arc<AtomicBool>,
    start_in_progress: AtomicBool,
    #[cfg(not(target_os = "android"))]
    foreground_stop: std::sync::Mutex<ForegroundStop>,
    pending_start_active: AtomicBool,
    start_retry_wake: Arc<Notify>,
    start_network_changes: Option<std::sync::Mutex<StartNetworkTransport>>,
    android_start_route: Option<Box<dyn Fn() -> Option<NonZeroU64> + Send + Sync>>,
    android_probe_route: Option<Box<dyn Fn() -> Option<NonZeroU64> + Send + Sync>>,
    // The first validated route and recovery of the same handle can wake a
    // safe GET. Only the separate handoff observer can replay a mutation.
    android_start_network_available: Option<watch::Receiver<()>>,
    local_user_stop_pending: Arc<AtomicBool>,
    active_recovery_episode: Mutex<Option<ActiveRecoveryEpisode>>,
    stalled_session_retry: Mutex<Option<StalledSessionRetry>>,
    #[cfg(target_os = "android")]
    android_probe_members: std::sync::Mutex<AndroidProbeMembers>,
    connection_gate: Arc<Mutex<()>>,
    stray_pin_gate: Mutex<()>,
    split_tunnel_store: Arc<dyn SplitTunnelStore>,
    split_tunnel_gate: Arc<Mutex<()>>,
    split_tunnel_packages: RwLock<Vec<SplitTunnelSelectedPackage>>,
    split_tunnel_options: Mutex<split_tunnel::RunningSplitTunnelOptions>,
    dns_servers: RwLock<Vec<IpAddr>>,
    dns46_dot: RwLock<(i64, Option<(nelomai_contracts::Dns46DotCapability, i64)>)>,
    split_tunnel_warning: Mutex<SplitTunnelWarnings>,
    physical_network_change: Mutex<split_tunnel::PhysicalNetworkChangeDetector>,
    #[cfg(not(target_os = "android"))]
    desktop_domain_refresh: Mutex<Option<split_tunnel::DesktopDomainRefresh>>,
    offline_connection_quarantine: RwLock<HashSet<String>>,
    retry_policy: RetryPolicy,
}

impl<A, S, T, L> ClientCore<A, S, T, L>
where
    A: CoreApi,
    S: RuntimeStateStore,
    T: TunnelController,
    L: CoreLogger,
{
    pub fn new(
        api: Arc<A>,
        store: Arc<S>,
        auth: Arc<dyn RuntimeAuthProvider>,
        local: Arc<CoreLocalStop<T>>,
        logger: Arc<L>,
    ) -> Self {
        Self::with_split_tunnel_store(
            api,
            store,
            Arc::new(MemorySplitTunnelStore::default()),
            auth,
            local,
            logger,
        )
    }

    pub fn with_split_tunnel_store(
        api: Arc<A>,
        store: Arc<S>,
        split_tunnel_store: Arc<dyn SplitTunnelStore>,
        auth: Arc<dyn RuntimeAuthProvider>,
        local: Arc<CoreLocalStop<T>>,
        logger: Arc<L>,
    ) -> Self {
        let pending_start_active = store
            .load()
            .ok()
            .flatten()
            .is_some_and(|stored| stored.pending_start.is_some());
        Self {
            api,
            store,
            tunnel: local.tunnel.clone(),
            logger,
            auth,
            state: local.state.clone(),
            intent_recovery_gate: local.writers.intent.clone(),
            #[cfg(not(target_os = "android"))]
            desktop_sync_gate: Mutex::default(),
            #[cfg(not(target_os = "android"))]
            unscoped_bootstrap_stop_projection: Mutex::new(None),
            #[cfg(not(target_os = "android"))]
            connection_owner: Mutex::default(),
            recovered_native_transition: Mutex::new(None),
            foreground_sequence: AtomicU64::new(0),
            foreground_intent: Mutex::new(None),
            runtime_writers: local.writers.clone(),
            start_cancel_epoch: local.epoch.clone(),
            runtime_stop_epoch: local.runtime_stop_epoch.clone(),
            #[cfg(target_os = "macos")]
            route_restart_epoch: AtomicU64::new(0),
            local_stop_gate: local.stop_gate.clone(),
            killswitch_requested: local.killswitch_requested.clone(),
            start_in_progress: AtomicBool::new(false),
            #[cfg(not(target_os = "android"))]
            foreground_stop: Default::default(),
            pending_start_active: AtomicBool::new(pending_start_active),
            start_retry_wake: local.wake.clone(),
            start_network_changes: None,
            android_start_route: None,
            android_probe_route: None,
            android_start_network_available: None,
            local_user_stop_pending: local.user_stop_pending.clone(),
            active_recovery_episode: Mutex::new(None),
            stalled_session_retry: Mutex::new(None),
            #[cfg(target_os = "android")]
            android_probe_members: std::sync::Mutex::default(),
            connection_gate: local.writers.connection.clone(),
            stray_pin_gate: Mutex::new(()),
            split_tunnel_store,
            split_tunnel_gate: local.writers.split.clone(),
            split_tunnel_packages: RwLock::new(Vec::new()),
            split_tunnel_options: Mutex::new(split_tunnel::RunningSplitTunnelOptions::default()),
            dns_servers: RwLock::new(Vec::new()),
            dns46_dot: RwLock::new((0, None)),
            split_tunnel_warning: Mutex::new(SplitTunnelWarnings::default()),
            #[cfg(not(target_os = "android"))]
            desktop_domain_refresh: Mutex::new(None),
            physical_network_change: Mutex::new(
                split_tunnel::PhysicalNetworkChangeDetector::default(),
            ),
            offline_connection_quarantine: RwLock::new(HashSet::new()),
            retry_policy: RetryPolicy::default(),
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    pub fn with_start_network_changes(mut self, network_changes: watch::Receiver<()>) -> Self {
        self.start_network_changes = Some(std::sync::Mutex::new(StartNetworkTransport {
            last_reset: network_changes,
            route: None,
        }));
        self
    }

    pub fn with_android_start_route(
        mut self,
        network_available: watch::Receiver<()>,
        route: impl Fn() -> Option<NonZeroU64> + Send + Sync + 'static,
    ) -> Self {
        self.android_start_route = Some(Box::new(route));
        self.android_start_network_available = Some(network_available);
        if let Some(transport) = &self.start_network_changes {
            let mut transport = transport
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            transport.route = self.read_android_start_route(&transport.last_reset);
        }
        self
    }

    pub fn with_android_probe_route(
        mut self,
        route: impl Fn() -> Option<NonZeroU64> + Send + Sync + 'static,
    ) -> Self {
        self.android_probe_route = Some(Box::new(route));
        self
    }

    pub fn runtime_writer_gates(&self) -> Arc<RuntimeWriterGates> {
        self.runtime_writers.clone()
    }

    pub fn set_killswitch_preference(&self, enabled: bool) {
        self.killswitch_requested.store(enabled, Ordering::Release);
        self.api.set_killswitch_recovery(enabled);
    }

    pub fn killswitch_requested(&self) -> bool {
        self.killswitch_requested.load(Ordering::Acquire)
    }

    fn killswitch_enable_failure(&self, kind: &'static str, error: CoreError) -> CoreError {
        let code = match &error {
            CoreError::Tunnel(code) => killswitch_tunnel_diagnostic_code(code),
            CoreError::Storage => "storage_failed",
            CoreError::Api(CoreApiError::Rejected { code, .. })
                if kind == "kill_switch.enable_pair" && code == "invalid_client_api_response" =>
            {
                "pair_receipt_mismatch"
            }
            CoreError::StartCancelled => "cancelled",
            _ => "unclassified_failure",
        };
        record_killswitch(self.logger.as_ref(), kind, code);
        error
    }

    pub async fn killswitch_supported_for_enable(&self) -> Result<bool, CoreError> {
        self.read_killswitch_status(true)
            .await
            .map(|status| status.is_some())
    }

    pub async fn killswitch_status(&self) -> Result<Option<KillSwitchState>, CoreError> {
        self.read_killswitch_status(false).await
    }

    async fn read_killswitch_status(
        &self,
        for_enable: bool,
    ) -> Result<Option<KillSwitchState>, CoreError> {
        // Only the explicit preflight needs a native cause before UI error
        // mapping. Status polling already has deduplicated diagnostics.
        let failed = |kind, error: TunnelError| {
            if for_enable {
                self.killswitch_enable_failure(kind, error.into())
            } else {
                error.into()
            }
        };
        if !self
            .tunnel
            .desktop_killswitch_supported()
            .await
            .map_err(|error| failed("kill_switch.enable_support", error))?
        {
            return Ok(None);
        }
        self.tunnel
            .desktop_killswitch(KillSwitchAction::Status)
            .await
            .map(Some)
            .map_err(|error| failed("kill_switch.enable_status", error))
    }

    pub async fn killswitch_path_health(&self) -> Result<Option<bool>, CoreError> {
        let _writer = self.connection_gate.lock().await;
        self.killswitch_path_health_locked().await
    }

    #[cfg(not(target_os = "android"))]
    async fn desktop_pair_killswitch_health_locked(&self) -> Result<Option<bool>, CoreError> {
        use nelomai_client_tunnel::redundancy::session::SessionPhase;
        Ok(self
            .desktop_redundancy_status_locked()
            .await?
            .map(|snapshot| {
                snapshot.session.phase == SessionPhase::Running
                    && snapshot.primary_ready
                    && !snapshot.stalled
                    && !snapshot.cleanup_pending
            }))
    }

    async fn killswitch_path_health_locked(&self) -> Result<Option<bool>, CoreError> {
        let (status, ready) = self.tunnel.status_with_readiness().await?;
        match status {
            TunnelStatus::Stopped | TunnelStatus::Failed => return Ok(Some(false)),
            TunnelStatus::Running if !ready => return Ok(Some(false)),
            TunnelStatus::Running => (),
            _ => return Ok(None),
        }
        #[cfg(not(target_os = "android"))]
        if let Some(ready) = self.desktop_pair_killswitch_health_locked().await? {
            return Ok(Some(ready));
        }
        let metrics = self.tunnel.metrics(false).await?;
        let handshake = metrics.and_then(|metrics| metrics.latest_handshake_epoch_millis);
        Ok(handshake.and_then(|timestamp| {
            let age = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_millis()
                .checked_sub(u128::from(timestamp))?;
            (age < Duration::from_secs(180).as_millis()).then_some(true)
        }))
    }

    /// Applying a disable removes native enforcement and commits the disabled
    /// preference before another connection can read it.
    pub async fn apply_killswitch_preference(
        &self,
        enabled: bool,
        check_disable: impl FnOnce() -> Result<(), CoreError>,
        commit_disable: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<Option<KillSwitchState>, CoreError> {
        let _split = self.split_tunnel_gate.lock().await;
        let _connection = self.connection_gate.lock().await;
        if enabled {
            self.set_killswitch_preference(true);
            // Capture the failed step before fallback Stop replaces its error.
            let failed = |kind, error| self.killswitch_enable_failure(kind, error);
            if !self
                .tunnel
                .desktop_killswitch_supported()
                .await
                .map_err(|e| failed("kill_switch.enable_support", e.into()))?
            {
                return Err(failed(
                    "kill_switch.enable_support",
                    killswitch_unavailable(),
                ));
            }
            let state = self.state.lock().await.clone();
            if let Some(connection) = state.connection.filter(|_| state.phase == Phase::Connected) {
                // The scoped receipt verifies both ownership and readiness. Arm
                // also rechecks readiness inside the native pair actor.
                #[cfg(not(target_os = "android"))]
                let pair_ready = self
                    .desktop_pair_killswitch_health_locked()
                    .await
                    .map_err(|e| failed("kill_switch.enable_pair", e))?;
                #[cfg(target_os = "android")]
                let pair_ready: Option<bool> = None;
                if let Some(ready) = pair_ready {
                    if !ready {
                        record_killswitch(
                            self.logger.as_ref(),
                            "kill_switch.enable_pair",
                            "path_pending",
                        );
                        return Err(killswitch_unavailable());
                    }
                } else if !self
                    .tunnel
                    .owns_redundant_session()
                    .await
                    .map_err(|e| failed("kill_switch.enable_owner", e.into()))?
                {
                    self.ensure_awg3_handshake(
                        &connection.lease_id,
                        None,
                        self.start_cancellation_epoch(),
                        #[cfg(target_os = "macos")]
                        None,
                    )
                    .await
                    .map_err(|e| failed("kill_switch.enable_handshake", e))?;
                }
                self.arm_killswitch().await?;
                return Ok(Some(KillSwitchState::Enforced));
            }
            self.killswitch_status()
                .await
                .map_err(|e| failed("kill_switch.enable_status", e))
        } else {
            let requested = self.killswitch_requested();
            let restore_on_failure = requested
                && !matches!(
                    self.killswitch_status().await,
                    Ok(None | Some(KillSwitchState::Off))
                );
            if restore_on_failure
                && !matches!(self.killswitch_path_health_locked().await, Ok(Some(true)))
            {
                return Err(CoreError::Tunnel("desktop_killswitch_requires_stop".into()));
            }
            check_disable()?;
            let release = if requested {
                release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref()))
                    .await
                    .map_err(CoreError::from)
            } else {
                Ok(())
            };
            if let Err(error) = release.and_then(|()| commit_disable()) {
                // A failed commit or a lost Release response can follow actual
                // removal of the guard. Keep the prior protection under the
                // same connection gate. A pending Stop can still fail, so
                // only a confirmed concurrent shutdown can skip restoration.
                let already_stopped = matches!(error, CoreError::StartCancelled)
                    && matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped));
                if restore_on_failure
                    && self.killswitch_requested()
                    && !already_stopped
                    && !matches!(
                        self.killswitch_status().await,
                        Ok(Some(KillSwitchState::Enforced))
                    )
                    && self.arm_killswitch().await.is_err()
                    && !matches!(
                        self.killswitch_status().await,
                        Ok(Some(KillSwitchState::Enforced))
                    )
                {
                    return Err(CoreError::Tunnel(
                        DESKTOP_KILLSWITCH_RESTORE_UNCONFIRMED.into(),
                    ));
                }
                return Err(error);
            }
            Ok(Some(KillSwitchState::Off))
        }
    }

    pub async fn release_stopped_killswitch(
        &self,
        check_disable: impl FnOnce() -> Result<(), CoreError>,
        commit_disable: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        let _split = self.split_tunnel_gate.lock().await;
        let _connection = self.connection_gate.lock().await;
        check_disable()?;
        let release = self.tunnel.release_stopped_killswitch().await;
        let code = match &release {
            Ok(()) => "off",
            Err(TunnelError::Backend(code)) => killswitch_tunnel_diagnostic_code(code),
            Err(TunnelError::InvalidOptions { .. }) => "invalid_options",
        };
        record_killswitch(self.logger.as_ref(), "kill_switch.release_stopped", code);
        release?;
        commit_disable()
    }

    async fn starting_killswitch(&self) -> Result<Option<StartingKillSwitch>, CoreError> {
        if !self.killswitch_requested() {
            return Ok(None);
        }
        let result = async {
            if !self.tunnel.desktop_killswitch_supported().await? {
                return Err(killswitch_unavailable());
            }
            match self
                .tunnel
                .desktop_killswitch(KillSwitchAction::Status)
                .await
            {
                Ok(KillSwitchState::Off) => Ok(StartingKillSwitch::Off),
                Ok(KillSwitchState::Enforced) => Ok(StartingKillSwitch::Retained),
                #[cfg(target_os = "linux")]
                Err(TunnelError::Backend(code))
                    if matches!(
                        code.as_str(),
                        nelomai_client_tunnel::LEGACY_LINUX_OIF_POLICY
                            | nelomai_client_tunnel::LEGACY_LINUX_LAN_POLICY
                    ) =>
                {
                    // Native Start verifies ownership again and replaces the guard before routing.
                    Ok(StartingKillSwitch::Retained)
                }
                Err(error) => Err(error.into()),
            }
        }
        .await;
        let code = match &result {
            Ok(StartingKillSwitch::Off) => "off",
            Ok(StartingKillSwitch::Retained) => "retained",
            Err(CoreError::Tunnel(code)) => killswitch_tunnel_diagnostic_code(code),
            Err(_) => "unclassified_failure",
        };
        record_killswitch(self.logger.as_ref(), "kill_switch.start_check", code);
        result.map(Some)
    }

    async fn arm_killswitch(&self) -> Result<(), CoreError> {
        let result = match self.tunnel.desktop_killswitch(KillSwitchAction::Arm).await {
            Ok(KillSwitchState::Enforced) => Ok(()),
            Ok(KillSwitchState::Off) => Err(killswitch_unavailable()),
            Err(error) => Err(error.into()),
        };
        let code = match &result {
            Ok(()) => "enforced",
            Err(CoreError::Tunnel(code)) => killswitch_tunnel_diagnostic_code(code),
            Err(_) => "unclassified_failure",
        };
        record_killswitch(self.logger.as_ref(), "kill_switch.arm", code);
        result
    }

    #[cfg(not(target_os = "android"))]
    async fn release_requested_killswitch(&self) -> Result<(), CoreError> {
        if self.killswitch_requested.load(Ordering::Acquire) {
            release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref())).await?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    async fn stop_with_requested_killswitch(&self) -> Result<bool, CoreError> {
        if !self.killswitch_requested() || !self.tunnel.desktop_killswitch_supported().await? {
            return Ok(false);
        }
        if !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped)) {
            self.tunnel.stop().await?;
        }
        self.release_requested_killswitch().await?;
        Ok(true)
    }

    pub fn set_dns_servers(&self, servers: Vec<IpAddr>) {
        if let Ok(mut current) = self.dns_servers.write() {
            *current = servers;
        }
    }

    fn quarantine_offline_connection(&self, lease_id: &str) {
        if let Ok(mut quarantined) = self.offline_connection_quarantine.write() {
            quarantined.insert(lease_id.to_string());
        }
    }

    fn clear_offline_connection_quarantine(&self, lease_id: &str) {
        if let Ok(mut quarantined) = self.offline_connection_quarantine.write() {
            quarantined.remove(lease_id);
        }
    }

    fn clear_all_offline_connection_quarantines(&self) {
        if let Ok(mut quarantined) = self.offline_connection_quarantine.write() {
            quarantined.clear();
        }
    }

    fn offline_connection_is_quarantined(&self, lease_id: &str) -> bool {
        self.offline_connection_quarantine
            .read()
            .map(|quarantined| quarantined.contains(lease_id))
            .unwrap_or(true)
    }

    pub(crate) fn with_dns_servers(&self, mut options: TunnelOptions) -> TunnelOptions {
        options.dns_servers = self
            .dns_servers
            .read()
            .map(|servers| servers.clone())
            .unwrap_or_default();
        options.dns46_dot = None;
        options.dns46_dot_expires_at_unix = 0;
        if let Ok(dot) = self.dns46_dot.read() {
            options.dns46_dot = dot.1.as_ref().map(|(metadata, _)| metadata.clone());
            options.dns46_dot_expires_at_unix =
                dot.1.as_ref().map(|(_, expiry)| *expiry).unwrap_or(0);
        }
        options
    }

    async fn set_split_tunnel_warning(
        &self,
        kind: SplitTunnelWarningKind,
        code: impl Into<String>,
    ) -> bool {
        self.split_tunnel_warning
            .lock()
            .await
            .set(kind, code.into())
    }

    async fn clear_split_tunnel_warning(&self, kind: SplitTunnelWarningKind) {
        self.split_tunnel_warning.lock().await.clear(kind);
    }

    async fn clear_all_split_tunnel_warnings(&self) {
        self.split_tunnel_warning.lock().await.clear_all();
    }

    pub fn runtime_channel_closed(&self) -> bool {
        self.auth.is_channel_closed()
    }

    pub fn logout_recovery_pending(&self) -> bool {
        self.auth.logout_recovery_pending()
    }

    async fn disconnected_presentation(&self) -> CoreState {
        let mut state = self.state.lock().await.clone();
        if matches!(
            state.phase,
            Phase::Ready | Phase::Connecting | Phase::Connected | Phase::Stopping
        ) {
            state.phase = Phase::Error;
            state.connection = None;
        }
        // Presentation only: the private reader owns native Stop and retains
        // all durable cleanup/auth records. Error does not grant a fresh Start.
        state
    }

    pub async fn state(&self) -> CoreState {
        self.state_with_confirmation().await.0
    }

    /// The boolean confirms Running in this observation only. A cached
    /// Connected still owns Stop, even when a writer prevents a status read.
    pub async fn state_with_confirmation(&self) -> (CoreState, bool) {
        self.observe_state(None).await
    }

    /// Only the cleanup worker holds lifecycle during this observation.
    /// A foreground reader can still wait for the final post-Logout phase.
    pub async fn state_for_pending_stop(&self, epoch: StartCancellationEpoch) -> CoreState {
        self.observe_state(Some(epoch)).await.0
    }

    async fn observe_state(
        &self,
        pending_stop: Option<StartCancellationEpoch>,
    ) -> (CoreState, bool) {
        if self.runtime_channel_closed() {
            return (self.disconnected_presentation().await, false);
        }
        let epoch = self.start_cancel_epoch.load(Ordering::SeqCst);
        let foreground_sequence = self.foreground_sequence.load(Ordering::SeqCst);
        let current = self.state.lock().await.clone();
        if matches!(current.phase, Phase::Connecting | Phase::Stopping) {
            // A recovered native start has no local operation to finish its phase
            // and desktop has no quick-state event. Reuse native reconciliation,
            // but never compete with a local Start/Stop or an unresolved start.
            let Ok(_guard) = self.connection_gate.try_lock() else {
                return (current, false);
            };
            let latest = self.state.lock().await.clone();
            let recovered = self.recovered_native_transition.lock().await.clone();
            let recovered = recovered.filter(|(expected, epoch)| {
                *expected == latest && self.ensure_start_not_cancelled(*epoch).is_ok()
            });
            if !matches!(latest.phase, Phase::Connecting | Phase::Stopping)
                || (latest.phase == Phase::Stopping && recovered.is_none())
                || self
                    .has_stalled_local_restart(latest.connection.as_ref())
                    .await
                || self.start_in_progress.load(Ordering::SeqCst)
                || self.pending_start_active.load(Ordering::SeqCst)
            {
                return (latest, false);
            }
            let (next, owner) = self
                .reconcile_tunnel_state(Some(&latest), pending_stop)
                .await;
            if let Some((_, epoch)) = recovered {
                let restore = {
                    let state = self.state.lock().await;
                    let mut pending = self.recovered_native_transition.lock().await;
                    if *state == next
                        && next.connection == latest.connection
                        && self.ensure_start_not_cancelled(epoch).is_ok()
                        && pending.as_ref() == Some(&(latest, epoch))
                    {
                        *pending = matches!(next.phase, Phase::Connecting | Phase::Stopping)
                            .then(|| (next.clone(), epoch));
                        next.phase == Phase::Connected
                    } else {
                        false
                    }
                };
                if restore {
                    // Restoration can wait on the panel. Stop must remain free
                    // to cancel it; the restore helpers fence their late writes.
                    drop(_guard);
                    if let Some(connection) = &next.connection {
                        let _ = self
                            .restore_running_connection(
                                connection,
                                time::OffsetDateTime::now_utc().unix_timestamp(),
                                epoch,
                                &|| true,
                                owner,
                                pending_stop,
                            )
                            .await;
                    }
                }
            }
            return (self.state.lock().await.clone(), false);
        }
        if current.phase != Phase::Connected {
            return (current, false);
        }
        // A local restart can briefly stop the helper. Avoid observing that
        // interval and leave the writer free to start during the status IPC.
        #[cfg(not(target_os = "android"))]
        if self.connection_gate.try_lock().is_err() {
            return (self.state.lock().await.clone(), false);
        }
        // The passive worker can hold lifecycle while observing Connected.
        // Retiring the service must not leave Logout waiting on its callback.
        let Ok(status) = self
            .await_with_start_cancellation(pending_stop, self.tunnel.status_with_readiness())
            .await
        else {
            return (self.state.lock().await.clone(), false);
        };
        if self.runtime_channel_closed() {
            return (self.disconnected_presentation().await, false);
        }
        #[cfg(not(target_os = "android"))]
        let Ok(_guard) = self.connection_gate.try_lock() else {
            return (self.state.lock().await.clone(), false);
        };
        let mut state = self.state.lock().await;
        let mut warnings = self.split_tunnel_warning.lock().await;
        if *state != current
            || self.start_cancel_epoch.load(Ordering::SeqCst) != epoch
            || self.foreground_sequence.load(Ordering::SeqCst) != foreground_sequence
        {
            return (state.clone(), false);
        }
        match status {
            Ok((TunnelStatus::Stopped | TunnelStatus::Failed, _)) => {
                state.phase = Phase::Stopping;
                warnings.set(
                    SplitTunnelWarningKind::Runtime,
                    "tunnel_runtime_stopped".into(),
                );
                (state.clone(), false)
            }
            Ok((status @ (TunnelStatus::Starting | TunnelStatus::Stopping), _)) => {
                // Project the native transition without starting another lifecycle
                // operation or making this read overwrite a concurrent user Stop.
                (
                    CoreState {
                        phase: if status == TunnelStatus::Stopping {
                            Phase::Stopping
                        } else {
                            Phase::Connecting
                        },
                        ..current
                    },
                    false,
                )
            }
            Ok((TunnelStatus::Running, ready)) => {
                warnings.clear(SplitTunnelWarningKind::Runtime);
                (current, ready)
            }
            Err(error) => {
                self.record_status_unavailable(&mut warnings, &error);
                (current, false)
            }
        }
    }

    fn record_status_unavailable(&self, warnings: &mut SplitTunnelWarnings, error: &TunnelError) {
        let changed = warnings.set(
            SplitTunnelWarningKind::Runtime,
            "tunnel_status_unavailable".into(),
        );
        if changed {
            self.logger.record(CoreLogEvent {
                kind: "tunnel.status.unavailable",
                operation_id: None,
                request_id: None,
                code: Some(error.to_string()),
            });
        }
    }

    pub async fn connection_metrics_context(&self) -> Option<ConnectionMetricsContext> {
        self.metrics_context_for_lease(None).await
    }

    // Kotlin may attach a reserve after Start. Learn its probe address only
    // after a local switch, without applying a bootstrap to the running tunnel.
    #[cfg(target_os = "android")]
    pub async fn refresh_android_probe_member(&self, hash: &str, epoch: StartCancellationEpoch) {
        let reported = {
            let state = self.state.lock().await;
            let Some(reported) = state.connection.as_ref() else {
                return;
            };
            if state.phase != Phase::Connected
                || self.ensure_start_not_cancelled(epoch).is_err()
                || !self
                    .android_probe_members
                    .lock()
                    .is_ok_and(|mut members| members.begin_lookup(reported, hash, Instant::now()))
            {
                return;
            }
            reported.clone()
        };
        // Owner IPC must finish. Only the subsequent HTTP GET can be cancelled.
        let Ok(access) = self.access_snapshot().await else {
            return;
        };
        let read = tokio::time::timeout(Duration::from_secs(3), self.api.bootstrap(&access));
        let Ok(Ok(Ok(response))) = self.await_with_start_cancellation(Some(epoch), read).await
        else {
            return;
        };
        if let Some(active) = response.connection {
            if let Ok(mut members) = self.android_probe_members.lock() {
                members.remember(&reported, hash, &active);
            }
        }
    }

    pub async fn metrics_context_for_lease(
        &self,
        _lease_hash: Option<&str>,
    ) -> Option<ConnectionMetricsContext> {
        let state = self.state.lock().await.clone();
        if state.phase == Phase::Connected {
            if let Some(connection) = state.connection {
                #[cfg(target_os = "android")]
                if let Some(context) = _lease_hash.and_then(|hash| {
                    self.android_probe_members
                        .lock()
                        .ok()?
                        .resolve(&connection, hash)
                }) {
                    return Some(context);
                }
                return Some(ConnectionMetricsContext {
                    traffic_session_id: connection.session_id.clone(),
                    session_id: connection.lease_id,
                    layer: connection.layer,
                    probe_url: connection.probe_url,
                });
            }
            let stored = self.load_runtime().ok()?;
            let connection = stored.saved_connection.or(stored.pinned_connection)?;
            return Some(ConnectionMetricsContext {
                traffic_session_id: None,
                session_id: connection.lease_id,
                layer: connection.layer,
                probe_url: connection.probe_url,
            });
        }
        self.active_recovery_episode
            .lock()
            .await
            .as_ref()
            .filter(|episode| episode.armed)
            .map(|episode| episode.metrics.clone())
    }

    pub async fn active_recovery_options(&self) -> Option<ConnectOptions> {
        self.active_recovery_episode
            .lock()
            .await
            .as_ref()
            .map(|episode| episode.options.clone())
    }

    pub fn connection_recovery_transport(
        &self,
        lease_id: &str,
    ) -> Result<RecoveryTransport, CoreError> {
        let stored = self.load_runtime()?;
        let saved = stored
            .saved_connection
            .as_ref()
            .into_iter()
            .chain(stored.pinned_connection.as_ref())
            .find(|saved| saved.lease_id == lease_id)
            .ok_or(CoreError::SavedConnectionUnavailable)?;
        Ok(
            if TunnelConfiguration::new(saved.configuration.clone()).transport()
                == TunnelTransport::AmneziaWg3
            {
                RecoveryTransport::AmneziaWg3
            } else {
                RecoveryTransport::Other
            },
        )
    }

    pub async fn reconcile_external_tunnel_state(&self) -> CoreState {
        let recovered = {
            let state = self.state.lock().await;
            self.recovered_native_transition
                .lock()
                .await
                .as_ref()
                .is_some_and(|(expected, epoch)| {
                    *expected == *state && self.ensure_start_not_cancelled(*epoch).is_ok()
                })
        };
        if recovered {
            return self.state().await;
        }
        self.reconcile_tunnel_state(None, None).await.0
    }

    pub async fn begin_foreground_observation(&self) -> ForegroundObservation {
        ForegroundObservation {
            epoch: self.start_cancel_epoch.load(Ordering::SeqCst),
            sequence: self.foreground_sequence.fetch_add(1, Ordering::SeqCst) + 1,
            state: self.state.lock().await.clone(),
        }
    }

    pub async fn foreground_state(
        &self,
        observation: ForegroundObservation,
        intent: Option<NativeConnectionIntent>,
    ) -> CoreState {
        self.foreground_state_guarded(observation, intent, || true)
            .await
    }

    /// Local presentation only: never restore configuration, refresh credentials,
    /// start a tunnel, or perform cleanup from a foreground poll.
    pub async fn foreground_state_guarded(
        &self,
        observation: ForegroundObservation,
        intent: Option<NativeConnectionIntent>,
        allowed: impl Fn() -> bool,
    ) -> CoreState {
        self.foreground_state_with_confirmation(observation, intent, allowed)
            .await
            .0
    }

    pub async fn foreground_state_with_confirmation(
        &self,
        observation: ForegroundObservation,
        intent: Option<NativeConnectionIntent>,
        allowed: impl Fn() -> bool,
    ) -> (CoreState, bool) {
        if self.runtime_channel_closed() {
            return (self.disconnected_presentation().await, false);
        }
        let active = matches!(self.auth.state().await, Ok(RuntimeAuthState::Active));
        if self.runtime_channel_closed() {
            return (self.disconnected_presentation().await, false);
        }
        let status = self.tunnel.status_with_readiness().await;
        if self.runtime_channel_closed() {
            return (self.disconnected_presentation().await, false);
        }
        let mut state = self.state.lock().await;
        let mut previous_intent = self.foreground_intent.lock().await;
        let mut warnings = self.split_tunnel_warning.lock().await;
        if !active
            || !allowed()
            || !self
                .store
                .load()
                .ok()
                .flatten()
                .is_some_and(|stored| stored.start_or_recovery_allowed())
            || (intent.is_none_or(|intent| intent.desired_active)
                && self
                    .has_stalled_local_restart(state.connection.as_ref())
                    .await)
            || self.start_cancel_epoch.load(Ordering::SeqCst) != observation.epoch
            || self.foreground_sequence.load(Ordering::SeqCst) != observation.sequence
            || *state != observation.state
            || self.start_in_progress.load(Ordering::SeqCst)
            || self.pending_start_active.load(Ordering::SeqCst)
            || !matches!(
                state.phase,
                Phase::Ready | Phase::Connected | Phase::Connecting | Phase::Stopping
            )
            || previous_intent.as_ref().is_some_and(|(epoch, previous)| {
                *epoch == observation.epoch
                    && intent.is_some_and(|intent| {
                        // Android's redundant Stop disarms the current generation.
                        // A new Start must advance it. Never let a late Running
                        // snapshot rearm a generation after its Stop.
                        intent.generation < previous.generation
                            || (intent.generation == previous.generation
                                && !previous.desired_active
                                && intent.desired_active)
                    })
            })
        {
            return (state.clone(), false);
        }
        if let Some(intent) = intent {
            *previous_intent = Some((observation.epoch, intent));
        }
        let expected_stop = intent.is_some_and(|intent| !intent.desired_active);
        let confirmed = !expected_stop && matches!(status, Ok((TunnelStatus::Running, true)));
        match status.map(|(status, _)| status) {
            Ok(TunnelStatus::Running) => {
                state.phase = if expected_stop {
                    Phase::Stopping
                } else {
                    Phase::Connected
                };
                if matches!(
                    warnings.runtime.as_deref(),
                    Some("tunnel_runtime_stopped" | "tunnel_status_unavailable")
                ) {
                    warnings.clear(SplitTunnelWarningKind::Runtime);
                }
            }
            Ok(TunnelStatus::Starting) => {
                state.phase = if expected_stop {
                    Phase::Stopping
                } else {
                    Phase::Connecting
                };
            }
            Ok(TunnelStatus::Stopping) => state.phase = Phase::Stopping,
            Ok(TunnelStatus::Stopped) if expected_stop => {
                // A local user Stop may have finished before legacy panel cleanup.
                // Keep its existing Stopping work visible until that worker ACKs;
                // a native-owned pair retains its own durable cleanup instead.
                let legacy_cleanup = self.local_user_stop_pending.load(Ordering::SeqCst)
                    && state.phase == Phase::Stopping
                    && state
                        .connection
                        .as_ref()
                        .is_some_and(|connection| connection.session_id.is_none());
                if !legacy_cleanup {
                    state.phase = Phase::Ready;
                }
                if matches!(
                    warnings.runtime.as_deref(),
                    Some("tunnel_runtime_stopped" | "tunnel_status_unavailable")
                ) {
                    warnings.clear(SplitTunnelWarningKind::Runtime);
                }
            }
            Ok(TunnelStatus::Stopped | TunnelStatus::Failed) => {
                if state.phase == Phase::Connected {
                    state.phase = Phase::Stopping;
                    warnings.set(
                        SplitTunnelWarningKind::Runtime,
                        "tunnel_runtime_stopped".into(),
                    );
                }
            }
            Err(error) if state.phase == Phase::Connected => {
                // Retain Stop, but never attest a live tunnel from cached state.
                self.record_status_unavailable(&mut warnings, &error);
            }
            Err(_) => {}
        }
        (state.clone(), confirmed)
    }

    async fn reconcile_tunnel_state(
        &self,
        expected: Option<&CoreState>,
        pending_stop: Option<StartCancellationEpoch>,
    ) -> (CoreState, RestoredSplitOwner) {
        if self.runtime_channel_closed() {
            return (
                self.disconnected_presentation().await,
                RestoredSplitOwner::Unknown,
            );
        }
        let epoch = self.start_cancel_epoch.load(Ordering::SeqCst);
        let foreground_sequence = self.foreground_sequence.load(Ordering::SeqCst);
        let current = self.state.lock().await.clone();
        let active = matches!(self.auth.state().await, Ok(RuntimeAuthState::Active));
        if self.runtime_channel_closed() {
            return (
                self.disconnected_presentation().await,
                RestoredSplitOwner::Unknown,
            );
        }
        let status = match self
            .await_with_start_cancellation(pending_stop, self.tunnel.status())
            .await
        {
            Ok(Ok(status)) => status,
            _ => return (self.state.lock().await.clone(), RestoredSplitOwner::Unknown),
        };
        if self.runtime_channel_closed() {
            return (
                self.disconnected_presentation().await,
                RestoredSplitOwner::Unknown,
            );
        }
        let mut state = self.state.lock().await;
        if !active {
            return (state.clone(), RestoredSplitOwner::Unknown);
        }
        let owner = match self.store.load() {
            Ok(Some(stored)) if stored.start_or_recovery_allowed() => state
                .connection
                .as_ref()
                .map_or(RestoredSplitOwner::Unknown, |connection| {
                    RestoredSplitOwner::from_runtime(&stored, connection)
                }),
            _ => return (state.clone(), RestoredSplitOwner::Unknown),
        };
        if !self
            .has_stalled_local_restart(state.connection.as_ref())
            .await
            && self.start_cancel_epoch.load(Ordering::SeqCst) == epoch
            && self.foreground_sequence.load(Ordering::SeqCst) == foreground_sequence
            && *state == current
            && expected.is_none_or(|expected| *state == *expected)
            && matches!(
                state.phase,
                Phase::Ready | Phase::Connecting | Phase::Connected | Phase::Stopping
            )
            && (state.connection.is_some()
                || expected.is_some()
                || matches!(state.phase, Phase::Ready | Phase::Connecting))
        {
            state.phase = match status {
                TunnelStatus::Running => Phase::Connected,
                TunnelStatus::Starting => Phase::Connecting,
                TunnelStatus::Stopped => Phase::Ready,
                TunnelStatus::Stopping => Phase::Stopping,
                TunnelStatus::Failed => Phase::Error,
            };
            if expected.is_none() {
                *self.recovered_native_transition.lock().await =
                    matches!(state.phase, Phase::Connecting | Phase::Stopping)
                        .then(|| (state.clone(), StartCancellationEpoch(epoch)));
            }
        }
        (state.clone(), owner)
    }

    pub fn record_tunnel_unavailable(&self, kind: &'static str, code: String) {
        self.logger.record(CoreLogEvent {
            kind,
            operation_id: None,
            request_id: None,
            code: Some(code),
        });
    }

    pub async fn sign_out(&self) -> Result<(), CoreError> {
        self.runtime_stop_epoch.fetch_add(1, Ordering::SeqCst);
        self.signal_start_cancellation();
        // The owner durably fences auth before its neutral local-stop callback;
        // it must not wait for Core's issuance, split or lifecycle gates.
        self.auth.logout().await?;
        let state = self.state.lock().await;
        if state.phase == Phase::SignedOut {
            self.clear_all_split_tunnel_warnings().await;
        }
        Ok(())
    }

    pub async fn access_snapshot(&self) -> Result<AccessSnapshot, CoreError> {
        self.load_runtime()?;
        self.auth.access(None).await
    }

    pub async fn refresh_access_token(
        &self,
        stale_access: &AccessSnapshot,
    ) -> Result<AccessSnapshot, CoreError> {
        self.auth.access(Some(stale_access)).await
    }

    pub async fn bootstrap_for_foreground(&self, now_unix: i64) -> Result<Bootstrap, CoreError> {
        self.bootstrap_with_local_presentation(now_unix, true, &|| true, None)
            .await
    }

    pub async fn bootstrap(&self, now_unix: i64) -> Result<Bootstrap, CoreError> {
        self.bootstrap_guarded(now_unix, &|| true).await
    }

    pub async fn bootstrap_guarded(
        &self,
        now_unix: i64,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<Bootstrap, CoreError> {
        self.bootstrap_with_local_presentation(now_unix, false, allowed, None)
            .await
    }

    pub async fn bootstrap_for_android_start(
        &self,
        now_unix: i64,
        epoch: StartCancellationEpoch,
    ) -> Result<Bootstrap, CoreError> {
        self.ensure_start_not_cancelled(epoch)?;
        self.bootstrap_with_local_presentation(now_unix, false, &|| true, Some(epoch))
            .await
    }

    async fn bootstrap_with_local_presentation(
        &self,
        now_unix: i64,
        preserve_local_on_outage: bool,
        allowed: &(impl Fn() -> bool + Sync),
        start_epoch: Option<StartCancellationEpoch>,
    ) -> Result<Bootstrap, CoreError> {
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let cancel_epoch = start_epoch.unwrap_or_else(|| self.start_cancellation_epoch());
        let mut start = start_epoch.map(|_| StartBootstrapTransport {
            handoff_grace_until: None,
            replayed_handoff: false,
            replayed_availability: false,
        });
        let access_token = self.access_snapshot().await?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // Finish the admitted owner read even when Stop races Start. Dropping
        // a private IPC request would tear down the runtime channel.
        if start.is_some() {
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if let Some(route) = self.measured_start_route().filter(|r| r.id.is_some()) {
                let fresh = self.auth.start_bootstrap(&access_token).await?;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                if let Some(response) = fresh.filter(|_| self.measurement_network_unchanged(&route))
                {
                    self.logger.record(CoreLogEvent {
                        kind: "connection.start_bootstrap_owner",
                        operation_id: None,
                        request_id: None,
                        code: None,
                    });
                    return self
                        .complete_bootstrap(response, now_unix, cancel_epoch, allowed)
                        .await;
                }
            }
        }
        let response = self
            .bootstrap_request_for_access(&access_token, cancel_epoch, start.as_mut())
            .await?;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let response = match response {
            Ok(response) => response,
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.refresh_access_token(&access_token).await?;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                let response = self
                    .bootstrap_request_for_access(&access_token, cancel_epoch, start.as_mut())
                    .await?;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                match response {
                    Ok(response) => response,
                    Err(error) => {
                        self.apply_bootstrap_error(&error, preserve_local_on_outage)
                            .await;
                        return Err(error.into());
                    }
                }
            }
            Err(error) => {
                self.apply_bootstrap_error(&error, preserve_local_on_outage)
                    .await;
                return Err(error.into());
            }
        };
        self.complete_bootstrap(response, now_unix, cancel_epoch, allowed)
            .await
    }

    async fn bootstrap_network_wake(
        &self,
        handoff: &watch::Receiver<()>,
        available: Option<&watch::Receiver<()>>,
    ) -> BootstrapRetry {
        // A notification can already be stale, or arrive before Kotlin
        // has drained the callback that makes the route observable. Keep
        // the original cursors if the GET completes during this check.
        let mut changes = handoff.clone();
        let mut usable = available.cloned();
        let wake = wait_for_start_network(&mut changes, usable.as_mut()).await;
        if let Some(read) = &self.android_start_route {
            while read().is_none() {
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        }
        if handoff.has_changed().unwrap_or(false) {
            BootstrapRetry::Handoff
        } else {
            wake
        }
    }

    async fn bootstrap_request_for_access(
        &self,
        access: &AccessSnapshot,
        epoch: StartCancellationEpoch,
        start: Option<&mut StartBootstrapTransport>,
    ) -> Result<Result<Bootstrap, CoreApiError>, CoreError> {
        let Some(start) = start else {
            // Quick Tile enrichment holds lifecycle until bootstrap finishes.
            // Cancel only the GET. Owner access and refresh must finish IPC.
            return self
                .await_with_start_cancellation(Some(epoch), self.api.bootstrap(access))
                .await;
        };
        self.ensure_start_not_cancelled(epoch)?;
        let mut available = self.android_start_network_available.clone();
        if let Some(available) = &mut available {
            available.borrow_and_update();
        }
        // The admitted access/refresh exchange can outlast the old route.
        // Sample immediately before the safe, idempotent Panel read.
        let mut transport = self.refresh_start_transport_with_reuse(false)?;
        while let Some((observed, reused)) = &mut transport {
            if start.replayed_handoff {
                break;
            }
            let availability = available
                .as_ref()
                .filter(|_| !start.replayed_availability && observed.route.is_none());
            let mut retry_warm_pool = start.handoff_grace_until.is_none() && *reused;
            let handoff_grace_until = *start
                .handoff_grace_until
                .get_or_insert_with(|| tokio::time::Instant::now() + START_HANDOFF_GRACE);
            let status = AtomicU16::new(0);
            let wake = self
                .await_with_start_cancellation(Some(epoch), async {
                    let mut request = std::pin::pin!(self.send_start_bootstrap_get(access, &status));
                    let mut network_wake = std::pin::pin!(self.bootstrap_network_wake(
                        &observed.last_reset,
                        availability,
                    ));
                    tokio::select! {
                        biased;
                        response = request.as_mut() => Ok(response),
                        wake = bootstrap_wake_unless(network_wake.as_mut(), || bootstrap_refused(&status)) => Err(wake),
                        _ = bootstrap_wake_unless(async {
                            tokio::time::sleep_until(handoff_grace_until).await;
                        }, || status.load(Ordering::Relaxed) != 0), if retry_warm_pool => {
                            retry_warm_pool = false;
                            self.hedge_start_bootstrap(
                                access, request.as_mut(), &status, network_wake.as_mut()
                            ).await
                        }
                    }
                })
                .await?;
            let wake = match wake {
                Ok(get) if get.interrupted && !bootstrap_refused(&status) => {
                    // Preserve the short deadline on a working network. Only
                    // a failed read without a usable default may wait longer.
                    // A previously known default can also disappear and
                    // return with the same Network handle. Android reports
                    // that as usable, not changed. Only listen for it once
                    // the original read failed, never race a healthy GET.
                    let availability = available.as_ref().filter(|_| !start.replayed_availability);
                    let next = self
                        .await_with_start_cancellation(
                            Some(epoch),
                            interrupted_bootstrap_wake(
                                &observed.last_reset,
                                availability,
                                handoff_grace_until,
                                retry_warm_pool,
                                || {
                                    self.android_start_route
                                        .as_ref()
                                        .is_none_or(|read| read().is_some())
                                },
                            ),
                        )
                        .await?;
                    let Some(next) = next else {
                        return Ok(get.response);
                    };
                    next
                }
                Ok(get) => return Ok(get.response),
                Err(wake) => wake,
            };
            self.ensure_start_not_cancelled(epoch)?;
            let kind = match wake {
                BootstrapRetry::Handoff => {
                    start.replayed_handoff = true;
                    "connection.start_bootstrap_network_replay"
                }
                BootstrapRetry::Available => {
                    start.replayed_availability = true;
                    "connection.start_bootstrap_network_available_replay"
                }
                BootstrapRetry::WarmPoolExpired => "connection.start_bootstrap_warm_pool_retry",
            };
            transport = self.refresh_start_transport_with_reuse(true)?;
            self.logger.record(CoreLogEvent {
                kind,
                operation_id: None,
                request_id: None,
                code: None,
            });
        }
        self.await_with_start_cancellation(Some(epoch), self.api.bootstrap(access))
            .await
    }

    async fn send_start_bootstrap_get(
        &self,
        access: &AccessSnapshot,
        status: &AtomicU16,
    ) -> BootstrapGet {
        let mut interrupted = false;
        let response = self
            .api
            .start_bootstrap(access, &mut interrupted, status)
            .await;
        BootstrapGet {
            response,
            interrupted,
        }
    }

    async fn hedge_start_bootstrap(
        &self,
        access: &AccessSnapshot,
        mut original: std::pin::Pin<&mut (impl Future<Output = BootstrapGet> + Send)>,
        original_status: &AtomicU16,
        network_wake: impl Future<Output = BootstrapRetry>,
    ) -> Result<BootstrapGet, BootstrapRetry> {
        // The original still owns its client and can finish on the old socket.
        // Keep its observation cursor so a concurrent handoff can retire both.
        let clean_pool_ready = self.refresh_start_transport(true).is_ok();
        if clean_pool_ready {
            self.logger.record(CoreLogEvent {
                kind: "connection.start_bootstrap_warm_pool_retry",
                operation_id: None,
                request_id: None,
                code: None,
            });
        }
        let clean_status = AtomicU16::new(0);
        let mut clean = std::pin::pin!(self.send_start_bootstrap_get(access, &clean_status));
        let mut network_wake = std::pin::pin!(bootstrap_wake_unless(network_wake, || {
            bootstrap_refused(original_status)
                || (300..500).contains(&clean_status.load(Ordering::Relaxed))
        }));
        let wait_for_original = tokio::select! {
            biased;
            reply = original.as_mut() => {
                if !clean_pool_ready || !reply.is_retryable() || bootstrap_refused(original_status) {
                    return Ok(reply);
                }
                false
            }
            reply = clean.as_mut(), if clean_pool_ready => {
                if !reply.is_retryable() && !bootstrap_refused(original_status) {
                    return Ok(reply);
                }
                true
            }
            wake = network_wake.as_mut() => return Err(wake),
        };
        tokio::select! {
            biased;
            reply = async {
                if wait_for_original { original.await } else { clean.await }
            } => Ok(reply),
            wake = network_wake.as_mut() => Err(wake),
        }
    }

    async fn apply_bootstrap_error(&self, error: &CoreApiError, preserve_local: bool) {
        let phase = phase_for_api_error(error);
        let mut state = self.state.lock().await;
        // Optional foreground enrichment is not the local connection owner.
        // A panel outage must not hide Stop or strand polling on Unavailable.
        // Initial startup and authoritative auth/access failures keep their policy.
        if preserve_local
            && phase == Phase::ServerUnavailable
            && matches!(
                state.phase,
                Phase::Ready | Phase::Connected | Phase::Connecting | Phase::Stopping
            )
        {
            return;
        }
        state.phase = phase;
    }

    pub async fn bootstrap_without_refresh(&self, now_unix: i64) -> Result<Bootstrap, CoreError> {
        let cancel_epoch = StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst));
        let access_token = self.access_snapshot().await?;
        let response = self
            .bootstrap_request_for_access(&access_token, cancel_epoch, None)
            .await?;
        let response = match response {
            Ok(response) => response,
            Err(CoreApiError::Unauthorized) => {
                // This was an HTTP refusal of an admitted access token. The
                // startup caller can refresh it without treating the broker
                // session as signed out or hiding the running tunnel.
                return Err(CoreError::Api(CoreApiError::Unauthorized));
            }
            Err(error) => {
                self.set_phase(phase_for_api_error(&error)).await;
                return Err(error.into());
            }
        };
        self.complete_bootstrap(response, now_unix, cancel_epoch, &|| true)
            .await
    }

    async fn complete_bootstrap(
        &self,
        response: Bootstrap,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<Bootstrap, CoreError> {
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if let Ok(mut current) = self.dns46_dot.write() {
            if let Some(capability) = response
                .capabilities
                .as_ref()
                .filter(|value| value.revision > 0)
            {
                let incoming = capability
                    .expires_at_unix()
                    .filter(|expiry| *expiry > now_unix)
                    .and_then(|expiry| capability.dns46_dot.clone().map(|dot| (dot, expiry)));
                if capability.revision > current.0 {
                    *current = (capability.revision, incoming);
                } else if capability.revision == current.0 {
                    // Equal-revision responses can withdraw readiness or shorten
                    // validity, but cannot restore a withdrawn/changed snapshot.
                    current.1 = current
                        .1
                        .as_ref()
                        .zip(incoming.as_ref())
                        .filter(|(old, new)| old.0 == new.0)
                        .map(|(old, new)| (old.0.clone(), old.1.min(new.1)));
                }
            } else {
                // Preserve the revision fence even when a legacy response omits metadata.
                current.1 = None;
            }
        }
        let observed = self.read_runtime()?;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let current_stored = self
            .store
            .save_bootstrap(
                &observed,
                StoredCompatibility {
                    update_required: response.update.required,
                    observed_at_unix: now_unix,
                },
                response.connection.as_ref(),
            )
            .map_err(|_| CoreError::Storage)?;
        self.pending_start_active
            .store(current_stored.pending_start.is_some(), Ordering::SeqCst);
        let native_status = self
            .await_with_start_cancellation(Some(cancel_epoch), self.tunnel.status())
            .await?;
        #[cfg(not(target_os = "android"))]
        let native_stopped = matches!(&native_status, Ok(TunnelStatus::Stopped));
        let tunnel_status = match native_status {
            Ok(status) => status,
            Err(TunnelError::Backend(code)) => {
                self.logger.record(CoreLogEvent {
                    kind: "tunnel.status.unavailable",
                    operation_id: None,
                    request_id: Some(response.request_id.clone()),
                    code: Some(code),
                });
                TunnelStatus::Stopped
            }
            Err(TunnelError::InvalidOptions { code }) => {
                self.logger.record(CoreLogEvent {
                    kind: "tunnel.status.unavailable",
                    operation_id: None,
                    request_id: Some(response.request_id.clone()),
                    code: Some(code.to_string()),
                });
                TunnelStatus::Stopped
            }
        };
        let phase = recover_phase(
            self.state.lock().await.phase,
            RecoveryFacts {
                signed_in: true,
                peer_bound: response.binding.is_some(),
                access_active: response.access.state == AccessState::Active
                    && response.access.can_connect,
                update_required: response.update.required,
                tunnel_status,
            },
        );
        let phase = {
            let mut state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            let parked_restart = matches!(
                phase,
                Phase::Ready | Phase::Connecting | Phase::Connected | Phase::Stopping
            ) && self
                .has_stalled_local_restart(response.connection.as_ref())
                .await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            let phase = if parked_restart {
                Phase::Stopping
            } else {
                phase
            };
            #[cfg(not(target_os = "android"))]
            if native_stopped
                && current_stored.desktop_redundancy.is_none()
                && !state
                    .connection
                    .as_ref()
                    .zip(response.connection.as_ref())
                    .is_some_and(|(previous, projected)| {
                        previous.session_id == projected.session_id
                            && (previous.session_id.is_some()
                                || (previous.lease_id == projected.lease_id
                                    && previous.stopped_at == projected.stopped_at))
                    })
            {
                // A stopped helper still leaves Panel cleanup for the same
                // lease or a protected pair. A changed projection cannot
                // transfer that ownership after the native owner is gone.
                self.connection_owner.lock().await.replace(None);
            }
            *state = CoreState {
                phase,
                connection: response.connection.clone(),
            };
            #[cfg(not(target_os = "android"))]
            {
                *self.unscoped_bootstrap_stop_projection.lock().await = current_stored
                    .pending_compensation_stop
                    .as_ref()
                    .filter(|pending| pending.recovery_contract_version == Some(2))
                    .and_then(|pending| {
                        response
                            .connection
                            .as_ref()
                            .filter(|connection| connection.session_id.is_none())
                            .map(|connection| (pending.operation_id.clone(), connection.clone()))
                    });
            }
            *self.recovered_native_transition.lock().await = (!parked_restart
                && matches!(phase, Phase::Connecting | Phase::Stopping))
            .then(|| (state.clone(), cancel_epoch));
            phase
        };
        if phase == Phase::Connected {
            if let Some(connection) = &response.connection {
                let owner = RestoredSplitOwner::from_runtime(&current_stored, connection);
                self.restore_running_connection(
                    connection,
                    now_unix,
                    cancel_epoch,
                    allowed,
                    owner,
                    Some(cancel_epoch),
                )
                .await?;
            }
        }
        self.logger.record(CoreLogEvent {
            kind: "bootstrap.completed",
            operation_id: None,
            request_id: Some(response.request_id.clone()),
            code: None,
        });
        self.retry_pending_split_tunnel_results(allowed, cancel_epoch)
            .await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        Ok(response)
    }

    async fn restore_running_connection(
        &self,
        connection: &Connection,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        allowed: &(impl Fn() -> bool + Sync),
        mut owner: RestoredSplitOwner,
        pending_stop: Option<StartCancellationEpoch>,
    ) -> Result<(), CoreError> {
        // Preserve the owner observed when this connection recovered if the
        // following configuration and split-recipe reads are both unavailable.
        if let Ok(stored) = self.load_runtime() {
            owner = RestoredSplitOwner::from_runtime(&stored, connection);
            self.restore_running_connection_configuration(
                connection,
                now_unix,
                cancel_epoch,
                allowed,
                &stored,
                pending_stop,
            )
            .await;
        }
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // Rebuilding the cached recipe may wait on native capability reads.
        // It never issues an owner request or dispatches a native mutation.
        self.await_with_start_cancellation(
            pending_stop,
            self.restore_running_split_tunnel_options(connection, cancel_epoch, owner),
        )
        .await?;
        self.ensure_start_not_cancelled(cancel_epoch)
    }

    async fn restore_running_connection_configuration(
        &self,
        connection: &Connection,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        allowed: &(impl Fn() -> bool + Sync),
        stored: &nelomai_client_storage::RuntimeStateV1,
        pending_stop: Option<StartCancellationEpoch>,
    ) {
        if stored.desktop_redundancy.is_some() || connection.session_id.is_some() {
            // A lease-only Start cannot recover a configuration owned by a V2 session.
            return;
        }
        let already_saved = stored
            .saved_connection
            .as_ref()
            .into_iter()
            .chain(stored.pinned_connection.as_ref())
            .any(|saved| saved.lease_id == connection.lease_id);
        if already_saved {
            return;
        }
        // The native v2 owner already has both slot configurations. A legacy
        // fetch uses the active lease as a new start operation and conflicts
        // with that session. On an unreadable owner, do not guess single-lease.
        if !matches!(
            self.await_with_start_cancellation(pending_stop, self.tunnel.owns_redundant_session())
                .await,
            Ok(Ok(false))
        ) {
            return;
        }
        if !allowed() || self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            return;
        }
        let Ok(access_token) = self.access_snapshot().await else {
            return;
        };
        if !allowed() {
            return;
        }
        let request = ConnectionStartRequest {
            operation_id: connection.lease_id.clone(),
            layer: connection.layer,
            tic_connection_mode: connection.tic_connection_mode,
            route_mode: connection.route_mode,
            egress_mode: connection.egress_mode,
            probes: Vec::new(),
            allow_alternate: false,
            require_measured_selection: false,
            recovery_contract_version: None,
            redundancy_contract_version: None,
            reserve_enabled: None,
            request_fingerprint: None,
        };
        let Ok(mut recovered) = self
            .await_with_start_cancellation(
                pending_stop,
                self.api.start_connection(&access_token, &request),
            )
            .await
        else {
            return;
        };
        if !allowed() || self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            return;
        }
        if matches!(recovered, Err(CoreApiError::Unauthorized)) {
            let Ok(refreshed) = self.refresh_access_token(&access_token).await else {
                return;
            };
            if !allowed() {
                return;
            }
            let Ok(retried) = self
                .await_with_start_cancellation(
                    pending_stop,
                    self.api.start_connection(&refreshed, &request),
                )
                .await
            else {
                return;
            };
            recovered = retried;
        }
        let Ok(recovered) = recovered else {
            self.logger.record(CoreLogEvent {
                kind: "connection.configuration_restore_failed",
                operation_id: Some(connection.lease_id.clone()),
                request_id: None,
                code: Some("configuration_fetch_failed".to_string()),
            });
            return;
        };
        if recovered.connection.lease_id != connection.lease_id
            || recovered.configuration.is_empty()
        {
            self.logger.record(CoreLogEvent {
                kind: "connection.configuration_restore_failed",
                operation_id: Some(connection.lease_id.clone()),
                request_id: Some(recovered.request_id),
                code: Some("invalid_client_api_response".to_string()),
            });
            return;
        }
        let kind = stored_connection_kind(&recovered.connection);
        let saved_connection = StoredConnection {
            lease_id: recovered.connection.lease_id.clone(),
            pool_id: recovered.connection.pool_id.clone(),
            layer: recovered.connection.layer,
            tic_connection_mode: recovered.connection.tic_connection_mode,
            route_mode: recovered.connection.route_mode,
            egress_mode: recovered.connection.egress_mode,
            probe_url: recovered.connection.probe_url.clone(),
            kind: kind.clone(),
            configuration: recovered.configuration,
            valid_until_unix: match kind {
                StoredConnectionKind::DynamicWarm => Some(now_unix.saturating_add(3_600)),
                StoredConnectionKind::Fixed
                | StoredConnectionKind::Pinned
                | StoredConnectionKind::SessionOnly(_)
                | StoredConnectionKind::PinReference => None,
            },
        };
        let Ok(mut current_stored) = self.load_runtime() else {
            return;
        };
        let state = self.state.lock().await;
        if !allowed()
            || self.ensure_start_not_cancelled(cancel_epoch).is_err()
            || state.phase != Phase::Connected
            || state.connection.as_ref() != Some(connection)
        {
            return;
        }
        if kind == StoredConnectionKind::Pinned {
            current_stored.pinned_connection = Some(saved_connection);
            current_stored.saved_connection = None;
        } else {
            current_stored.saved_connection = Some(saved_connection);
        }
        if self.store.save(&current_stored).is_err() {
            self.logger.record(CoreLogEvent {
                kind: "connection.configuration_restore_failed",
                operation_id: Some(connection.lease_id.clone()),
                request_id: Some(recovered.request_id),
                code: Some("storage_unavailable".to_string()),
            });
            return;
        }
        self.logger.record(CoreLogEvent {
            kind: "connection.configuration_restored",
            operation_id: Some(connection.lease_id.clone()),
            request_id: Some(recovered.request_id),
            code: None,
        });
    }

    pub async fn start(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, CoreError> {
        let cancel_epoch = self.begin_start_attempt();
        let result = self
            .start_with_cancellation_epoch(options, now_unix, cancel_epoch)
            .await;
        self.finish_start_attempt();
        result
    }

    pub async fn start_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        self.start_with_cancellation_epoch_guarded(options, now_unix, cancel_epoch, &|| true)
            .await
    }

    pub async fn start_with_cancellation_epoch_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<Connection, CoreError> {
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        self.start_internal(
            options,
            now_unix,
            StartRetries::Standard,
            StartPolicy {
                contract: ConnectionStartContract::Legacy,
                reserve: false,
                #[cfg(not(target_os = "android"))]
                desktop_pair: false,
            },
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    pub async fn start_recovery_v2(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
    ) -> Result<Connection, CoreError> {
        let cancel_epoch = self.begin_start_attempt();
        let result = self
            .start_recovery_v2_with_cancellation_epoch(
                options,
                now_unix,
                reserve_enabled,
                cancel_epoch,
            )
            .await;
        self.finish_start_attempt();
        result
    }

    pub async fn start_recovery_v2_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        self.start_recovery_v2_with_probe_retry(
            options,
            now_unix,
            reserve_enabled,
            cancel_epoch,
            None,
        )
        .await
    }

    pub async fn start_recovery_v2_with_probe_retry(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
        refresh: Option<StartProbeRetries<'_>>,
    ) -> Result<Connection, CoreError> {
        self.start_recovery_v2_with_probe_retry_guarded(
            options,
            now_unix,
            reserve_enabled,
            cancel_epoch,
            refresh,
            &|| true,
        )
        .await
    }

    pub async fn start_recovery_v2_with_probe_retry_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
        refresh: Option<StartProbeRetries<'_>>,
        admission: &dyn StartAdmission,
    ) -> Result<Connection, CoreError> {
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        self.start_internal(
            options,
            now_unix,
            refresh.map_or(StartRetries::Standard, StartRetries::Android),
            StartPolicy {
                contract: ConnectionStartContract::RecoveryV2,
                reserve: reserve_enabled,
                #[cfg(not(target_os = "android"))]
                desktop_pair: false,
            },
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    /// A new user request may supersede an old unresolved intent, but only
    /// after its exact replay/reconciliation and cleanup have completed.
    /// Automatic retries continue to use start_internal's strict replay fence.
    pub async fn prepare_explicit_start(
        &self,
        options: &ConnectOptions,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        self.prepare_explicit_start_guarded(options, cancel_epoch, &|| true)
            .await
    }

    pub async fn prepare_explicit_start_guarded(
        &self,
        options: &ConnectOptions,
        cancel_epoch: StartCancellationEpoch,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<(), CoreError> {
        let _intent_guard = self.intent_recovery_gate.lock().await;
        let _split_guard = self.split_tunnel_gate.lock().await;
        let _connection_guard = self.connection_gate.lock().await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        let stored = self.load_for_start(cfg!(target_os = "android"))?;
        let Some(mut pending) = stored.pending_start.clone() else {
            return Ok(());
        };
        let options = options.clone().normalized_for_layer();
        if pending.cancel_operation_id.is_none()
            && pending_start_matches_options(&pending, &options)
        {
            return Ok(());
        }
        // The UI can lag behind a tunnel started by the tile. Never retire its
        // lease on the strength of the cached UI phase alone.
        if cfg!(not(target_os = "android")) && pending.cancel_operation_id.is_some() {
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            self.prepare_pending_start_cleanup(&pending, cancel_epoch)
                .await?;
        } else {
            self.ensure_pending_cleanup_scope(Some((&pending, cancel_epoch)))
                .await?;
        }
        self.logger.record(CoreLogEvent {
            kind: "connection.explicit_retry_cleanup",
            operation_id: Some(pending.operation_id.clone()),
            request_id: None,
            code: None,
        });
        let delays = self.retry_policy.delays_millis();
        let mut retry_index = 0;
        let mut auth_refresh_used = false;
        loop {
            self.ensure_start_not_cancelled(cancel_epoch)?;
            // Re-attest on every retry: native recovery can change the journal
            // or start a tunnel while the foreground request is waiting.
            self.ensure_pending_cleanup_scope(Some((&pending, cancel_epoch)))
                .await?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            match self
                .cancel_pending_start(
                    &mut pending,
                    Some(cancel_epoch),
                    &mut auth_refresh_used,
                    None,
                )
                .await
            {
                Ok(_) => {
                    self.ensure_start_not_cancelled(cancel_epoch)?;
                    if self.load_runtime()?.pending_start.is_some() {
                        return Err(unresolved_start_operation_error());
                    }
                    return Ok(());
                }
                Err(CoreError::Api(ref error @ CoreApiError::Rejected { ref code, .. }))
                    if code == "operation_in_progress" && retry_index < delays.len() =>
                {
                    let server_delay = structured_retry_delay_millis(error)
                        .ok_or_else(unresolved_start_operation_error)?;
                    // Existing retry count, bounded waits; never erase an
                    // unresolved operation when the foreground budget expires.
                    let delay = delays[retry_index].max(server_delay).min(5_000);
                    retry_index += 1;
                    self.wait_for_start_retry(delay, cancel_epoch).await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    pub async fn connection_intent_attempt(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, CoreError> {
        let cancel_epoch = self.begin_start_attempt();
        let result = self
            .connection_intent_attempt_with_cancellation_epoch(options, now_unix, cancel_epoch)
            .await;
        self.finish_start_attempt();
        result
    }

    #[cfg(not(target_os = "android"))]
    pub async fn connection_intent_attempt_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        self.desktop_connection_intent_attempt_with_cancellation_epoch(
            options,
            now_unix,
            false,
            cancel_epoch,
        )
        .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        self.desktop_connection_intent_attempt_guarded(
            options,
            now_unix,
            reserve_enabled,
            cancel_epoch,
            &|| true,
        )
        .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<Connection, CoreError> {
        self.desktop_connection_intent_attempt_guarded_with_compensation(
            options,
            now_unix,
            reserve_enabled,
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_guarded_with_compensation(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<ConnectionIntentAttemptResult, CoreError> {
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if reserve_enabled && !self.tunnel.desktop_redundancy_supported().await? {
            return Err(TunnelError::Backend("desktop_redundancy_unsupported".into()).into());
        }
        self.ensure_start_not_cancelled(cancel_epoch)?;
        // A single dynamic channel also needs a server session for scoped Stop.
        // Only a real pair requires the native redundancy helper.
        let session = reserve_enabled
            || options.layer == Layer::Stray
            || options.tic_connection_mode == TicConnectionMode::Dynamic;
        // Keep the large Start future off the desktop scheduler's stack.
        Box::pin(self.start_internal(
            options,
            now_unix,
            StartRetries::Disabled,
            StartPolicy {
                contract: if session {
                    ConnectionStartContract::RecoveryV2
                } else {
                    ConnectionStartContract::RecoveryV1
                },
                reserve: reserve_enabled,
                desktop_pair: reserve_enabled,
            },
            cancel_epoch,
            admission,
        ))
        .await
    }

    async fn start_internal(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        retries: StartRetries<'_>,
        start_policy: StartPolicy,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<ConnectionIntentAttemptResult, CoreError> {
        let allowed = &|| admission.allows_start();
        let requested_contract = start_policy.contract;
        let requested_reserve_enabled = start_policy.reserve;
        let options = options.normalized_for_layer();
        let total_started = Instant::now();
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        #[cfg(any(target_os = "android", test))]
        if let Some(replay) = admission.android_auth_replay().filter(|r| r.interrupted()) {
            replay.check(&self.read_runtime()?)?;
        }
        if let Some(pending) = self.load_runtime()?.pending_compensation_stop {
            self.set_phase(Phase::Stopping).await;
            self.resume_pending_compensation_stop(
                pending,
                allowed,
                cancel_epoch,
                StopReplay::StartReconciliation,
            )
            .await?;
            self.ensure_start_not_cancelled(cancel_epoch)?;
        }
        let _split_guard = self.split_tunnel_gate.lock().await;
        let _guard = self.connection_gate.lock().await;
        #[cfg(any(target_os = "android", test))]
        if let Some(replay) = admission.android_auth_replay().filter(|r| r.interrupted()) {
            replay.check(&self.read_runtime()?)?;
        }
        let mut stored = self.load_for_start(
            cfg!(target_os = "android") || matches!(retries, StartRetries::Android(_)),
        )?;
        #[cfg(not(target_os = "android"))]
        if let Some(pending) = stored.pending_stalled_stop.as_ref() {
            // A fresh wake may resume as an ordinary Start. Finish the exact
            // interrupted replacement before releasing or issuing another lease.
            self.finish_pending_stalled_stop(pending, &_guard, (cancel_epoch, admission))
                .await?;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            stored = self.load_runtime()?;
        }
        if let Some(connection) = self.connected_connection().await {
            return Ok(connection.into());
        }
        if self
            .has_stalled_local_restart(self.state.lock().await.connection.as_ref())
            .await
        {
            return Err(CoreError::RecoveryDeferred);
        }
        if stored
            .compatibility
            .as_ref()
            .is_some_and(|compatibility| compatibility.update_required)
        {
            self.set_phase(Phase::UpdateRequired).await;
            return Err(CoreError::UpdateRequired);
        }
        // Bootstrap can project a lease from the unanswered POST. Neither an
        // exact replay nor cancellation of that POST may stop its projection.
        let skip_stale_release = if let Some(pending) =
            stored.pending_start.as_mut().filter(|pending| {
                cfg!(not(target_os = "android"))
                    && matches!(retries, StartRetries::Disabled)
                    && requested_contract == ConnectionStartContract::RecoveryV2
                    && pending.recovery_contract_version == Some(2)
                    && pending.reserve_enabled != Some(requested_reserve_enabled)
                    && pending_start_matches_options(pending, &options)
            }) {
            // Reserve is part of the V2 fingerprint. Settle the old operation
            // only after confirming that the native owner is absent, including
            // when a previous successful Start failed to clear its journal.
            pending_start_contract(pending)?;
            let mut refreshed = false;
            Box::pin(self.cancel_pending_start_guarded(
                pending,
                Some(cancel_epoch),
                &mut refreshed,
                None,
                Some(admission),
            ))
            .await?;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            stored = self.load_runtime()?;
            if stored.pending_start.is_some() || stored.pending_compensation_stop.is_some() {
                return Err(unresolved_start_operation_error());
            }
            true
        } else {
            cfg!(not(target_os = "android"))
                && stored
                    .pending_start
                    .as_ref()
                    .is_some_and(|pending| pending.native_start_attempted == Some(false))
        };
        if let Some(pending) = stored.pending_start.as_ref() {
            if pending.cancel_operation_id.is_some() {
                self.set_phase(Phase::Stopping).await;
                return Err(unresolved_start_operation_error());
            }
            if !pending_start_matches_options(pending, &options) {
                self.set_phase(Phase::ServerUnavailable).await;
                return Err(unresolved_start_operation_error());
            }
        }
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if !skip_stale_release {
            self.release_stale_panel_connection_before_start(&stored, allowed)
                .await?;
        }
        self.ensure_start_not_cancelled(cancel_epoch)?;
        stored = self.load_runtime()?;
        if let Some(pending) = stored.pending_start.as_ref() {
            if pending.cancel_operation_id.is_some() {
                self.set_phase(Phase::Stopping).await;
                return Err(unresolved_start_operation_error());
            }
            if !pending_start_matches_options(pending, &options) {
                self.set_phase(Phase::ServerUnavailable).await;
                return Err(unresolved_start_operation_error());
            }
        }
        #[cfg(any(target_os = "android", test))]
        if let Some(replay) = admission.android_auth_replay() {
            replay.check(&stored)?;
        }
        let split_policy = self.cached_policy_for_start()?;
        let (preflight_tunnel_options, platform) = match &split_policy {
            Some(policy) => {
                self.effective_tunnel_options(
                    policy,
                    options.layer,
                    options.route_mode,
                    now_unix,
                    true,
                )
                .await?
            }
            None => self.fallback_tunnel_options().await?,
        };
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // A V2 probe rejection can retire the operation. Read the journal on
        // every retry (also after restart), before final route and access checks.
        #[cfg(not(target_os = "android"))]
        let rejected_pair = stored
            .pending_start
            .as_ref()
            .is_some_and(|p| p.refresh_probes_on_retry && p.recovery_contract_version == Some(2));
        #[cfg(not(target_os = "android"))]
        let no_pair_samples =
            rejected_pair && !options.probes.iter().any(|p| p.latency_ms.is_some());
        #[cfg(not(target_os = "android"))]
        if rejected_pair && !no_pair_samples {
            let pending = stored.pending_start.as_ref().ok_or(CoreError::Storage)?;
            // Keep the large reconciliation future off the normal Start stack.
            Box::pin(async {
                self.prepare_pending_start_cleanup(pending, cancel_epoch)
                    .await?;
                self.reconcile_start_for_retry(pending.clone(), cancel_epoch, allowed, true)
                    .await
            })
            .await?;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            let current = self.load_runtime()?;
            if current.pending_start.as_ref().is_some_and(|p| p != pending) {
                return Err(unresolved_start_operation_error());
            }
            stored = current;
        }
        let access_token = self.access_snapshot().await?;
        let initial_killswitch = self.starting_killswitch().await?;
        // Service preflight, cleanup and gate waits can outlive the network
        // that supplied our samples. Never change an issued operation's body.
        #[cfg(not(target_os = "android"))]
        let options = {
            let mut options = options;
            if !no_pair_samples
                && stored
                    .pending_start
                    .as_ref()
                    .is_none_or(|pending| pending.refresh_probes_on_retry)
            {
                if let Some(check) = admission.desktop_probe_check() {
                    options.probes = self
                        .await_with_start_cancellation(Some(cancel_epoch), check)
                        .await??
                        .0;
                    self.ensure_start_not_cancelled(cancel_epoch)?;
                    if !allowed() {
                        return Err(CoreError::RecoveryDeferred);
                    }
                }
            }
            options
        };
        // A retained desktop guard permits the control plane but can block every
        // node probe until a tunnel exists. Only a new V2 Start may request panel
        // selection. Replay the exact mode committed in the v2 fingerprint.
        #[cfg(target_os = "android")]
        let panel_selection = false;
        #[cfg(not(target_os = "android"))]
        let panel_selection = {
            let blocked = requested_contract == ConnectionStartContract::RecoveryV2
                && initial_killswitch == Some(StartingKillSwitch::Retained)
                && !options.probes.is_empty()
                && options.probes.iter().all(|probe| {
                    use nelomai_contracts::ProbeFailureCode::{NetworkError, Timeout};
                    probe.latency_ms.is_none()
                        && matches!(probe.failure_code, Some(NetworkError | Timeout))
                });
            if let Some(pending) = &stored.pending_start {
                let session = pending.recovery_contract_version == Some(2)
                    && pending.reserve_enabled.is_some();
                if session && blocked && pending.refresh_probes_on_retry {
                    // The panel rejected the original samples. Fresh ones cannot
                    // get through the retained guard. Settle the measured Start
                    // before selecting a different mode under a new operation.
                    return Err(CoreApiError::Rejected {
                        code: "guarded_probe_refresh_blocked".into(),
                        message: "Проверяем состояние предыдущего подключения.".into(),
                        retry_after_seconds: None,
                    }
                    .into());
                }
                session
                    && pending.probes.is_empty()
                    && pending.reserve_enabled.is_some_and(|reserve| {
                        pending.request_fingerprint.as_deref()
                            == Some(
                                connection_intent::request_fingerprint_v2(&options, false, reserve)
                                    .as_str(),
                            )
                    })
            } else {
                blocked
            }
        };
        let mut options = options;
        if panel_selection {
            options.probes.clear();
        }
        let (
            contract,
            operation_id,
            recovery_contract_version,
            redundancy_contract_version,
            reserve_enabled,
            request_fingerprint,
        ) = match stored.pending_start.as_ref() {
            Some(pending) => {
                let (contract, recovery, redundancy, reserve, fingerprint) =
                    pending_start_contract(pending)?;
                (
                    contract,
                    pending.operation_id.clone(),
                    recovery,
                    redundancy,
                    reserve,
                    fingerprint,
                )
            }
            None => {
                let require_measured_selection = !panel_selection
                    && matches!(
                        requested_contract,
                        ConnectionStartContract::RecoveryV1 | ConnectionStartContract::RecoveryV2
                    )
                    && (options.layer != Layer::Tic
                        || options.tic_connection_mode == TicConnectionMode::Dynamic);
                let fingerprint = match requested_contract {
                    ConnectionStartContract::Legacy => None,
                    ConnectionStartContract::RecoveryV1 => {
                        Some(connection_intent::request_fingerprint_v1(
                            &options,
                            require_measured_selection,
                        ))
                    }
                    ConnectionStartContract::RecoveryV2 => {
                        Some(connection_intent::request_fingerprint_v2(
                            &options,
                            require_measured_selection,
                            requested_reserve_enabled,
                        ))
                    }
                };
                (
                    requested_contract,
                    if requested_contract == ConnectionStartContract::RecoveryV2 {
                        Uuid::new_v4().to_string()
                    } else {
                        reusable_operation_id(&stored, &options, now_unix)
                            .unwrap_or_else(|| Uuid::new_v4().to_string())
                    },
                    match requested_contract {
                        ConnectionStartContract::Legacy => None,
                        ConnectionStartContract::RecoveryV1 => Some(1),
                        ConnectionStartContract::RecoveryV2 => Some(2),
                    },
                    (requested_contract == ConnectionStartContract::RecoveryV2).then_some(1),
                    (requested_contract == ConnectionStartContract::RecoveryV2)
                        .then_some(requested_reserve_enabled),
                    fingerprint,
                )
            }
        };
        let refresh_pending_probes = cfg!(not(target_os = "android"))
            && stored
                .pending_start
                .as_ref()
                .is_some_and(|pending| pending.refresh_probes_on_retry);
        #[cfg(not(target_os = "android"))]
        let require_fresh_probes = refresh_pending_probes || (rejected_pair && !panel_selection);
        #[cfg(target_os = "android")]
        let require_fresh_probes = refresh_pending_probes;
        if require_fresh_probes
            && !options
                .probes
                .iter()
                .any(|probe| probe.latency_ms.is_some())
        {
            return Err(CoreApiError::Rejected {
                code: "probe_results_required".into(),
                message: "Повторите проверку доступных серверов.".into(),
                retry_after_seconds: None,
            }
            .into());
        }
        let replay_probes = stored
            .pending_start
            .as_ref()
            .filter(|_| !refresh_pending_probes)
            .map(|pending| pending.probes.clone())
            .unwrap_or_else(|| options.probes.clone());
        let require_measured_selection = !panel_selection
            && matches!(
                contract,
                ConnectionStartContract::RecoveryV1 | ConnectionStartContract::RecoveryV2
            )
            && (options.layer != Layer::Tic
                || options.tic_connection_mode == TicConnectionMode::Dynamic);
        let mut operation_id = operation_id;
        self.logger.record(CoreLogEvent {
            kind: "connection.egress_selected",
            operation_id: Some(operation_id.clone()),
            request_id: None,
            code: Some(
                match options.egress_mode {
                    EgressMode::Ipv4 => "ipv4",
                    EgressMode::PreferIpv6 => "prefer_ipv6",
                }
                .to_string(),
            ),
        });
        // A pending operation may have a different contract than the new intent.
        let retries = match retries {
            StartRetries::Android(_)
                if contract != ConnectionStartContract::RecoveryV2
                    || reserve_enabled.is_none()
                    || !require_measured_selection =>
            {
                StartRetries::Standard
            }
            other => other,
        };
        let android_probe_retry = matches!(retries, StartRetries::Android(_));
        let pending_start_created_for_dispatch = stored.pending_start.is_none();
        if pending_start_created_for_dispatch {
            let mut pending_stored = self.load_runtime()?;
            pending_stored.pending_start = Some(StoredPendingStart {
                operation_id: operation_id.clone(),
                issued_lease_id: None,
                native_start_attempted: cfg!(not(target_os = "android")).then_some(false),
                // Until dispatch, a restart must measure the current network.
                refresh_probes_on_retry: android_probe_retry,
                layer: options.layer,
                tic_connection_mode: options.tic_connection_mode,
                route_mode: options.route_mode,
                egress_mode: options.egress_mode,
                allow_alternate: options.allow_alternate,
                probes: options.probes.clone(),
                recovery_contract_version,
                redundancy_contract_version,
                reserve_enabled,
                request_fingerprint: request_fingerprint.clone(),
                cancel_operation_id: None,
            });
            if self.store.save(&pending_stored).is_err() {
                #[cfg(not(target_os = "android"))]
                let _ = self.clear_pending_start(&operation_id);
                return Err(CoreError::Storage);
            }
        } else if refresh_pending_probes {
            // Replace measurements before dispatch. A lost reply must replay
            // the new request exactly until the panel asks for another retry.
            let mut current = self.load_runtime()?;
            let pending = current
                .pending_start
                .as_mut()
                .filter(|pending| Some(&**pending) == stored.pending_start.as_ref())
                .ok_or_else(unresolved_start_operation_error)?;
            pending.probes.clone_from(&replay_probes);
            pending.refresh_probes_on_retry = false;
            self.store.save(&current).map_err(|_| CoreError::Storage)?;
        }
        self.pending_start_active.store(true, Ordering::SeqCst);
        self.set_phase(Phase::Connecting).await;
        let mut request = ConnectionStartRequest {
            operation_id: operation_id.clone(),
            layer: options.layer,
            tic_connection_mode: options.tic_connection_mode,
            route_mode: options.route_mode,
            egress_mode: options.egress_mode,
            probes: replay_probes,
            allow_alternate: options.allow_alternate,
            require_measured_selection,
            recovery_contract_version,
            redundancy_contract_version,
            reserve_enabled,
            request_fingerprint,
        };
        let desktop_base = cfg!(not(target_os = "android"))
            && matches!(retries, StartRetries::Disabled)
            && request.reserve_enabled == Some(false);
        let panel_started = Instant::now();
        let start_result = self
            .retry_start(
                &access_token,
                &mut request,
                retries,
                cancel_epoch,
                pending_start_created_for_dispatch,
                admission,
            )
            .await;
        operation_id.clone_from(&request.operation_id);
        let mut response = match start_result {
            Ok(response) => response,
            Err(error) => {
                // The independent owner-channel stop may have cancelled this
                // wait. Its phase and unresolved journal belong to cleanup,
                // not to the late outcome of the retired Start.
                let mut state = self.state.lock().await;
                if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                    if self.can_cancel_unconfirmed_redundant_start()
                        && contract == ConnectionStartContract::RecoveryV2
                        && self.local_user_stop_pending.load(Ordering::SeqCst)
                    {
                        if let Some(mut pending) = self
                            .load_runtime()?
                            .pending_start
                            .filter(|pending| pending.operation_id == operation_id)
                        {
                            // Local protection Stop does not wait on the panel.
                            // The worker can cancel this exact operation once
                            // the native stop has been confirmed.
                            self.pending_cancel_operation_id(&mut pending, None)?;
                        }
                    }
                    if state.phase == Phase::Connecting {
                        state.phase = Phase::Ready;
                    }
                    return Err(CoreError::StartCancelled);
                }
                // V1 uses this retry code during server selection. V2 also
                // uses it for unconfirmed issuance and applied Start replays.
                let refresh_probes = cfg!(not(target_os = "android"))
                    && require_measured_selection
                    && matches!(&error, CoreError::Api(CoreApiError::Rejected { code, .. })
                    if match contract {
                        ConnectionStartContract::RecoveryV1 => code == "connection_retryable",
                        ConnectionStartContract::RecoveryV2 => {
                            // A saved Stray server can reappear between discovery
                            // and Start. The panel needs its new measurement
                            // before it can allocate this pending operation.
                            (redundant_start_probe_rejected(code)
                                || (code == "saved_stray_unavailable"
                                    && request.layer == Layer::Stray
                                    && request.reserve_enabled == Some(false)))
                                && !(android_probe_retry && android_start_requires_remeasurement(code))
                        }
                        ConnectionStartContract::Legacy => false,
                    });
                let error = if refresh_probes {
                    let mut current = self.load_runtime()?;
                    if let Some(pending) = current.pending_start.as_mut().filter(|pending| {
                        pending.operation_id == operation_id
                            && pending.cancel_operation_id.is_none()
                            && pending.native_start_attempted != Some(true)
                            && pending.issued_lease_id.is_none()
                    }) {
                        pending.refresh_probes_on_retry = true;
                        self.store.save(&current).map_err(|_| CoreError::Storage)?;
                    }
                    if contract == ConnectionStartContract::RecoveryV2 {
                        CoreApiError::Rejected {
                            code: "connection_retryable".into(),
                            message: "Повторите проверку доступных серверов.".into(),
                            retry_after_seconds: Some(2),
                        }
                        .into()
                    } else {
                        error
                    }
                } else {
                    // Errors from a replay, including a failed token refresh,
                    // do not settle a sent desktop redundant Start. Its
                    // terminal reconciliation or Stop removes the journal.
                    let needs_reconciliation = cfg!(not(target_os = "android"))
                        && request.recovery_contract_version == Some(2);
                    if !needs_reconciliation && !start_error_preserves_operation(&error, contract) {
                        let _ = self.clear_pending_start(&operation_id);
                    }
                    error
                };
                state.phase = phase_for_start_error(&error);
                drop(state);
                self.logger.record_timed(
                    CoreLogEvent {
                        kind: "connection.start_failed",
                        operation_id: Some(operation_id.clone()),
                        request_id: None,
                        code: Some(error.to_string()),
                    },
                    elapsed_millis(panel_started),
                );
                return Err(error);
            }
        };
        if desktop_base {
            // Without a trustworthy session identity, reconcile the original
            // operation. Never compensate a guessed lease or another session.
            let Some(session) = response.redundancy.as_ref().filter(|session| {
                !session.session_id.is_empty()
                    && session.state == RedundancyState::Disabled
                    && !session.standby_desired
                    && session.standby.is_none()
                    && response.health_probe.is_none()
                    && !response.connection.lease_id.is_empty()
                    && response
                        .connection
                        .session_id
                        .as_ref()
                        .is_none_or(|id| id == &session.session_id)
            }) else {
                let mut pending = self
                    .load_runtime()?
                    .pending_start
                    .filter(|start| start.operation_id == operation_id)
                    .ok_or_else(unresolved_start_operation_error)?;
                self.pending_cancel_operation_id(&mut pending, None)?;
                self.set_phase(Phase::Stopping).await;
                return Err(invalid_operation_reconcile_response());
            };
            response.connection.async_stop_v1 = session.async_stop_v1;
        }
        // Older panels deliver session scope only in the Start redundancy block.
        // Retain it in the in-memory connection for every subsequent Stop path.
        if response.connection.session_id.is_none() {
            response.connection.session_id = response
                .redundancy
                .as_ref()
                .map(|redundancy| redundancy.session_id.clone());
        }
        let redundant_session_id = response
            .redundancy
            .as_ref()
            .map(|redundancy| redundancy.session_id.as_str());
        let failed_start = FailedStartContext {
            start_guard: None,
            access_token: &access_token,
            connection: &response.connection,
            request_id: &response.request_id,
            operation_id: &operation_id,
            redundant_session_id,
            async_stop_v1: response
                .redundancy
                .as_ref()
                .is_some_and(|r| r.async_stop_v1),
            invalidated_lease_ids: response
                .redundancy
                .as_ref()
                .and_then(|session| session.invalidated_lease_ids.as_deref()),
            #[cfg(not(target_os = "android"))]
            desktop_pair: start_policy.desktop_pair,
            cancel_epoch,
        };
        if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            return Err(self
                .compensate_cancelled_start(failed_start, FailedStartStage::Preparation)
                .await);
        }
        let matching_response = response.connection.layer == options.layer
            && response.connection.tic_connection_mode == options.tic_connection_mode
            && response.connection.route_mode == options.route_mode
            && response.connection.egress_mode == options.egress_mode;
        if !allowed() {
            // The operation already has a durable replay identity. There is
            // no native configuration to save until the new wake admits it.
            if self
                .set_start_phase(Phase::Ready, cancel_epoch)
                .await
                .is_err()
            {
                return Err(self
                    .compensate_cancelled_start(failed_start, FailedStartStage::Preparation)
                    .await);
            }
            return Err(CoreError::RecoveryDeferred);
        }
        if !matching_response {
            let error = CoreError::Api(CoreApiError::Rejected {
                code: "invalid_client_api_response".to_string(),
                message: "Панель вернула подключение с другими параметрами.".to_string(),
                retry_after_seconds: None,
            });
            let compensation_error = self
                .compensate_failed_start(failed_start, FailedStartStage::Preparation, &error)
                .await
                .err();
            return Err(compensation_error.unwrap_or(error));
        }
        self.logger.record_timed(
            CoreLogEvent {
                kind: "connection.panel_ready",
                operation_id: Some(operation_id.clone()),
                request_id: Some(response.request_id.clone()),
                code: None,
            },
            elapsed_millis(panel_started),
        );
        self.logger.record(CoreLogEvent {
            kind: "connection.pool_selected",
            operation_id: Some(operation_id.clone()),
            request_id: Some(response.request_id.clone()),
            code: Some(
                response
                    .connection
                    .pool_id
                    .clone()
                    .unwrap_or_else(|| "personal".to_string()),
            ),
        });
        #[cfg(target_os = "android")]
        {
            *self.state.lock().await = CoreState {
                phase: Phase::Connecting,
                connection: Some(response.connection.clone()),
            };
        }
        // The panel response has already matched the layer and route mode used for preflight.
        let tunnel_options = self.with_dns_servers(preflight_tunnel_options);
        if split_policy.is_some() {
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Sync)
                .await;
        }
        let redundant_start = match redundant_tunnel_start(
            &response,
            &operation_id,
            request.request_fingerprint.as_deref(),
            request.reserve_enabled,
        ) {
            Ok(start) => start,
            Err(error) => {
                let compensation_error = self
                    .compensate_failed_start(failed_start, FailedStartStage::Preparation, &error)
                    .await
                    .err();
                return Err(compensation_error.unwrap_or(error));
            }
        };
        let scoped_session = redundant_start.is_some();
        let redundant_start = redundant_start.filter(|_| !desktop_base);
        let is_redundant = redundant_start.is_some();
        let kind = if desktop_base {
            StoredConnectionKind::SessionOnly(
                redundant_session_id.ok_or(CoreError::Storage)?.to_owned(),
            )
        } else {
            stored_connection_kind(&response.connection)
        };
        let valid_until_unix = match kind {
            StoredConnectionKind::DynamicWarm => Some(now_unix.saturating_add(3_600)),
            StoredConnectionKind::Fixed
            | StoredConnectionKind::Pinned
            | StoredConnectionKind::SessionOnly(_)
            | StoredConnectionKind::PinReference => None,
        };
        let saved_connection = (!is_redundant).then(|| StoredConnection {
            lease_id: response.connection.lease_id.clone(),
            pool_id: response.connection.pool_id.clone(),
            layer: response.connection.layer,
            tic_connection_mode: response.connection.tic_connection_mode,
            route_mode: response.connection.route_mode,
            egress_mode: response.connection.egress_mode,
            probe_url: response.connection.probe_url.clone(),
            kind,
            configuration: response.configuration.clone(),
            valid_until_unix,
        });
        // The start request may rotate the tokens after an unauthorized response.
        // Reload before persisting the connection so stale credentials cannot
        // overwrite the freshly rotated session.
        let mut current_stored = match self.load_runtime() {
            Ok(stored) => stored,
            Err(error) => {
                let compensation_error = self
                    .compensate_failed_start(failed_start, FailedStartStage::Storage, &error)
                    .await
                    .err();
                return Err(compensation_error.unwrap_or(error));
            }
        };
        if let Some(saved_connection) = saved_connection {
            #[cfg(not(target_os = "android"))]
            if let Some(pending) = current_stored
                .pending_start
                .as_mut()
                .filter(|pending| pending.operation_id == operation_id)
            {
                pending.issued_lease_id = Some(saved_connection.lease_id.clone());
            }
            if response.connection.pinned {
                current_stored.pinned_connection = Some(saved_connection);
                current_stored.saved_connection = None;
            } else {
                current_stored.saved_connection = Some(saved_connection);
            }
        } else {
            current_stored.saved_connection = None;
        }
        if self.store.save(&current_stored).is_err() {
            let error = CoreError::Storage;
            let compensation_error = self
                .compensate_failed_start(failed_start, FailedStartStage::Storage, &error)
                .await
                .err();
            return Err(compensation_error.unwrap_or(error));
        }
        let configuration = TunnelConfiguration::new(response.configuration);
        let transport = configuration.transport();
        let local_start_started = Instant::now();
        let start_guard = initial_killswitch
            .filter(|_| cfg!(any(target_os = "linux", target_os = "macos", windows)));
        let failed_start = FailedStartContext {
            start_guard,
            ..failed_start
        };
        let local_start_request = TunnelStartRequest {
            protect_start: start_guard.is_some(),
            configuration,
            options: tunnel_options.clone(),
            quick_reconnect: match (scoped_session, valid_until_unix) {
                (true, _) => QuickReconnect::Disabled,
                (false, Some(valid_until_unix)) => QuickReconnect::Until(valid_until_unix),
                (false, None) => QuickReconnect::Persistent,
            },
            // Android also needs these metadata for its redundant transaction
            // and metadata-only tile template; offline reconnect stays disabled.
            quick_connection: Some(QuickConnection {
                lease_id: response.connection.lease_id.clone(),
                layer: response.connection.layer,
                tic_connection_mode: response.connection.tic_connection_mode,
                route_mode: response.connection.route_mode,
                egress_mode: response.connection.egress_mode,
                allow_alternate: options.allow_alternate,
            }),
            redundancy: redundant_start,
        };
        #[cfg(not(target_os = "android"))]
        let (previous_connection, owner_revision) = {
            let mut state = self.state.lock().await;
            let can_start = allowed();
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                drop(state);
                return Err(self
                    .compensate_cancelled_start(failed_start, FailedStartStage::Preparation)
                    .await);
            }
            if !can_start {
                state.phase = Phase::Ready;
                return Err(CoreError::RecoveryDeferred);
            }
            // Fence a previous Start before native ownership can change, even
            // when this attempt fails after partial native dispatch.
            let mut owner = self.connection_owner.lock().await;
            let owner_revision = owner.replace(Some(&response.connection));
            if let Some(session) = response
                .redundancy
                .as_ref()
                .filter(|s| desktop_base && s.async_stop_v1 && s.warm_stop_v1)
            {
                owner.base_ready_report = Some(RedundantRoleRequest {
                    session_id: session.session_id.clone(),
                    active_lease_id: response.connection.lease_id.clone(),
                    expected_role_generation: session.role_generation,
                    expected_membership_generation: session.membership_generation,
                    reason: Some("primary_ready".into()),
                    observed_at: None,
                });
            }
            (
                state.connection.replace(response.connection.clone()),
                owner_revision,
            )
        };
        #[cfg(not(target_os = "android"))]
        let local_start_result = self
            .start_local_desktop(
                local_start_request,
                &response.connection,
                response.redundancy.as_ref(),
                (&operation_id, cancel_epoch),
                start_policy.desktop_pair,
                admission,
            )
            .await;
        #[cfg(target_os = "android")]
        let local_start_result = self
            .tunnel
            .start_for_attempt(local_start_request, &operation_id)
            .await
            .map(|()| None)
            .map_err(CoreError::from);
        if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            self.logger.record_timed(
                CoreLogEvent {
                    kind: "connection.local_start_cancelled",
                    operation_id: Some(operation_id.clone()),
                    request_id: Some(response.request_id.clone()),
                    code: None,
                },
                elapsed_millis(local_start_started),
            );
            return Err(self
                .compensate_cancelled_start(failed_start, FailedStartStage::Local)
                .await);
        }
        #[cfg(not(target_os = "android"))]
        if matches!(local_start_result, Err(CoreError::RecoveryDeferred)) {
            let mut state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            *state = CoreState {
                phase: Phase::Ready,
                connection: previous_connection,
            };
            return Err(CoreError::RecoveryDeferred);
        }
        let pair_receipt = match local_start_result {
            Ok(receipt) => receipt,
            Err(error) => {
                self.logger.record_timed(
                    CoreLogEvent {
                        kind: "connection.local_start_rejected",
                        operation_id: Some(operation_id.clone()),
                        request_id: Some(response.request_id.clone()),
                        code: Some(error.to_string()),
                    },
                    elapsed_millis(local_start_started),
                );
                let compensation_error = self
                    .compensate_failed_start(failed_start, FailedStartStage::Local, &error)
                    .await
                    .err();
                // Cleanup remains durable and keeps Phase::Stopping. It must not
                // replace the cause of a failed Start with an unrelated VPN hint.
                if matches!(&error, CoreError::Tunnel(code) if matches!(code.as_str(),
                    "tunnel_start_timeout" | "tunnel_handshake_timeout" |
                    "service_start_reply_timeout" | "service_start_reply_eof" | "service_start_reply_io"))
                    && matches!(&compensation_error, Some(CoreError::Tunnel(code))
                    if code == "redundancy_stop_pending" || code == "redundant_stop_pending")
                {
                    return Err(error);
                }
                return Err(compensation_error.unwrap_or(error));
            }
        };
        self.logger.record_timed(
            CoreLogEvent {
                kind: "connection.local_start_succeeded",
                operation_id: Some(operation_id.clone()),
                request_id: Some(response.request_id.clone()),
                code: None,
            },
            elapsed_millis(local_start_started),
        );
        if (transport == TunnelTransport::AmneziaWg3 || initial_killswitch.is_some())
            && !is_redundant
        {
            let handshake_result = self
                .ensure_awg3_handshake(
                    &operation_id,
                    Some(&response.request_id),
                    cancel_epoch,
                    #[cfg(target_os = "macos")]
                    admission.macos_wake(),
                )
                .await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                return Err(self
                    .compensate_cancelled_start(failed_start, FailedStartStage::Local)
                    .await);
            }
            if let Err(error) = handshake_result {
                let compensation_error = self
                    .compensate_failed_start(failed_start, FailedStartStage::Local, &error)
                    .await
                    .err();
                return Err(compensation_error.unwrap_or(error));
            }
        }
        #[cfg(not(target_os = "android"))]
        let applied_physical_network_fingerprint = if start_policy.desktop_pair {
            self.physical_network_change.lock().await.reset();
            None
        } else {
            self.initialize_physical_network_detector(&tunnel_options)
                .await
        };
        #[cfg(target_os = "android")]
        let applied_physical_network_fingerprint = self
            .initialize_physical_network_detector(&tunnel_options)
            .await;
        if initial_killswitch.is_some() {
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                return Err(self
                    .compensate_cancelled_start(failed_start, FailedStartStage::Local)
                    .await);
            }
            if let Err(error) = self.arm_killswitch().await {
                let cleanup = self
                    .compensate_failed_start_with_killswitch(
                        failed_start,
                        FailedStartStage::Local,
                        &error,
                        initial_killswitch,
                    )
                    .await
                    .err();
                return Err(cleanup.unwrap_or(error));
            }
        }
        let mut state = self.state.lock().await;
        if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            drop(state);
            if initial_killswitch.is_some() {
                let error = CoreError::StartCancelled;
                let cleanup = self
                    .compensate_failed_start_with_killswitch(
                        failed_start,
                        FailedStartStage::Local,
                        &error,
                        initial_killswitch,
                    )
                    .await;
                return Err(cleanup.err().unwrap_or(error));
            }
            return Err(self
                .compensate_cancelled_start(failed_start, FailedStartStage::Local)
                .await);
        }
        let _ = self.resolve_pending_start(
            &operation_id,
            PendingStartResolution::Admitted(&response.connection.lease_id),
        );
        #[cfg(not(target_os = "android"))]
        let compensation = StaleStartCompensation {
            start_operation_id: operation_id.clone(),
            owner_revision,
            auth_scope: current_stored.auth_scope,
            lease_id: response.connection.lease_id.clone(),
            session_id: response.connection.session_id.clone(),
            stop: StaleStartStop::Undispatched,
        };
        #[cfg(target_os = "android")]
        if let Ok(mut targets) = self.android_probe_members.lock() {
            *targets = response
                .redundancy
                .as_ref()
                .map(|pair| AndroidProbeMembers::new(&response.connection, pair))
                .unwrap_or_default();
        }
        *state = CoreState {
            phase: Phase::Connected,
            connection: Some(response.connection.clone()),
        };
        drop(state);
        self.clear_offline_connection_quarantine(&response.connection.lease_id);
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        let mut applied = split_tunnel::RunningSplitTunnelOptions::confirmed(
            tunnel_options,
            &response.connection.lease_id,
            cancel_epoch,
        );
        if platform == nelomai_client_tunnel::TunnelPlatform::Windows {
            applied.windows_refresh_base = pair_receipt;
        }
        if let Some(policy) = &split_policy {
            let split_record_started = Instant::now();
            if let Err(record_error) = self
                .record_started_split_tunnel_policy(
                    policy,
                    applied,
                    applied_physical_network_fingerprint,
                    None,
                    now_unix,
                )
                .await
            {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
                self.logger.record_timed(
                    CoreLogEvent {
                        kind: "split_tunnel.state_record_failed",
                        operation_id: Some(operation_id.clone()),
                        request_id: Some(response.request_id.clone()),
                        code: Some(record_error.to_string()),
                    },
                    elapsed_millis(split_record_started),
                );
            } else {
                self.logger.record_timed(
                    CoreLogEvent {
                        kind: "split_tunnel.state_recorded",
                        operation_id: Some(operation_id.clone()),
                        request_id: Some(response.request_id.clone()),
                        code: None,
                    },
                    elapsed_millis(split_record_started),
                );
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                    .await;
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
                    .await;
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                    .await;
            }
        } else {
            if applied.options.exclude_local_networks && applied.options.policy_hash.is_none() {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_local_only",
                )
                .await;
            }
            *self.split_tunnel_options.lock().await = applied;
            self.clear_applied_physical_network_fingerprint();
        }
        self.logger.record_timed(
            CoreLogEvent {
                kind: "connection.started",
                operation_id: Some(operation_id),
                request_id: Some(response.request_id),
                code: None,
            },
            elapsed_millis(total_started),
        );
        Ok(ConnectionIntentAttemptResult {
            connection: response.connection,
            #[cfg(not(target_os = "android"))]
            compensation: Some(compensation),
        })
    }

    pub async fn prepare_binding_change(&self) -> Result<(), CoreError> {
        self.prepare_binding_change_guarded(&|| true).await
    }

    pub async fn prepare_binding_change_guarded(
        &self,
        admission: &dyn StartAdmission,
    ) -> Result<(), CoreError> {
        #[cfg(not(target_os = "android"))]
        let epoch = self.start_cancellation_epoch();
        let allowed = &|| admission.allows_start();
        #[cfg(target_os = "macos")]
        {
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            if let Some(pending) = self
                .load_runtime()?
                .pending_compensation_stop
                .filter(|stop| stop.inferred_release)
            {
                self.resume_pending_compensation_stop(
                    pending,
                    allowed,
                    epoch,
                    StopReplay::StartReconciliation,
                )
                .await?;
            }
        }
        let _split = self.split_tunnel_gate.lock().await;
        let _writer = self.connection_gate.lock().await;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let stored = self.load_runtime()?;
        #[cfg(not(target_os = "android"))]
        if let Some(pending) = stored.pending_stalled_stop.as_ref() {
            return self
                .finish_pending_stalled_stop(pending, &_writer, (epoch, admission))
                .await
                .map(|_| ());
        }
        self.release_stale_panel_connection_before_start(&stored, allowed)
            .await
    }

    pub fn start_cancellation_epoch(&self) -> StartCancellationEpoch {
        StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst))
    }

    #[cfg(target_os = "macos")]
    pub fn macos_stall_epoch(&self) -> Option<MacosStallEpoch> {
        let start = self.start_cancellation_epoch();
        let route_restart = self.route_restart_epoch.load(Ordering::SeqCst);
        (route_restart % 2 == 0).then_some(MacosStallEpoch {
            start,
            route_restart,
        })
    }

    #[cfg(target_os = "macos")]
    pub fn macos_stall_epoch_is_current(&self, epoch: MacosStallEpoch) -> bool {
        self.macos_stall_epoch() == Some(epoch)
    }

    #[cfg(target_os = "macos")]
    fn begin_route_restart(&self) -> RouteRestartGuard<'_> {
        self.route_restart_epoch.fetch_add(1, Ordering::SeqCst);
        RouteRestartGuard(&self.route_restart_epoch)
    }

    pub fn check_start_cancellation(&self, epoch: StartCancellationEpoch) -> Result<(), CoreError> {
        self.ensure_start_not_cancelled(epoch)
    }

    pub fn begin_start_attempt(&self) -> StartCancellationEpoch {
        self.local_user_stop_pending.store(false, Ordering::SeqCst);
        self.foreground_sequence.fetch_add(1, Ordering::SeqCst);
        self.start_in_progress.store(true, Ordering::SeqCst);
        StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst))
    }

    pub fn finish_start_attempt(&self) {
        self.start_in_progress.store(false, Ordering::SeqCst);
    }

    /// Only a live foreground Stop has a caller to wake the cleanup worker.
    /// Shutdown, Logout and a cancellation signal alone keep their existing path.
    #[cfg(not(target_os = "android"))]
    pub fn begin_foreground_stop(&self) -> (bool, impl Drop + '_) {
        struct Waiting<'a>(Option<&'a std::sync::Mutex<ForegroundStop>>);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if let Some(mut stop) = self.0.and_then(|m| m.lock().ok()) {
                    stop.waiters -= 1;
                    if stop.waiters == 0 {
                        stop.confirmed = None;
                    }
                }
            }
        }
        let waiting = Waiting(self.foreground_stop.lock().ok().map(|mut stop| {
            stop.waiters += 1;
            &self.foreground_stop
        }));
        // Publish the waiter before the first cancellation signal. Start can
        // finish on a different worker before the UI acquires the intent lock.
        (self.signal_start_cancellation(), waiting)
    }

    pub fn signal_start_cancellation(&self) -> bool {
        let cancelled = self.start_in_progress.load(Ordering::SeqCst)
            || self.pending_start_active.load(Ordering::SeqCst);
        self.start_cancel_epoch.fetch_add(1, Ordering::SeqCst);
        self.start_retry_wake.notify_waiters();
        cancelled
    }

    fn ensure_start_not_cancelled(
        &self,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        if start_is_current(
            &self.local_stop_gate,
            &self.start_cancel_epoch,
            cancel_epoch,
        ) {
            Ok(())
        } else {
            Err(CoreError::StartCancelled)
        }
    }

    #[cfg(not(target_os = "android"))]
    pub async fn stop_locally(&self) -> Result<Connection, CoreError> {
        self.signal_start_cancellation();
        let intent_guard = self.intent_recovery_gate.lock().await;
        let split_guard = self.split_tunnel_gate.lock().await;
        let connection_guard = self.connection_gate.lock().await;
        self.check_transition_stop_write()?;
        let current_state = self.state.lock().await.clone();
        let current = current_state.connection.clone();
        let mut stored = self.load_runtime();
        if let (Ok(stored), Some(current)) = (&mut stored, current.as_ref()) {
            if let Some(pending) = stored.pending_compensation_stop.as_ref() {
                if self.is_newer_panel_connection(pending, current).await? {
                    self.close_previous_session_locally(stored, pending, None)
                        .await?;
                    self.adopt_inferred_release_for_stop(stored, None)?;
                    if matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped)) {
                        self.release_requested_killswitch().await?;
                    }
                    self.set_phase(Phase::Stopping).await;
                    return Ok(current.clone());
                }
            }
        }
        if stored
            .as_ref()
            .is_ok_and(|state| state.desktop_redundancy.is_some())
        {
            let mut stored = stored?;
            self.adopt_inferred_release_for_stop(&mut stored, current.as_ref())?;
            let stopped = self.stop_desktop_locally(stored).await?;
            self.release_requested_killswitch().await?;
            return Ok(stopped);
        }
        if let Ok(stored) = &mut stored {
            let epoch = self.start_cancellation_epoch();
            let waiting = self.record_stop_before_native_start(stored, epoch)?;
            let deferred = stored.pending_start.as_ref().filter(|pending| {
                !pending_start_before_native_dispatch(pending)
                    && current_state.phase == Phase::Ready
                    && stored.pending_compensation_stop.is_none()
            });
            if let Some(mut pending) = waiting.or_else(|| deferred.cloned()) {
                self.mark_deferred_start_for_stop(&mut pending, epoch)
                    .await?;
                self.stop_with_requested_killswitch().await?;
                *self.active_recovery_episode.lock().await = None;
                self.set_start_phase(Phase::Stopping, epoch).await?;
                return current.ok_or(CoreError::SavedConnectionUnavailable);
            }
        }
        // Unknown starts and stalled recovery retain their existing reconciliation path.
        let Some(current) = current.filter(|_| {
            !stored
                .as_ref()
                .is_ok_and(|stored| stored.pending_stalled_stop.is_some())
        }) else {
            if self.stop_with_requested_killswitch().await?
                && current_state.connection.is_none()
                && stored.as_ref().is_ok_and(|stored| {
                    stored.pending_compensation_stop.is_none()
                        && stored.pending_stalled_stop.is_none()
                        && stored.pending_start.is_none()
                })
            {
                return Err(CoreError::SavedConnectionUnavailable);
            }
            drop(connection_guard);
            drop(split_guard);
            drop(intent_guard);
            return self.stop().await;
        };
        let retry_singleton_close = stored.as_ref().is_ok_and(|stored| {
            stored
                .pending_compensation_stop
                .as_ref()
                .is_some_and(|pending| {
                    pending.lease_id == current.lease_id
                        && pending.redundant_session_id == current.session_id
                })
        });
        let journal_result = match stored {
            Ok(mut stored) => {
                if let Some(pending) = stored.pending_compensation_stop.as_ref() {
                    if pending.lease_id != current.lease_id {
                        return Err(CoreError::Storage);
                    }
                    self.adopt_inferred_release_for_stop(&mut stored, Some(&current))
                } else if current.session_id.is_some()
                    || (current.status == LeaseStatus::Warm
                        && matches!(current_state.phase, Phase::Connected | Phase::Stopping))
                    || !compensation_stop_confirms_finished(None, true, current.status)
                {
                    // Freeze retention before dispatch. A late role reply must
                    // never change the request fingerprint during replay.
                    let mut accept_warm = true;
                    if current.async_stop_v1 && current.session_id.is_some() {
                        let owner = self.connection_owner.lock().await;
                        accept_warm = owner.base_ready_confirmed
                            && owner.connection.as_ref().is_some_and(|active| {
                                active.session_id == current.session_id
                                    && active.lease_id == current.lease_id
                            });
                    }
                    self.pending_projected_stop_identity(&current, accept_warm, false)
                        .map(|_| ())
                } else {
                    Ok(())
                }
            }
            Err(error) => Err(error),
        };
        *self.active_recovery_episode.lock().await = None;
        self.set_phase(Phase::Stopping).await;
        if !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped)) {
            // Never race an access request against native close. Cancelling
            // an in-flight credential grant closes the authenticated IPC
            // channel and prevents the durable worker from replaying Stop.
            // Persist the exact cleanup identity above, close locally, then
            // let the existing worker obtain auth and send the same operation.
            if retry_singleton_close {
                self.tunnel.stop_if_unowned().await?;
            } else {
                self.tunnel.stop().await?;
            }
        }
        self.release_requested_killswitch().await?;
        // Storage failure must not leave the user's local tunnel running.
        // No panel request is sent until a cleanup identity has been persisted.
        journal_result?;
        // The panel owns the lease status. Only the local tunnel is confirmed here.
        self.physical_network_change.lock().await.reset();
        self.clear_applied_physical_network_fingerprint();
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        if !self.has_pending_stop_cleanup()? {
            self.set_phase(Phase::Ready).await;
        }
        Ok(current)
    }

    pub async fn local_stop_pending_cleanup(&self) -> bool {
        let epoch = self.start_cancellation_epoch();
        let auth = self.auth.state().await;
        // The desktop broker reports a durable token refresh as recovery.
        // Positive native status can still prove local closure during that wait.
        let recovering_auth = cfg!(not(target_os = "android"))
            && matches!(auth, Ok(RuntimeAuthState::RecoveryRequired));
        if !matches!(auth, Ok(RuntimeAuthState::Active)) && !recovering_auth {
            return false;
        }
        let Ok(stored) = self.load_runtime() else {
            return false;
        };
        if recovering_auth && stored.auth_scope.is_none() {
            return false;
        }
        #[cfg(not(target_os = "android"))]
        if let Some(pending) = stored
            .pending_start
            .as_ref()
            .filter(|pending| pending.cancel_operation_id.is_some())
        {
            return self
                .ensure_pending_cleanup_scope(Some((pending, epoch)))
                .await
                .is_ok()
                && self.state.lock().await.phase == Phase::Stopping
                && self.ensure_start_not_cancelled(epoch).is_ok();
        }
        let Some(pending) = stored.pending_compensation_stop else {
            return false;
        };
        let state = self.state.lock().await.clone();
        if !matches!(state.phase, Phase::Stopping | Phase::Ready)
            || state
                .connection
                .as_ref()
                .is_some_and(|current| current.lease_id != pending.lease_id)
        {
            return false;
        }
        // Logout needs the state lock before it can dispatch local Stop.
        // A status reply from the retiring service may never arrive.
        if !matches!(
            self.await_with_start_cancellation(Some(epoch), self.tunnel.status())
                .await,
            Ok(Ok(TunnelStatus::Stopped))
        ) {
            return false;
        }
        self.load_runtime().is_ok_and(|latest| {
            latest.auth_scope == stored.auth_scope
                && latest.pending_compensation_stop == Some(pending)
        }) && *self.state.lock().await == state
            && self.ensure_start_not_cancelled(epoch).is_ok()
    }

    /// Session and lease of a single-channel V2 Stop, including after a restart.
    #[cfg(not(target_os = "android"))]
    pub fn desktop_base_stop_scope(&self) -> Result<Option<(String, String)>, CoreError> {
        let stored = self.load_runtime()?;
        if stored.desktop_redundancy.is_some() {
            return Ok(None);
        }
        let Some(pending) = stored.pending_compensation_stop else {
            return Ok(None);
        };
        Ok(pending_compensation_redundant_session(&pending)?
            .map(|session| (session.to_owned(), pending.lease_id.clone())))
    }

    /// Protected identity of the pair being cleaned, independent of the UI's
    /// last active-member projection. No helper query or mutation occurs here.
    pub fn desktop_cleanup_scope(
        &self,
    ) -> Result<Option<nelomai_client_tunnel::redundancy::SessionScope>, CoreError> {
        #[cfg(not(target_os = "android"))]
        {
            let stored = self.load_runtime()?;
            stored
                .desktop_redundancy
                .as_ref()
                .map(|pair| desktop_redundancy::scope(pair, stored.slot))
                .transpose()
        }
        #[cfg(target_os = "android")]
        Ok(None)
    }

    pub fn has_pending_stop_cleanup(&self) -> Result<bool, CoreError> {
        match self.load_runtime() {
            Ok(stored) => Ok(stored.pending_compensation_stop.is_some()
                || (cfg!(not(target_os = "android")) && stored.pending_stalled_stop.is_some())
                || stored.pending_start.as_ref().is_some_and(|pending| {
                    (cfg!(not(target_os = "android"))
                        || pending.recovery_contract_version == Some(2))
                        && pending.cancel_operation_id.is_some()
                })),
            Err(CoreError::SignedOut) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn has_pending_start(&self) -> Result<bool, CoreError> {
        match self.load_runtime() {
            Ok(stored) => Ok(stored.pending_start.is_some()),
            Err(CoreError::SignedOut) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// An empty, unbound startup record is owned by Common until admission.
    /// Shutdown may leave it intact for Common's independent native Stop.
    #[cfg(not(target_os = "android"))]
    pub fn has_empty_startup_fence(&self) -> Result<bool, CoreError> {
        let stored = self.store.load().map_err(|_| CoreError::Storage)?;
        Ok(stored.is_some_and(|stored| {
            stored.cleanup_only && stored.auth_scope.is_none() && stored.operationally_empty()
        }))
    }

    #[cfg(not(target_os = "android"))]
    pub fn pending_start_rejected_probes(
        &self,
        options: &ConnectOptions,
    ) -> Result<Option<Vec<ProbeResult>>, CoreError> {
        Ok(self
            .load_runtime()?
            .pending_start
            .filter(|pending| {
                pending.refresh_probes_on_retry
                    && pending.cancel_operation_id.is_none()
                    && pending_start_matches_options(pending, options)
            })
            .map(|pending| pending.probes))
    }

    async fn require_core_stop_ownership(
        &self,
        epoch: Option<StartCancellationEpoch>,
    ) -> Result<(), CoreError> {
        // A local Stop can retire the service while this read is in flight.
        // Release the writer gates on cancellation without treating a missing
        // reply as permission to stop a service-owned session.
        let owned = self
            .await_with_start_cancellation(epoch, self.tunnel.owns_redundant_session())
            .await??;
        if owned {
            return Err(TunnelError::Backend("redundant_session_service_owned".into()).into());
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    fn adopt_inferred_release_for_stop(
        &self,
        stored: &mut nelomai_client_storage::RuntimeStateV1,
        current: Option<&Connection>,
    ) -> Result<(), CoreError> {
        let Some(pending) = stored
            .pending_compensation_stop
            .as_ref()
            .filter(|stop| stop.inferred_release)
        else {
            return Ok(());
        };
        let matching_pair = inferred_pair_stop_matches(stored, pending);
        if (stored.desktop_redundancy.is_some() && !matching_pair)
            || current.is_some_and(|connection| {
                let same_pair = matching_pair
                    && connection.session_id.as_deref() == pending.redundant_session_id.as_deref();
                !same_pair
                    && (connection.lease_id != pending.lease_id
                        || connection.session_id != pending.redundant_session_id)
            })
        {
            return Err(CoreError::Storage);
        }
        // The user now owns this exact Stop even if its first authorized send fails.
        let pending = stored
            .pending_compensation_stop
            .as_mut()
            .expect("checked inferred Stop");
        // An inferred outage never retains a peer. A confirmed guarded stall
        // already froze its retention decision before the first send.
        if !matching_pair
            && pending.background_cleanup
            && pending.redundant_session_id.is_some()
            && pending.failure_code.as_deref() != Some(DATA_PLANE_STALLED)
        {
            pending.accept_warm = false;
        }
        pending.inferred_release = false;
        self.store.save(stored).map_err(|_| CoreError::Storage)
    }

    /// Confirm native protection has stopped and seal the exact unconfirmed
    /// operation. An abandoned Start future cannot be responsible for the
    /// durable half of a successful user Stop.
    pub async fn stop_local_protection_for_user(
        &self,
        local: &CoreLocalStop<T>,
    ) -> Result<bool, CoreError>
    where
        T: 'static,
    {
        self.signal_start_cancellation();
        let pending = self.read_runtime().map(|stored| {
            stored
                .pending_start
                .filter(|pending| pending.recovery_contract_version == Some(2))
                .map(|pending| pending.operation_id)
        });
        // Closing the native VPN must work even when its journal cannot be read.
        local.stop_local_for_user().await?;

        let operation_id = match pending {
            Ok(Some(operation_id)) => operation_id,
            Ok(None) | Err(CoreError::SignedOut | CoreError::AuthRecoveryRequired) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let _intent = self.intent_recovery_gate.lock().await;
        let _split = self.split_tunnel_gate.lock().await;
        let _writer = self.connection_gate.lock().await;
        let stored = match self.load_runtime() {
            Ok(stored) => stored,
            Err(CoreError::SignedOut | CoreError::AuthRecoveryRequired) => return Ok(false),
            Err(error) => return Err(error),
        };
        let Some(mut pending) = stored.pending_start.filter(|pending| {
            pending.recovery_contract_version == Some(2) && pending.operation_id == operation_id
        }) else {
            return Ok(false);
        };
        self.pending_cancel_operation_id(&mut pending, None)?;
        Ok(true)
    }

    pub async fn stop(&self) -> Result<Connection, CoreError> {
        self.signal_start_cancellation();
        let epoch = self.start_cancellation_epoch();
        let _intent = self.intent_recovery_gate.lock().await;
        #[cfg(not(target_os = "android"))]
        self.check_transition_stop_write()?;
        #[cfg(not(target_os = "android"))]
        if self.load_runtime().is_ok_and(|stored| {
            stored
                .pending_start
                .as_ref()
                .is_some_and(pending_start_before_native_dispatch)
        }) {
            let _split = self.split_tunnel_gate.lock().await;
            let _writer = self.connection_gate.lock().await;
            self.record_stop_before_native_start(&mut self.load_runtime()?, epoch)?;
        }
        #[cfg(target_os = "macos")]
        if self.load_runtime().is_ok_and(|stored| {
            stored
                .pending_compensation_stop
                .is_some_and(|stop| stop.inferred_release)
        }) {
            let _split = self.split_tunnel_gate.lock().await;
            let _writer = self.connection_gate.lock().await;
            let mut stored = self.load_runtime()?;
            let current = self.state.lock().await.connection.clone();
            let mut projected = current.as_ref();
            if let (Some(pending), Some(current)) =
                (stored.pending_compensation_stop.as_ref(), projected)
            {
                if self.is_newer_panel_connection(pending, current).await? {
                    self.close_previous_session_locally(&stored, pending, None)
                        .await?;
                    projected = None;
                }
            }
            self.adopt_inferred_release_for_stop(&mut stored, projected)?;
        }
        self.complete_pending_stop_locked(
            epoch,
            None,
            None,
            self.can_cancel_unconfirmed_redundant_start(),
        )
        .await
    }

    fn can_cancel_unconfirmed_redundant_start(&self) -> bool {
        cfg!(target_os = "android") || self.start_network_changes.is_some()
    }

    /// Finish already requested cleanup. This worker does not express a new
    /// user Stop: the original Start epoch must survive an unexpected outage.
    pub async fn complete_pending_stop(&self) -> Result<Connection, CoreError> {
        let cancel_epoch = StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst));
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        self.complete_pending_stop_locked(cancel_epoch, None, None, false)
            .await
    }

    /// Passive scheduler replay must dispatch the durable cancellation identity
    /// before any generic Stop of the currently retained/native connection.
    pub async fn retry_pending_stop_cleanup(&self) -> Result<Option<Connection>, CoreError> {
        self.retry_pending_stop_cleanup_guarded(None, || true).await
    }

    pub async fn retry_pending_stop_cleanup_guarded(
        &self,
        wake_stamp: Option<i64>,
        inferred_stop_allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<Connection>, CoreError> {
        self.retry_pending_stop_cleanup_at_epoch(
            self.start_cancellation_epoch(),
            wake_stamp,
            inferred_stop_allowed,
        )
        .await
    }

    pub async fn retry_pending_stop_cleanup_at_epoch(
        &self,
        epoch: StartCancellationEpoch,
        wake_stamp: Option<i64>,
        inferred_stop_allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<Connection>, CoreError> {
        let _intent_recovery_guard = self
            .await_with_start_cancellation(Some(epoch), self.intent_recovery_gate.lock())
            .await?;
        let stored = self.load_runtime()?;
        // After the owner has stopped locally and signed out there is no
        // authority to replay the remote Stop. Keep its exact journal for
        // authenticated reconciliation without resetting transport each tick.
        if stored.pending_compensation_stop.is_some()
            && self.state.lock().await.phase == Phase::SignedOut
            && matches!(
                self.await_with_start_cancellation(Some(epoch), self.auth.state())
                    .await??,
                RuntimeAuthState::LoggedOut | RuntimeAuthState::LogoutPending
            )
        {
            return Ok(None);
        }
        #[cfg(not(target_os = "android"))]
        if stored.pending_compensation_stop.is_none()
            && stored
                .pending_start
                .as_ref()
                .is_none_or(|pending| pending.cancel_operation_id.is_none())
            && stored.pending_stalled_stop.is_none()
            && stored
                .desktop_redundancy
                .as_ref()
                .is_none_or(|pair| pair.stop.is_none())
        {
            // The caller's observation may predate a successful local repair.
            // Recheck under the same writer that serializes repair and Stop.
            let state = self.state.lock().await;
            if state.phase != Phase::Stopping
                || self
                    .has_stalled_local_restart(state.connection.as_ref())
                    .await
            {
                return Ok(None);
            }
        }
        if stored.pending_compensation_stop.is_none() {
            if let Some(mut pending) = stored.pending_start.filter(|pending| {
                (cfg!(not(target_os = "android")) || pending.recovery_contract_version == Some(2))
                    && pending.cancel_operation_id.is_some()
            }) {
                return self.resume_cancelled_start(&mut pending, epoch).await;
            }
        }
        #[cfg(not(target_os = "android"))]
        if stored.pending_compensation_stop.is_none() {
            if let Some(pending) = stored.pending_stalled_stop {
                #[cfg(target_os = "macos")]
                let admission = MacosStartWake::new(wake_stamp, inferred_stop_allowed);
                #[cfg(not(target_os = "macos"))]
                let admission = inferred_stop_allowed;
                let _split = self.split_tunnel_gate.lock().await;
                let writer = self.connection_gate.lock().await;
                return self
                    .finish_pending_stalled_stop(&pending, &writer, (epoch, &admission))
                    .await;
            }
        }
        self.complete_pending_stop_locked(
            epoch,
            wake_stamp,
            Some(Arc::new(inferred_stop_allowed)),
            false,
        )
        .await
        .map(Some)
    }

    async fn complete_pending_stop_locked(
        &self,
        cancel_epoch: StartCancellationEpoch,
        _wake_stamp: Option<i64>,
        inference: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        cancel_unconfirmed_redundant_start: bool,
    ) -> Result<Connection, CoreError> {
        let allowed = || inference.as_ref().is_none_or(|allowed| allowed());
        #[cfg(target_os = "macos")]
        let wake = inference.as_ref().map(|allowed| MacosStartWake {
            stamp: _wake_stamp,
            allowed: allowed.clone(),
            handshake_wake: None,
        });
        #[cfg(target_os = "macos")]
        let admission: &dyn StartAdmission = wake
            .as_ref()
            .map_or(&allowed as &dyn StartAdmission, |wake| wake);
        #[cfg(not(target_os = "macos"))]
        let admission: &dyn StartAdmission = &allowed;
        let inferred_release_allowed =
            || inference.is_some() && self.stop_scope_is_current((cancel_epoch, admission));
        // Android's service owns its whole-session Stop (including cleanup).
        // A Stopping projection in Rust is not a second cleanup intent.
        self.require_core_stop_ownership(inference.is_some().then_some(cancel_epoch))
            .await?;
        #[cfg(not(target_os = "android"))]
        if let Some(_observed) = self.load_runtime().ok().filter(|stored| {
            stored.desktop_redundancy.is_some() && stored.pending_compensation_stop.is_none()
        }) {
            #[cfg(target_os = "macos")]
            let inferred_pair = inference.as_ref().filter(|_| {
                _observed
                    .desktop_redundancy
                    .as_ref()
                    .is_some_and(|pair| pair.stop.is_none())
            });
            #[cfg(target_os = "macos")]
            if inferred_pair.is_some_and(|allowed| !allowed()) {
                return Err(CoreError::RecoveryDeferred);
            }
            let _split = self.split_tunnel_gate.lock().await;
            let _connection = self.connection_gate.lock().await;
            let stored = self.load_runtime()?;
            #[cfg(target_os = "macos")]
            if let Some(allowed) = inferred_pair {
                if self.state.lock().await.phase != Phase::Stopping
                    || !allowed()
                    || stored.auth_scope != _observed.auth_scope
                    || stored.desktop_redundancy != _observed.desktop_redundancy
                    || stored.pending_compensation_stop.is_some()
                {
                    return Err(CoreError::RecoveryDeferred);
                }
                self.stop_inferred_desktop_pair(stored, cancel_epoch, _wake_stamp, allowed.clone())
                    .await?;
            } else {
                self.stop_desktop_locally(stored).await?;
            }
            #[cfg(not(target_os = "macos"))]
            self.stop_desktop_locally(stored).await?;
        }
        if let Some(pending) = self
            .store
            .load()
            .ok()
            .flatten()
            .and_then(|stored| stored.pending_compensation_stop)
        {
            return self
                .resume_pending_compensation_stop(
                    pending,
                    &inferred_release_allowed,
                    cancel_epoch,
                    if inference.is_some() {
                        StopReplay::Worker
                    } else {
                        StopReplay::Explicit
                    },
                )
                .await;
        }
        #[cfg(not(target_os = "android"))]
        if let Some(mut pending) = self
            .load_runtime()
            .ok()
            .and_then(|state| state.pending_start)
        {
            if pending_start_before_native_dispatch(&pending)
                && pending.cancel_operation_id.is_none()
            {
                return Err(unresolved_start_operation_error());
            }
            if pending.cancel_operation_id.is_some()
                || self.state.lock().await.phase == Phase::Ready
            {
                {
                    let _split = self.split_tunnel_gate.lock().await;
                    let _writer = self.connection_gate.lock().await;
                    self.mark_deferred_start_for_stop(&mut pending, cancel_epoch)
                        .await?;
                }
                let mut refreshed = false;
                if let Some(connection) = self
                    .cancel_pending_start(&mut pending, Some(cancel_epoch), &mut refreshed, None)
                    .await?
                {
                    return Ok(connection);
                }
                return self
                    .state
                    .lock()
                    .await
                    .connection
                    .clone()
                    .ok_or(CoreError::SavedConnectionUnavailable);
            }
        }
        if self.pending_start_active.load(Ordering::SeqCst) {
            let pending_start = self
                .store
                .load()
                .ok()
                .flatten()
                .and_then(|stored| stored.pending_start);
            if let Some(mut pending) =
                pending_start.filter(|pending| pending.recovery_contract_version == Some(2))
            {
                // An explicit Android Stop owns the pending Start even when
                // the panel's reply was lost before Android got a lease.
                if pending.cancel_operation_id.is_some() || cancel_unconfirmed_redundant_start {
                    let mut auth_refresh_used = false;
                    let cancelled = self
                        .cancel_pending_start(
                            &mut pending,
                            Some(cancel_epoch),
                            &mut auth_refresh_used,
                            None,
                        )
                        .await?;
                    let mut state = self.state.lock().await;
                    self.ensure_start_not_cancelled(cancel_epoch)?;
                    state.connection = None;
                    return cancelled.ok_or(CoreError::SavedConnectionUnavailable);
                }
                return Err(unresolved_start_operation_error());
            }
            let current = self.state.lock().await.connection.clone();
            if let Some(current) = current {
                let accept_warm = stored_connection_accepts_warm(&current);
                let pending = self.pending_projected_stop_identity(&current, accept_warm, false)?;
                return self
                    .resume_pending_compensation_stop(
                        pending,
                        &inferred_release_allowed,
                        cancel_epoch,
                        StopReplay::Explicit,
                    )
                    .await;
            }
        }
        if self.state.lock().await.connection.is_none() {
            if let Some(connection) = self
                .cancel_unknown_pending_start(inference.is_some().then_some(cancel_epoch))
                .await?
            {
                return Ok(connection);
            }
        }
        #[cfg(not(target_os = "android"))]
        if let Some(pending) = self
            .store
            .load()
            .ok()
            .flatten()
            .and_then(|stored| stored.pending_stalled_stop)
        {
            let _split = self.split_tunnel_gate.lock().await;
            let writer = self.connection_gate.lock().await;
            return self
                .finish_pending_stalled_stop(&pending, &writer, (cancel_epoch, admission))
                .await?
                .ok_or(CoreError::SavedConnectionUnavailable);
        }
        let identity = if inference.is_some() {
            StopIdentity::Passive
        } else {
            StopIdentity::Direct
        };
        self.stop_internal(None, true, identity, true, (cancel_epoch, admission))
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn reconcile_pending_operation_for_retry(&self) -> Result<(), CoreError> {
        self.reconcile_pending_operation_for_retry_guarded(&|| true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn reconcile_pending_operation_for_retry_guarded(
        &self,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), CoreError> {
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let stored = self.load_runtime()?;
        if let Some(pending) = stored.pending_compensation_stop.clone() {
            return self
                .resume_pending_compensation_stop(
                    pending,
                    allowed,
                    self.start_cancellation_epoch(),
                    StopReplay::StartReconciliation,
                )
                .await
                .map(|_| ());
        }
        if let Some(pending) = stored.pending_stalled_stop.as_ref() {
            let _split = self.split_tunnel_gate.lock().await;
            let _writer = self.connection_gate.lock().await;
            return self
                .reconcile_pending_stalled_stop_for_retry(
                    &stored,
                    pending,
                    allowed,
                    self.start_cancellation_epoch(),
                )
                .await;
        }
        let Some(mut pending) = stored.pending_start else {
            return Ok(());
        };
        let epoch = self.start_cancellation_epoch();
        if pending.cancel_operation_id.is_some() {
            return self
                .resume_cancelled_start(&mut pending, epoch)
                .await
                .map(|_| ());
        }
        self.reconcile_start_for_retry(pending, epoch, allowed, false)
            .await
    }

    #[cfg(not(target_os = "android"))]
    async fn reconcile_start_for_retry(
        &self,
        mut pending: StoredPendingStart,
        epoch: StartCancellationEpoch,
        allowed: &(dyn Fn() -> bool + Sync),
        refreshing_probes: bool,
    ) -> Result<(), CoreError> {
        let (contract_version, request_fingerprint) = match (
            pending.recovery_contract_version,
            pending.request_fingerprint.clone(),
        ) {
            (Some(contract_version), Some(request_fingerprint))
                if !request_fingerprint.is_empty() =>
            {
                (contract_version, request_fingerprint)
            }
            (None, None) => return Ok(()),
            _ => return Err(CoreError::Storage),
        };
        let mut auth_refresh_used = false;
        let (access_token, reconciliation) = self
            .reconcile_operation(
                if refreshing_probes {
                    ReconcileScope::PendingStart(&pending, epoch)
                } else {
                    ReconcileScope::Unscoped
                },
                OperationReconcileRequest {
                    operation_id: pending.operation_id.clone(),
                    kind: match contract_version {
                        1 => OperationKind::Start,
                        2 => OperationKind::RedundantStart,
                        _ => return Err(CoreError::Storage),
                    },
                    contract_version,
                    request_fingerprint,
                    cancel_if_absent: false,
                },
                &mut auth_refresh_used,
                allowed,
            )
            .await?;
        if contract_version == 2
            && ((!reconciliation.cancel_requested
                && legacy_start_projects_only_lease(&reconciliation))
                || legacy_cancelled_start_has_reused_lease(&reconciliation))
        {
            // The old panel may have reported only the original primary.
            // Preserve the journal for the exact Start replay, which can
            // still succeed if a member of that session remains active.
            return Ok(());
        }
        let client_session = contract_version == 2
            && pending.reserve_enabled.is_some()
            // Older journals lack this marker. Only a definitive rejection
            // before issuance permits their measured retry without a lease.
            && (pending.native_start_attempted == Some(false)
                || (pending.native_start_attempted.is_none() && pending.refresh_probes_on_retry))
            && pending.issued_lease_id.is_none()
            && !reconciliation.cancel_requested;
        if client_session
            && reconciliation.state == OperationState::Pending
            && !pending.refresh_probes_on_retry
            && reconciliation.lease_id.is_some() == reconciliation.lease_status.is_some()
        {
            // Pending v2 waits for an exact POST after capacity or issuance
            // was deferred. Polling alone cannot finish it. Keep the journal
            // intact, including when the panel has already allocated a member.
            return Ok(());
        }
        if client_session
            && pending.refresh_probes_on_retry
            && matches!(
                reconciliation.state,
                OperationState::Pending | OperationState::NotFound
            )
            && reconciliation.lease_id.is_none()
            && reconciliation.lease_status.is_none()
        {
            // A measured retry already holds the writers and has usable probes.
            // Only a blocked retry needs cancellation to switch selection mode.
            if refreshing_probes {
                return Ok(());
            }
            // A rejected measurement can leave legacy warm cleanup waiting for
            // another client POST. A worker alone cannot advance this Start.
            let guard = self
                .await_with_start_cancellation(Some(epoch), self.starting_killswitch())
                .await??;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            if guard != Some(StartingKillSwitch::Retained) {
                return Ok(()); // Remeasure and replay the same operation.
            }
            // Settle the measured fingerprint before switching selection mode.
            return self
                .resume_cancelled_start(&mut pending, epoch)
                .await
                .map(|_| ());
        }
        match reconciliation.state {
            OperationState::Pending | OperationState::Applying | OperationState::Compensating => {
                Err(unresolved_start_operation_retry_error(
                    reconciliation.retry_count,
                ))
            }
            OperationState::NotFound => {
                if reconciliation.lease_id.is_some() || reconciliation.lease_status.is_some() {
                    return Err(invalid_operation_reconcile_response());
                }
                Ok(())
            }
            OperationState::Applied => {
                let lease_id = reconciliation
                    .lease_id
                    .as_deref()
                    .ok_or_else(invalid_operation_reconcile_response)?;
                let lease_status = reconciliation
                    .lease_status
                    .ok_or_else(invalid_operation_reconcile_response)?;
                if terminal_lease_status(lease_status) {
                    if contract_version == 2 {
                        self.pending_cancel_operation_id(&mut pending, Some(lease_id))?;
                    }
                    return self.resolve_pending_start(
                        &pending.operation_id,
                        PendingStartResolution::cancelled(&reconciliation),
                    );
                }
                if reconciliation.cancel_requested {
                    self.stop_unknown_pending_lease(
                        &access_token,
                        &mut pending,
                        lease_id,
                        None,
                        &mut auth_refresh_used,
                    )
                    .await?;
                }
                Ok(())
            }
            OperationState::Terminal | OperationState::Cancelled => {
                if !reconcile_confirms_terminal_or_absent(
                    reconciliation.lease_id.as_deref(),
                    reconciliation.lease_status,
                    contract_version == 2,
                ) {
                    return Err(invalid_operation_reconcile_response());
                }
                if contract_version == 2 {
                    // Persist cancellation for replay until cache eviction
                    // and removal of the Start journal can commit together.
                    self.pending_cancel_operation_id(
                        &mut pending,
                        reconciliation.lease_id.as_deref(),
                    )?;
                }
                self.resolve_pending_start(
                    &pending.operation_id,
                    PendingStartResolution::cancelled(&reconciliation),
                )
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    async fn reconcile_pending_stalled_stop_for_retry(
        &self,
        stored: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingStalledStop,
        allowed: &(dyn Fn() -> bool + Sync),
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        self.ensure_start_not_cancelled(epoch)?;
        let current = self.load_runtime()?;
        if current.auth_scope != stored.auth_scope
            || current.pending_stalled_stop.as_ref() != Some(pending)
            || current.desktop_redundancy.is_some()
            || pending.contract_version != 1
            || pending.request_fingerprint
                != connection_intent::stalled_stop_request_fingerprint_v1(&pending.lease_id)
        {
            return Err(CoreError::Storage);
        }
        let request = OperationReconcileRequest {
            operation_id: pending.operation_id.clone(),
            kind: OperationKind::StalledStop,
            contract_version: pending.contract_version,
            request_fingerprint: pending.request_fingerprint.clone(),
            cancel_if_absent: false,
        };
        let mut auth_refresh_used = false;
        let (access, mut reconciliation) = self
            .reconcile_operation(
                ReconcileScope::Stop(epoch),
                request.clone(),
                &mut auth_refresh_used,
                allowed,
            )
            .await?;
        self.ensure_start_not_cancelled(epoch)?;
        if reconciliation.state == OperationState::NotFound {
            if reconciliation.cancel_requested
                || reconciliation.lease_id.is_some()
                || reconciliation.lease_status.is_some()
            {
                return Err(invalid_operation_reconcile_response());
            }
            if let Some(owner) = self.state.lock().await.connection.as_ref() {
                return if owner.lease_id == pending.lease_id && owner.session_id.is_none() {
                    Ok(()) // The regular replacement will replay this exact Stop.
                } else {
                    Err(stalled_stop_not_recyclable_error())
                };
            }
            match self
                .replay_absent_stalled_stop(
                    stored,
                    pending,
                    epoch,
                    allowed,
                    access,
                    &mut auth_refresh_used,
                )
                .await
            {
                Ok(status) => {
                    return self
                        .apply_reconciled_stalled_stop_terminal(stored, pending, status, epoch)
                        .await
                }
                Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
                    if code == "connection_stall_not_recyclable" =>
                {
                    // The panel journals this rejection together with the actual
                    // lease status. Only a terminal lease permits a new Start.
                    drop(
                        self.stalled_stop_cleanup_state(stored, pending, epoch)
                            .await?,
                    );
                    (_, reconciliation) = self
                        .reconcile_operation(
                            ReconcileScope::Stop(epoch),
                            request,
                            &mut auth_refresh_used,
                            allowed,
                        )
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
        if reconciliation
            .lease_id
            .as_deref()
            .is_some_and(|lease_id| lease_id != pending.lease_id)
            || (reconciliation.lease_id.is_none() && reconciliation.lease_status.is_some())
        {
            return Err(invalid_operation_reconcile_response());
        }
        match reconciliation.state {
            OperationState::Pending | OperationState::Applying | OperationState::Compensating => {
                Err(unresolved_start_operation_retry_error(
                    reconciliation.retry_count,
                ))
            }
            OperationState::NotFound => Err(stalled_stop_not_recyclable_error()),
            OperationState::Applied | OperationState::Terminal | OperationState::Cancelled => {
                if let Some(lease_status) = reconciliation
                    .lease_status
                    .filter(|status| terminal_lease_status(*status))
                {
                    self.apply_reconciled_stalled_stop_terminal(
                        stored,
                        pending,
                        lease_status,
                        epoch,
                    )
                    .await?;
                    return Ok(());
                }
                Err(stalled_stop_not_recyclable_error())
            }
        }
    }

    // Match the exact failed Start cleanup under the connection writer.
    fn restores_failed_start_guard(&self, id: &str, lease: &str) -> Result<bool, CoreError> {
        Ok(self
            .load_runtime()?
            .pending_compensation_stop
            .is_some_and(|stop| {
                stop.restore_killswitch_off
                    && !stop.inferred_release
                    && stop.operation_id == id
                    && stop.lease_id == lease
            }))
    }

    async fn resume_pending_compensation_stop(
        &self,
        pending: StoredPendingCompensationStop,
        inferred_allowed: &(dyn Fn() -> bool + Sync),
        cancel_epoch: StartCancellationEpoch,
        replay: StopReplay,
    ) -> Result<Connection, CoreError> {
        let inferred = pending.inferred_release;
        let allowed = || !inferred || inferred_allowed();
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        self.require_core_stop_ownership(Some(cancel_epoch)).await?;
        let current = self.state.lock().await.connection.clone();
        let session_id = pending_compensation_redundant_session(&pending)?;
        #[cfg(not(target_os = "android"))]
        if let (Some(session_id), Some(successor)) = (session_id, current.as_ref()) {
            if self.is_newer_panel_connection(&pending, successor).await? {
                return self
                    .replay_pending_stop_for_previous_session(
                        &pending,
                        session_id,
                        successor,
                        &allowed,
                        cancel_epoch,
                    )
                    .await;
            }
        }
        if current.as_ref().is_some_and(|current| {
            let same_session = session_id.is_some() && current.session_id.as_deref() == session_id;
            #[cfg(not(target_os = "android"))]
            let same_session = same_session
                || (current.session_id.is_none()
                    && self.load_runtime().is_ok_and(|stored| {
                        stored.desktop_redundancy.as_ref().is_some_and(|pair| {
                            Some(pair.session.session_id.as_str()) == session_id
                                && projected_member_of_pair(pair, &current.lease_id)
                        })
                    }));
            (current.lease_id != pending.lease_id || current.session_id.is_some()) && !same_session
        }) {
            // Bootstrap may fall back to an older inactive lease after the
            // failed session finishes. Replay the exact v2 journal only with
            // a confirmed local stop; never infer authority over a live owner.
            let inactive_projection = session_id.is_some()
                && current.as_ref().is_some_and(|current| {
                    current.session_id.is_none()
                        && (terminal_lease_status(current.status)
                            || current.status == LeaseStatus::Warm)
                })
                && matches!(
                    self.await_with_start_cancellation(Some(cancel_epoch), self.tunnel.status())
                        .await?,
                    Ok(TunnelStatus::Stopped)
                );
            if !inactive_projection {
                return Err(CoreError::Storage);
            }
        }
        let pending = self.migrate_legacy_pending_compensation_stop(pending, current.as_ref())?;
        if pending.inferred_release
            || pending_compensation_redundant_session(&pending)?.is_some()
            || current.is_none()
        {
            return self
                .replay_pending_compensation_stop_without_connection(
                    pending,
                    &allowed,
                    cancel_epoch,
                    replay,
                )
                .await;
        }
        let stopped = self
            .stop_internal(
                pending.failure_code.as_deref(),
                true,
                StopIdentity::Journaled(&pending.operation_id),
                pending.accept_warm,
                (cancel_epoch, &|| true),
            )
            .await?;
        require_compensation_stop_finished(
            pending.failure_code.as_deref(),
            pending.accept_warm,
            stopped.status,
        )?;
        if pending.failure_code.as_deref() == Some("tunnel_handshake_timeout") {
            self.reconcile_pending_handshake_timeout_storage(&stopped)?;
        }
        self.clear_pending_compensation_stop(&pending.operation_id, &pending.lease_id)?;
        Ok(stopped)
    }

    #[cfg(not(target_os = "android"))]
    async fn is_newer_panel_connection(
        &self,
        pending: &StoredPendingCompensationStop,
        connection: &Connection,
    ) -> Result<bool, CoreError> {
        let Some(session_id) = pending_compensation_redundant_session(pending)? else {
            return Ok(false);
        };
        let stored = self.load_runtime()?;
        let pair = stored.desktop_redundancy.as_ref();
        let live = matches!(
            connection.status,
            LeaseStatus::Allocating | LeaseStatus::Issued | LeaseStatus::Connected
        );
        let newer = match connection.session_id.as_deref() {
            Some(projected) => projected != session_id && (live || pair.is_some()),
            // A different lease outside the protected pair cannot be its
            // projection, even when Bootstrap preceded the cleanup journal.
            None if pair
                .is_some_and(|pair| !projected_member_of_pair(pair, &connection.lease_id)) =>
            {
                true
            }
            None => {
                live && self
                    .unscoped_bootstrap_stop_projection
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|(operation_id, projected)| {
                        operation_id == &pending.operation_id && projected == connection
                    })
            }
        };
        if newer {
            if stored.pending_compensation_stop.as_ref() != Some(pending)
                || stored.desktop_redundancy.as_ref().is_some_and(|pair| {
                    pair.session.session_id != session_id
                        || pair.stop.as_ref().map_or_else(
                            || pair.connection.lease_id != pending.lease_id,
                            |stop| {
                                stop.operation_id != pending.operation_id
                                    || stop.active_lease_id != pending.lease_id
                            },
                        )
                })
            {
                return Err(CoreError::Storage);
            }
            if let Some(pair) = stored.desktop_redundancy.as_ref().filter(|pair| {
                connection.session_id.is_none()
                    && projected_member_of_pair(pair, &connection.lease_id)
            }) {
                use nelomai_client_tunnel::redundancy::session::SessionPhase;

                let scope = desktop_redundancy::scope(pair, stored.slot)?;
                let stop_waits_for_role = pair
                    .stop
                    .as_ref()
                    .is_some_and(|stop| stop.retain_active_peer && !stop.role_confirmed);
                // The helper can still expose an old terminal snapshot after
                // the panel reused a lease. Require live ownership, unfinished
                // native cleanup, or a retaining Stop still waiting for role
                // confirmation before treating the projection as the old pair.
                if self
                    .tunnel
                    .desktop_redundancy_command(
                        nelomai_client_tunnel::redundancy::protocol::Command::Status {
                            scope: scope.clone(),
                        },
                    )
                    .await
                    .is_ok_and(|snapshot| {
                        snapshot.session.scope == scope
                            && (snapshot.session.phase != SessionPhase::Stopped
                                || snapshot.cleanup_pending
                                || stop_waits_for_role)
                    })
                {
                    return Ok(false);
                }
            }
        }
        Ok(newer)
    }

    #[cfg(not(target_os = "android"))]
    async fn close_previous_session_locally(
        &self,
        stored: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingCompensationStop,
        replay_epoch: Option<StartCancellationEpoch>,
    ) -> Result<(), CoreError> {
        if let Some(pair) = stored
            .desktop_redundancy
            .as_ref()
            .filter(|_| !pending.inferred_release)
        {
            let scope = desktop_redundancy::scope(pair, stored.slot)?;
            // Bootstrap replaced only the panel projection. The old native
            // pair can still own traffic, including after an interrupted Stop.
            self.close_desktop_pair_if_needed(scope).await?;
        }
        if self
            .await_with_start_cancellation(replay_epoch, self.tunnel.status())
            .await??
            != TunnelStatus::Stopped
        {
            return Err(CoreError::RecoveryDeferred);
        }
        self.require_core_stop_ownership(replay_epoch).await
    }

    #[cfg(not(target_os = "android"))]
    async fn replay_pending_stop_for_previous_session(
        &self,
        pending: &StoredPendingCompensationStop,
        original_session: &str,
        successor: &Connection,
        allowed: &(dyn Fn() -> bool + Sync),
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        let _split = self.split_tunnel_gate.lock().await;
        let _writer = self.connection_gate.lock().await;
        let before = self.load_runtime()?;
        if before.pending_compensation_stop.as_ref() != Some(pending)
            || before
                .desktop_redundancy
                .as_ref()
                .is_some_and(|pair| pair.session.session_id != original_session)
        {
            return Err(CoreError::Storage);
        }
        self.close_previous_session_locally(&before, pending, Some(cancel_epoch))
            .await?;
        // A successor in Bootstrap can be panel-only. The previous scoped
        // close above must prove both local inactivity and absence of an owner.
        // Never send an unscoped Stop against the successor.
        if pending.restore_killswitch_off && !pending.inferred_release {
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !self.restores_failed_start_guard(&pending.operation_id, &pending.lease_id)? {
                return Err(CoreError::Storage);
            }
            #[cfg(windows)]
            self.tunnel.release_stopped_killswitch().await?;
            #[cfg(not(windows))]
            release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref())).await?;
        }
        let access = self.access_snapshot().await?;
        if !allowed() || self.state.lock().await.connection.as_ref() != Some(successor) {
            return Err(CoreError::RecoveryDeferred);
        }
        let current = self.load_runtime()?;
        if current.auth_scope != before.auth_scope
            || current.pending_compensation_stop.as_ref() != Some(pending)
            || current.desktop_redundancy != before.desktop_redundancy
            || current.pending_start != before.pending_start
        {
            return Err(CoreError::Storage);
        }
        if !pending.inferred_release {
            self.desktop_stop_retention(&access, pending, Some(cancel_epoch))
                .await?;
        }
        let before = self.load_runtime()?;
        // The panel can project a successor under the old lease ID. Confirm
        // the exact blocking operation separately if it has no Stop receipt.
        let reused_lease = successor.lease_id == pending.lease_id;
        let response = self
            .retry_compensation_stop(
                &access,
                pending,
                false,
                reused_lease,
                allowed,
                Some(cancel_epoch),
            )
            .await?;
        if response.stop_acceptance.is_none() && !reused_lease {
            require_compensation_stop_finished(
                session_stop_failure_code(pending),
                pending.accept_warm,
                response.connection.status,
            )?;
        }
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let recorded = self.record_accepted_stop(&before, pending, &response)?;
        let mut state = self.state.lock().await;
        if state.connection.as_ref() == Some(successor)
            && matches!(state.phase, Phase::Connected | Phase::Stopping)
        {
            state.phase = Phase::Ready;
        }
        let mut stopped = response.connection;
        // The caller must not report cleanup of the successor singleton just
        // because the panel's shared lease view no longer has a session_id.
        stopped.session_id = Some(original_session.to_owned());
        recorded.then_some(stopped).ok_or(CoreError::Storage)
    }

    /// Close only the protected original scope. A restarted cleanup-only helper
    /// may have forgotten it, but neither an unknown status nor a newer pair is
    /// authority to abandon cleanup or send an unscoped/fresh-scope Stop.
    #[cfg(not(target_os = "android"))]
    async fn close_desktop_pair_if_needed(
        &self,
        scope: nelomai_client_tunnel::redundancy::SessionScope,
    ) -> Result<(), CoreError> {
        use nelomai_client_tunnel::redundancy::{protocol::Command, session::SessionPhase};

        // A journaled intent alone does not prove that native close finished.
        // The helper also keeps cleanup pending after a lost terminal save.
        if self
            .tunnel
            .desktop_redundancy_command(Command::Status {
                scope: scope.clone(),
            })
            .await
            .is_ok_and(|snapshot| {
                snapshot.session.scope == scope
                    && snapshot.session.phase == SessionPhase::Stopped
                    && !snapshot.cleanup_pending
            })
        {
            return Ok(());
        }
        self.close_desktop_pair(scope).await
    }

    #[cfg(not(target_os = "android"))]
    async fn close_desktop_pair(
        &self,
        scope: nelomai_client_tunnel::redundancy::SessionScope,
    ) -> Result<(), CoreError> {
        match self
            .tunnel
            .desktop_redundancy_command(
                nelomai_client_tunnel::redundancy::protocol::Command::Stop {
                    scope: scope.clone(),
                },
            )
            .await
        {
            Ok(stopped) => {
                use nelomai_client_tunnel::redundancy::session::SessionPhase;
                if stopped.session.scope != scope {
                    return Err(CoreError::Tunnel("redundancy_scope_mismatch".into()));
                }
                match (stopped.session.phase, stopped.cleanup_pending) {
                    (SessionPhase::Stopped, false) => Ok(()),
                    (SessionPhase::Stopping | SessionPhase::Stopped, true) => {
                        Err(CoreError::Tunnel("redundancy_stop_pending".into()))
                    }
                    _ => Err(CoreError::Tunnel("invalid_redundant_stop_snapshot".into())),
                }
            }
            Err(error) => {
                if self.tunnel.desktop_redundancy_absent().await? {
                    Ok(())
                } else {
                    Err(error.into())
                }
            }
        }
    }

    async fn replay_pending_compensation_stop_without_connection(
        &self,
        pending: StoredPendingCompensationStop,
        allowed: &(dyn Fn() -> bool + Sync),
        cancel_epoch: StartCancellationEpoch,
        replay: StopReplay,
    ) -> Result<Connection, CoreError> {
        let _split_guard = self.split_tunnel_gate.lock().await;
        let _guard = self.connection_gate.lock().await;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if pending.inferred_release {
            // The stale release was inferred with the local tunnel down. Its panel
            // identity cannot authorize stopping an owner that appeared meanwhile.
            let stored = self.load_runtime()?;
            if stored.pending_compensation_stop.as_ref() != Some(&pending)
                || (stored.desktop_redundancy.is_some()
                    && !inferred_pair_stop_matches(&stored, &pending))
            {
                return Err(CoreError::Storage);
            }
            let absent = if stored.desktop_redundancy.is_some() {
                self.tunnel.desktop_redundancy_absent().await?
            } else {
                matches!(
                    self.await_with_start_cancellation(Some(cancel_epoch), self.tunnel.status())
                        .await??,
                    TunnelStatus::Stopped | TunnelStatus::Failed
                )
            };
            if !allowed() || !absent {
                return Err(CoreError::RecoveryDeferred);
            }
        }
        // Stop cleanup must respect an unbound Bootstrap even after restart.
        // Foreground Start reconciliation still needs its terminal lease.
        let unbound = {
            let mut state = self.stop_state(Some(cancel_epoch)).await?;
            let unbound = cfg!(not(target_os = "android"))
                && replay != StopReplay::StartReconciliation
                && state.phase == Phase::NeedsPeerBinding
                && state.connection.is_none();
            if !unbound {
                state.phase = Phase::Stopping;
            }
            unbound
        };
        #[cfg(not(target_os = "android"))]
        // Detection must not prevent legacy local cleanup on unreadable storage.
        // stop_if_unowned below still fences a live native pair.
        let desktop_pair = self
            .load_runtime()
            .ok()
            .and_then(|stored| stored.desktop_redundancy);
        #[cfg(not(target_os = "android"))]
        let desktop_stop = desktop_pair.is_some();
        #[cfg(target_os = "android")]
        let desktop_stop = false;
        #[cfg(not(target_os = "android"))]
        if let Some(pair) = desktop_pair.as_ref().filter(|_| !pending.inferred_release) {
            if pending.redundant_session_id.as_deref() != Some(pair.session.session_id.as_str()) {
                return Err(CoreError::Storage);
            }
            let scope = desktop_redundancy::scope(pair, self.load_runtime()?.slot)?;
            // The worker follows a local Stop. An explicit Stop or Start
            // reconciliation must still obtain its own native close receipt.
            if cfg!(target_os = "macos") && replay == StopReplay::Worker {
                self.close_desktop_pair_if_needed(scope).await?;
            } else {
                self.close_desktop_pair(scope).await?;
            }
        }
        let restore_off = pending.restore_killswitch_off && !pending.inferred_release;
        if restore_off
            && !self.restores_failed_start_guard(&pending.operation_id, &pending.lease_id)?
        {
            return Err(CoreError::Storage);
        }
        if !pending.inferred_release
            && !desktop_stop
            && (restore_off
                || !matches!(
                    self.await_with_start_cancellation(Some(cancel_epoch), self.tunnel.status())
                        .await?,
                    Ok(TunnelStatus::Stopped)
                ))
        {
            self.tunnel.stop_if_unowned().await?;
        }
        if restore_off {
            release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref())).await?;
        }
        match self.api.reset_transport() {
            Ok(()) => self.logger.record(CoreLogEvent {
                kind: "connection.transport_reset",
                operation_id: None,
                request_id: None,
                code: None,
            }),
            Err(error) => self.logger.record(CoreLogEvent {
                kind: "connection.transport_reset_failed",
                operation_id: None,
                request_id: None,
                code: Some(error.to_string()),
            }),
        }
        self.physical_network_change.lock().await.reset();
        self.clear_applied_physical_network_fingerprint();
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;

        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let access_token = self.access_snapshot().await?;
        #[cfg(not(target_os = "android"))]
        if desktop_stop && !pending.inferred_release {
            self.desktop_stop_retention(&access_token, &pending, Some(cancel_epoch))
                .await?;
        }
        let stored = self.load_runtime()?;
        if stored.pending_compensation_stop.as_ref() != Some(&pending) {
            return Err(CoreError::Storage);
        }
        #[cfg(not(target_os = "android"))]
        if desktop_stop && pending.inferred_release {
            if !inferred_pair_stop_matches(&stored, &pending) {
                return Err(CoreError::Storage);
            }
            if !self.tunnel.desktop_redundancy_absent().await? || !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
        }
        let response = match self
            .retry_compensation_stop(
                &access_token,
                &pending,
                !unbound,
                false,
                allowed,
                Some(cancel_epoch),
            )
            .await
        {
            Ok(response) => response,
            Err(CoreError::StartCancelled) => return Err(CoreError::StartCancelled),
            Err(error) => {
                // A transient panel outage does not undo the confirmed local stop.
                let desktop_cleanup_pending = (desktop_stop || pending.background_cleanup)
                    && self.load_runtime().is_ok_and(|current| {
                        current.auth_scope == stored.auth_scope
                            && current.pending_compensation_stop.as_ref() == Some(&pending)
                    });
                let phase = self.stop_state(Some(cancel_epoch)).await?.phase;
                if !unbound && (phase == Phase::ServerUnavailable || desktop_cleanup_pending) {
                    self.set_start_phase(Phase::Stopping, cancel_epoch).await?;
                }
                let panel_pending = matches!(
                    &error,
                    CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable)
                ) || compensation_stop_is_pending(&error);
                self.logger.record(CoreLogEvent {
                    kind: if desktop_cleanup_pending && panel_pending {
                        "connection.stop_cleanup_pending"
                    } else {
                        "connection.stop_failed"
                    },
                    operation_id: Some(pending.operation_id.clone()),
                    request_id: None,
                    code: Some(error.to_string()),
                });
                return Err(error);
            }
        };
        if response.stop_acceptance.is_some() {
            let recorded = self.record_accepted_stop(&stored, &pending, &response)?;
            let mut state = self.stop_state(Some(cancel_epoch)).await?;
            if !unbound {
                *state = CoreState {
                    phase: Phase::Ready,
                    connection: None,
                };
            }
            return recorded
                .then_some(response.connection)
                .ok_or(CoreError::Storage);
        }
        require_compensation_stop_finished(
            session_stop_failure_code(&pending),
            pending.accept_warm,
            response.connection.status,
        )?;
        if pending.failure_code.as_deref() == Some("tunnel_handshake_timeout") {
            self.reconcile_pending_handshake_timeout_storage(&response.connection)?;
        } else if let Some(pending_start) = stored.pending_start {
            self.clear_pending_start(&pending_start.operation_id)?;
        }
        self.clear_pending_compensation_stop(&pending.operation_id, &pending.lease_id)?;
        {
            let mut state = self.stop_state(Some(cancel_epoch)).await?;
            #[cfg(not(target_os = "android"))]
            self.connection_owner.lock().await.replace(None);
            if !unbound {
                *state = CoreState {
                    phase: Phase::Ready,
                    connection: Some(response.connection.clone()),
                };
            }
        }
        self.logger.record(CoreLogEvent {
            kind: "connection.stopped",
            operation_id: Some(pending.operation_id.clone()),
            request_id: Some(response.request_id),
            code: None,
        });
        Ok(response.connection)
    }

    async fn reconcile_operation(
        &self,
        scope: ReconcileScope<'_>,
        request: OperationReconcileRequest,
        auth_refresh_used: &mut bool,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<(AccessSnapshot, OperationReconcileResponse), CoreError> {
        // A Stop receipt can outlive the Start journal. Fence both HTTP
        // attempts by its epoch without requiring a matching pending Start.
        let (cleanup_scope, cancel_epoch) = match scope {
            ReconcileScope::Unscoped => (None, None),
            ReconcileScope::PendingStart(start, epoch) => (Some((start, epoch)), Some(epoch)),
            ReconcileScope::Stop(epoch) => (None, Some(epoch)),
        };
        self.ensure_pending_cleanup_scope(cleanup_scope).await?;
        // Owner IPC requests must finish; dropping one can close the complete
        // authenticated channel. Only the subsequent HTTP wait is cancellable.
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let mut access_token = self.access_snapshot().await?;
        self.ensure_pending_cleanup_scope(cleanup_scope).await?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let result = self
            .await_with_start_cancellation(
                cancel_epoch,
                self.api.reconcile_operation(&access_token, &request),
            )
            .await?;
        self.ensure_pending_cleanup_scope(cleanup_scope).await?;
        let reconciliation = match result {
            Ok(response) => response,
            Err(CoreApiError::Unauthorized) => {
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                access_token = self
                    .refresh_cleanup_access(&access_token, cleanup_scope, auth_refresh_used)
                    .await?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                let result = self
                    .await_with_start_cancellation(
                        cancel_epoch,
                        self.api.reconcile_operation(&access_token, &request),
                    )
                    .await?;
                self.ensure_pending_cleanup_scope(cleanup_scope).await?;
                result?
            }
            Err(error) => return Err(error.into()),
        };
        self.ensure_pending_cleanup_scope(cleanup_scope).await?;
        Ok((access_token, reconciliation))
    }

    async fn refresh_cleanup_access(
        &self,
        access_token: &AccessSnapshot,
        scope: Option<(&StoredPendingStart, StartCancellationEpoch)>,
        auth_refresh_used: &mut bool,
    ) -> Result<AccessSnapshot, CoreError> {
        self.ensure_pending_cleanup_scope(scope).await?;
        if *auth_refresh_used {
            return Err(CoreApiError::Unauthorized.into());
        }
        // One allowance across reconciliation, legacy replay and lease Stop.
        // Owner IPC must complete normally even when user Stop arrives.
        *auth_refresh_used = true;
        let refreshed = self.refresh_access_token(access_token).await?;
        self.ensure_pending_cleanup_scope(scope).await?;
        Ok(refreshed)
    }

    async fn ensure_pending_cleanup_scope(
        &self,
        scope: Option<(&StoredPendingStart, StartCancellationEpoch)>,
    ) -> Result<(), CoreError> {
        if let Some((pending, epoch)) = scope {
            if self.pending_cleanup_tunnel_status(pending, epoch).await? != TunnelStatus::Stopped {
                return Err(unresolved_start_operation_error());
            }
        }
        Ok(())
    }

    async fn pending_cleanup_tunnel_status(
        &self,
        pending: &StoredPendingStart,
        epoch: StartCancellationEpoch,
    ) -> Result<TunnelStatus, CoreError> {
        self.ensure_start_not_cancelled(epoch)?;
        let stored = self.load_runtime()?;
        if stored.pending_start.as_ref() != Some(pending) || stored.desktop_redundancy.is_some() {
            return Err(unresolved_start_operation_error());
        }
        // The service can activate a tunnel without changing this journal.
        // Recheck the owner and exact cancellation scope after status IPC.
        let status = self
            .await_with_start_cancellation(Some(epoch), self.tunnel.status())
            .await??;
        let owned = self
            .await_with_start_cancellation(Some(epoch), self.tunnel.owns_redundant_session())
            .await??;
        let connected = self.connected_connection().await.is_some();
        self.ensure_start_not_cancelled(epoch)?;
        let stored = self.load_runtime()?;
        if stored.pending_start.as_ref() != Some(pending)
            || stored.desktop_redundancy.is_some()
            || connected
            || owned
        {
            return Err(unresolved_start_operation_error());
        }
        Ok(status)
    }

    // Callers hold the intent, split tunnel and native connection writers.
    async fn prepare_pending_start_cleanup(
        &self,
        pending: &StoredPendingStart,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        match self.pending_cleanup_tunnel_status(pending, epoch).await? {
            TunnelStatus::Stopped => Ok(()),
            TunnelStatus::Failed => {
                let stored = self.load_runtime()?;
                if stored.pending_compensation_stop.is_some()
                    || stored.pending_stalled_stop.is_some()
                {
                    return Err(unresolved_start_operation_error());
                }
                // The native Stop also checks pair ownership at dispatch.
                self.tunnel.stop_if_unowned().await?;
                self.ensure_pending_cleanup_scope(Some((pending, epoch)))
                    .await
            }
            _ => Err(unresolved_start_operation_error()),
        }
    }

    #[cfg(not(target_os = "android"))]
    async fn replay_absent_stalled_stop(
        &self,
        stored: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingStalledStop,
        epoch: StartCancellationEpoch,
        allowed: &(dyn Fn() -> bool + Sync),
        mut access: AccessSnapshot,
        auth_refresh_used: &mut bool,
    ) -> Result<LeaseStatus, CoreError> {
        let request = ConnectionOperationRequest {
            session_id: None,
            operation_id: pending.operation_id.clone(),
            lease_id: pending.lease_id.clone(),
            failure_code: Some("tunnel_data_plane_stalled".into()),
        };
        loop {
            if self
                .stalled_stop_cleanup_state(stored, pending, epoch)
                .await?
                .connection
                .is_some()
            {
                return Err(stalled_stop_not_recyclable_error());
            }
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            match self
                .await_with_start_cancellation(
                    Some(epoch),
                    self.api.stop_connection(&access, &request),
                )
                .await?
            {
                Ok(response) => {
                    if !singleton_stop_response_matches(&pending.lease_id, &response)
                        || !terminal_lease_status(response.connection.status)
                    {
                        return Err(invalid_operation_reconcile_response());
                    }
                    return Ok(response.connection.status);
                }
                Err(CoreApiError::Unauthorized) if !*auth_refresh_used => {
                    self.ensure_start_not_cancelled(epoch)?;
                    if !allowed() {
                        return Err(CoreError::RecoveryDeferred);
                    }
                    access = self
                        .refresh_cleanup_access(&access, None, auth_refresh_used)
                        .await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    async fn stalled_stop_cleanup_state(
        &self,
        original: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingStalledStop,
        epoch: StartCancellationEpoch,
    ) -> Result<tokio::sync::MutexGuard<'_, CoreState>, CoreError> {
        if self
            .await_with_start_cancellation(Some(epoch), self.tunnel.status())
            .await??
            != TunnelStatus::Stopped
        {
            return Err(stalled_stop_not_recyclable_error());
        }
        self.require_core_stop_ownership(Some(epoch)).await?;
        let state = self.state.lock().await;
        self.ensure_start_not_cancelled(epoch)?;
        let stored = self.load_runtime()?;
        if self.runtime_channel_closed()
            || stored.auth_scope != original.auth_scope
            || stored.pending_stalled_stop.as_ref() != Some(pending)
            || stored.desktop_redundancy.is_some()
            || state.connection.as_ref().is_some_and(|owner| {
                owner.lease_id != pending.lease_id || owner.session_id.is_some()
            })
        {
            return Err(invalid_operation_reconcile_response());
        }
        Ok(state)
    }

    #[cfg(not(target_os = "android"))]
    async fn apply_reconciled_stalled_stop_terminal(
        &self,
        original: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingStalledStop,
        status: LeaseStatus,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        let mut state = self
            .stalled_stop_cleanup_state(original, pending, epoch)
            .await?;
        self.retire_dynamic_stalled_stop(&pending.operation_id, &pending.lease_id)?;
        if let Some(connection) = state.connection.as_mut() {
            connection.status = status;
            if matches!(
                state.phase,
                Phase::Ready | Phase::Connected | Phase::Connecting | Phase::Stopping
            ) {
                state.phase = Phase::Stopping;
            }
        } else if state.phase == Phase::Stopping {
            state.phase = Phase::Ready;
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    fn check_transition_stop_write(&self) -> Result<(), CoreError> {
        // Common already captured the operation inventory. Only its admitted
        // successor may write again once the exact cleanup is confirmed.
        if self
            .runtime_writers
            .transition_stop_pending
            .load(Ordering::Acquire)
        {
            // The desktop caller still has the independent native Stop path.
            return Err(CoreError::Tunnel("runtime_transition_stop_pending".into()));
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    fn record_stop_before_native_start(
        &self,
        stored: &mut nelomai_client_storage::RuntimeStateV1,
        epoch: StartCancellationEpoch,
    ) -> Result<Option<StoredPendingStart>, CoreError> {
        if stored.desktop_redundancy.is_some()
            || stored.pending_compensation_stop.is_some()
            || stored.pending_stalled_stop.is_some()
        {
            return Ok(None);
        }
        let Some(pending) = stored
            .pending_start
            .as_mut()
            .filter(|pending| pending_start_before_native_dispatch(pending))
        else {
            return Ok(None);
        };
        self.ensure_start_not_cancelled(epoch)?;
        if pending.cancel_operation_id.is_some() {
            return Ok(Some(pending.clone()));
        }
        self.check_transition_stop_write()?;
        // Seal the explicit Stop before IPC. This Start never installed a
        // configuration, so recording cancellation needs no native mutation.
        pending.cancel_operation_id = Some(Uuid::new_v4().to_string());
        let pending = pending.clone();
        if self.store.save(stored).is_err()
            && self.store.load().ok().flatten().as_ref() != Some(stored)
        {
            return Err(CoreError::Storage);
        }
        Ok(Some(pending))
    }

    #[cfg(not(target_os = "android"))]
    async fn mark_deferred_start_for_stop(
        &self,
        pending: &mut StoredPendingStart,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        if pending_start_before_native_dispatch(pending) {
            return self.prepare_pending_start_cleanup(pending, epoch).await;
        }
        if matches!(self.tunnel.status().await, Ok(TunnelStatus::Failed)) {
            self.prepare_pending_start_cleanup(pending, epoch).await?;
        } else {
            self.ensure_pending_cleanup_scope(Some((pending, epoch)))
                .await?;
        }
        self.pending_cancel_operation_id(pending, None)?;
        Ok(())
    }

    async fn resume_cancelled_start(
        &self,
        pending: &mut StoredPendingStart,
        epoch: StartCancellationEpoch,
    ) -> Result<Option<Connection>, CoreError> {
        if cfg!(not(target_os = "android")) {
            let _split = self.split_tunnel_gate.lock().await;
            let _writer = self.connection_gate.lock().await;
            self.prepare_pending_start_cleanup(pending, epoch).await?;
        }
        let mut auth_refresh_used = false;
        self.cancel_pending_start(pending, Some(epoch), &mut auth_refresh_used, None)
            .await
    }

    async fn cancel_unknown_pending_start(
        &self,
        replay_epoch: Option<StartCancellationEpoch>,
    ) -> Result<Option<Connection>, CoreError> {
        let stored = self.load_runtime()?;
        let Some(mut pending) = stored.pending_start.clone() else {
            return Ok(None);
        };
        let mut auth_refresh_used = false;
        self.cancel_pending_start(&mut pending, replay_epoch, &mut auth_refresh_used, None)
            .await
    }

    async fn cancel_pending_start(
        &self,
        pending: &mut StoredPendingStart,
        cancel_epoch: Option<StartCancellationEpoch>,
        auth_refresh_used: &mut bool,
        lease_id: Option<&str>,
    ) -> Result<Option<Connection>, CoreError> {
        self.cancel_pending_start_guarded(pending, cancel_epoch, auth_refresh_used, lease_id, None)
            .await
    }

    async fn cancel_pending_start_guarded(
        &self,
        pending: &mut StoredPendingStart,
        cancel_epoch: Option<StartCancellationEpoch>,
        auth_refresh_used: &mut bool,
        lease_id: Option<&str>,
        reserve_change: Option<&dyn StartAdmission>,
    ) -> Result<Option<Connection>, CoreError> {
        let allowed = || reserve_change.is_none_or(|admission| admission.allows_start());
        let stored = self.load_runtime()?;
        if stored.pending_start.as_ref() != Some(pending) {
            return Err(unresolved_start_operation_error());
        }
        if let Some(epoch) = cancel_epoch {
            self.ensure_start_not_cancelled(epoch)?;
        }
        if cfg!(not(target_os = "android")) && lease_id.is_none() {
            // Verify ownership before recording a cancellation with no
            // known lease identity.
            self.ensure_pending_cleanup_scope(cancel_epoch.map(|epoch| (&*pending, epoch)))
                .await?;
        }
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if pending.recovery_contract_version == Some(2) {
            // Persist cancellation and retire any known issued lease before
            // remote dispatch. Other entries stay behind the pending barrier.
            self.pending_cancel_operation_id(pending, lease_id)?;
        }
        let scope = cancel_epoch.map(|epoch| (&*pending, epoch));
        self.ensure_pending_cleanup_scope(scope).await?;
        let projected = {
            let mut state = self.stop_state(cancel_epoch).await?;
            state.phase = Phase::Stopping;
            state
                .connection
                .as_ref()
                .filter(|connection| {
                    cfg!(not(target_os = "android"))
                        && pending.recovery_contract_version == Some(2)
                        && stored.desktop_redundancy.is_none()
                        && pending.native_start_attempted == Some(false)
                        && pending.issued_lease_id.is_none()
                        && connection.status == LeaseStatus::Issued
                        && connection.session_id.is_some()
                        // Bootstrap advertises async Stop on the base member
                        // only. A pair also supports detached Start cancellation.
                        && matches!(
                            (pending.reserve_enabled, connection.async_stop_v1),
                            (Some(false), true) | (Some(true), false)
                        )
                        && connection.layer == pending.layer
                        && connection.tic_connection_mode == pending.tic_connection_mode
                        && connection.route_mode == pending.route_mode
                        && connection.egress_mode == pending.egress_mode
                        && !stored
                            .saved_connection
                            .iter()
                            .chain(&stored.pinned_connection)
                            .any(|saved| {
                                matches!(saved.kind, StoredConnectionKind::SessionOnly(_))
                                    && saved_matches_connection(saved, connection)
                            })
                })
                .cloned()
        };
        let (contract_version, request_fingerprint) = match (
            pending.recovery_contract_version,
            pending.request_fingerprint.clone(),
        ) {
            (None, None) => {
                return self
                    .cancel_unknown_legacy_start(pending, cancel_epoch, auth_refresh_used)
                    .await
            }
            (Some(contract_version), Some(request_fingerprint))
                if !request_fingerprint.is_empty() =>
            {
                (contract_version, request_fingerprint)
            }
            _ => return Err(CoreError::Storage),
        };
        let (access_token, reconciliation) = self
            .reconcile_operation(
                scope.map_or(ReconcileScope::Unscoped, |(start, epoch)| {
                    ReconcileScope::PendingStart(start, epoch)
                }),
                OperationReconcileRequest {
                    operation_id: pending.operation_id.clone(),
                    kind: match contract_version {
                        1 => OperationKind::Start,
                        2 => OperationKind::RedundantStart,
                        _ => return Err(CoreError::Storage),
                    },
                    contract_version,
                    request_fingerprint,
                    cancel_if_absent: true,
                },
                auth_refresh_used,
                &allowed,
            )
            .await?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if self.load_runtime()?.pending_start.as_ref() != Some(pending) {
            return Err(unresolved_start_operation_error());
        }
        // Only the panel can cancel the exact V2 session. A projected member
        // lease is not authority for a singleton Stop during a mode change.
        if reserve_change.is_some() && reconciliation.state == OperationState::Applied {
            return Err(unresolved_start_operation_retry_error(
                reconciliation.retry_count,
            ));
        }
        match reconciliation.state {
            OperationState::Pending | OperationState::Applying | OperationState::Compensating => {
                if !reconciliation.cancel_requested {
                    return Err(invalid_operation_reconcile_response());
                }
                Err(unresolved_start_operation_retry_error(
                    reconciliation.retry_count,
                ))
            }
            OperationState::NotFound => {
                if !reconciliation.cancel_requested
                    || reconciliation.lease_id.is_some()
                    || reconciliation.lease_status.is_some()
                {
                    return Err(invalid_operation_reconcile_response());
                }
                self.finish_cancelled_start(
                    pending,
                    PendingStartResolution::cancelled(&reconciliation),
                )
                .await
            }
            OperationState::Applied => {
                let lease_id = reconciliation
                    .lease_id
                    .as_deref()
                    .ok_or_else(invalid_operation_reconcile_response)?;
                let lease_status = reconciliation
                    .lease_status
                    .ok_or_else(invalid_operation_reconcile_response)?;
                if terminal_lease_status(lease_status) {
                    return self
                        .finish_cancelled_start(
                            pending,
                            PendingStartResolution::cancelled(&reconciliation),
                        )
                        .await;
                }
                if !reconciliation.cancel_requested {
                    return Err(invalid_operation_reconcile_response());
                }
                self.stop_unknown_pending_lease(
                    &access_token,
                    pending,
                    lease_id,
                    cancel_epoch,
                    auth_refresh_used,
                )
                .await
                .map(Some)
            }
            OperationState::Terminal | OperationState::Cancelled => {
                let legacy_cancel_confirmed = cfg!(not(target_os = "android"))
                    && contract_version == 2
                    && legacy_cancelled_start_has_reused_lease(&reconciliation)
                    && pending
                        .issued_lease_id
                        .as_ref()
                        .is_none_or(|lease| reconciliation.lease_id.as_ref() == Some(lease));
                let settled = reconcile_confirms_terminal_or_absent(
                    reconciliation.lease_id.as_deref(),
                    reconciliation.lease_status,
                    cfg!(not(target_os = "android")) && contract_version == 2,
                ) || legacy_cancel_confirmed;
                let cancellation_unconfirmed = contract_version == 2
                    && pending.cancel_operation_id.is_some()
                    && !reconciliation.cancel_requested;
                if !settled || cancellation_unconfirmed {
                    return Err(invalid_operation_reconcile_response());
                }
                // A detached cancellation need not return a lease. Retire only
                // the unchanged pre-dispatch Bootstrap view, otherwise a later
                // Start or binding change would send another Stop for it.
                if reconciliation.state == OperationState::Cancelled
                    && reconciliation.cancel_requested
                    && reconciliation.lease_id.is_none()
                    && projected.is_some()
                {
                    let mut state = self.stop_state(cancel_epoch).await?;
                    if state.phase == Phase::Stopping && state.connection == projected {
                        state.connection = None;
                    }
                }
                self.finish_cancelled_start(
                    pending,
                    PendingStartResolution::cancelled(&reconciliation),
                )
                .await
            }
        }
    }

    async fn finish_cancelled_start(
        &self,
        pending: &StoredPendingStart,
        resolution: PendingStartResolution<'_>,
    ) -> Result<Option<Connection>, CoreError> {
        self.resolve_pending_start(&pending.operation_id, resolution)?;
        self.set_phase(Phase::Ready).await;
        Ok(None)
    }

    async fn cancel_unknown_legacy_start(
        &self,
        pending: &mut StoredPendingStart,
        cancel_epoch: Option<StartCancellationEpoch>,
        auth_refresh_used: &mut bool,
    ) -> Result<Option<Connection>, CoreError> {
        let scope = cancel_epoch.map(|epoch| (&*pending, epoch));
        self.ensure_pending_cleanup_scope(scope).await?;
        let mut access_token = self.access_snapshot().await?;
        self.ensure_pending_cleanup_scope(scope).await?;
        let request = ConnectionStartRequest {
            operation_id: pending.operation_id.clone(),
            layer: pending.layer,
            tic_connection_mode: pending.tic_connection_mode,
            route_mode: pending.route_mode,
            egress_mode: pending.egress_mode,
            probes: pending.probes.clone(),
            allow_alternate: pending.allow_alternate,
            require_measured_selection: false,
            recovery_contract_version: None,
            redundancy_contract_version: None,
            reserve_enabled: None,
            request_fingerprint: None,
        };
        let result = self
            .await_with_start_cancellation(
                cancel_epoch,
                self.api.start_connection(&access_token, &request),
            )
            .await?;
        self.ensure_pending_cleanup_scope(scope).await?;
        let result = match result {
            Err(CoreApiError::Unauthorized) => {
                access_token = self
                    .refresh_cleanup_access(&access_token, scope, auth_refresh_used)
                    .await?;
                let result = self
                    .await_with_start_cancellation(
                        cancel_epoch,
                        self.api.start_connection(&access_token, &request),
                    )
                    .await?;
                self.ensure_pending_cleanup_scope(scope).await?;
                result
            }
            result => result,
        };
        let replay = match result {
            Ok(response) => response,
            Err(CoreApiError::Rejected { ref code, .. })
                if code == "connection_no_longer_active" =>
            {
                // A replacement lease can differ from the warm lease ID
                // reused as this operation ID.
                let lease_id = pending
                    .issued_lease_id
                    .clone()
                    .unwrap_or_else(|| pending.operation_id.clone());
                return self
                    .finish_cancelled_start(
                        pending,
                        PendingStartResolution::Retired(Some(&lease_id)),
                    )
                    .await;
            }
            Err(CoreApiError::Rejected { ref code, .. }) if start_probe_rejected(code) => {
                return self
                    .finish_cancelled_start(pending, PendingStartResolution::Retired(None))
                    .await;
            }
            Err(error @ CoreApiError::Retryable) | Err(error @ CoreApiError::Rejected { .. }) => {
                self.set_phase(Phase::Stopping).await;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        };
        self.stop_unknown_pending_lease(
            &access_token,
            pending,
            &replay.connection.lease_id,
            cancel_epoch,
            auth_refresh_used,
        )
        .await
        .map(Some)
    }

    async fn stop_unknown_pending_lease(
        &self,
        access_token: &AccessSnapshot,
        pending: &mut StoredPendingStart,
        lease_id: &str,
        cancel_epoch: Option<StartCancellationEpoch>,
        auth_refresh_used: &mut bool,
    ) -> Result<Connection, CoreError> {
        self.ensure_pending_cleanup_scope(cancel_epoch.map(|epoch| (&*pending, epoch)))
            .await?;
        let stop_operation_id = self.pending_cancel_operation_id(pending, Some(lease_id))?;
        let scope = cancel_epoch.map(|epoch| (&*pending, epoch));
        self.ensure_pending_cleanup_scope(scope).await?;
        let response = match self
            .retry_operation_scoped(
                access_token,
                &ConnectionOperationRequest {
                    session_id: None,
                    operation_id: stop_operation_id,
                    lease_id: lease_id.to_string(),
                    failure_code: None,
                },
                ConnectionOperation::Stop(&|| true, None),
                scope,
                auth_refresh_used,
                true,
            )
            .await
        {
            Ok(response) => response,
            Err(error) => {
                self.ensure_pending_cleanup_scope(scope).await?;
                self.set_phase(Phase::Stopping).await;
                return Err(error);
            }
        };
        self.ensure_pending_cleanup_scope(scope).await?;
        let accept_warm = response.connection.pinned
            || pending.layer != Layer::Tic
            || pending.tic_connection_mode != TicConnectionMode::Personal;
        require_compensation_stop_finished(None, accept_warm, response.connection.status)?;
        self.clear_pending_start(&pending.operation_id)?;
        *self.state.lock().await = CoreState {
            phase: Phase::Ready,
            connection: Some(response.connection.clone()),
        };
        Ok(response.connection)
    }

    #[cfg(not(target_os = "android"))]
    async fn finish_pending_stalled_stop(
        &self,
        pending: &StoredPendingStalledStop,
        writer: &tokio::sync::MutexGuard<'_, ()>,
        scope: (StartCancellationEpoch, &dyn StartAdmission),
    ) -> Result<Option<Connection>, CoreError> {
        let allowed = &|| self.stop_scope_is_current(scope);
        let stored = self.load_runtime()?;
        if stored.pending_stalled_stop.as_ref() != Some(pending)
            || stored.desktop_redundancy.is_some()
            || pending.contract_version != 1
            || pending.request_fingerprint
                != connection_intent::stalled_stop_request_fingerprint_v1(&pending.lease_id)
        {
            return Err(CoreError::Storage);
        }
        let owner = self.state.lock().await.connection.clone();
        let Some(owner) = owner else {
            // The panel may already have retired the lease before we lost its
            // Stop reply. Bootstrap then has no connection to stop locally.
            self.reconcile_pending_stalled_stop_for_retry(&stored, pending, allowed, scope.0)
                .await?;
            if self.load_runtime()?.pending_stalled_stop.is_some() {
                return Err(stalled_stop_not_recyclable_error());
            }
            return Ok(None);
        };
        if owner.lease_id != pending.lease_id || owner.session_id.is_some() {
            return Err(CoreError::Storage);
        }
        let stopped = self
            .stop_internal_with_writer(
                Some("tunnel_data_plane_stalled"),
                true,
                StopIdentity::Journaled(&pending.operation_id),
                false,
                writer,
                scope,
            )
            .await?;
        require_compensation_stop_finished(
            Some("tunnel_data_plane_stalled"),
            false,
            stopped.status,
        )?;
        self.retire_dynamic_stalled_stop(&pending.operation_id, &pending.lease_id)?;
        Ok(Some(stopped))
    }

    async fn stop_internal(
        &self,
        failure_code: Option<&str>,
        clear_recovery_episode: bool,
        identity: StopIdentity<'_>,
        accept_warm_as_finished: bool,
        scope: (StartCancellationEpoch, &dyn StartAdmission),
    ) -> Result<Connection, CoreError> {
        let _split = self.split_tunnel_gate.lock().await;
        let writer = self.connection_gate.lock().await;
        self.stop_internal_with_writer(
            failure_code,
            clear_recovery_episode,
            identity,
            accept_warm_as_finished,
            &writer,
            scope,
        )
        .await
    }

    fn stop_scope_is_current(
        &self,
        (_epoch, admission): (StartCancellationEpoch, &dyn StartAdmission),
    ) -> bool {
        #[cfg(target_os = "macos")]
        if admission.macos_wake().is_some() && self.ensure_start_not_cancelled(_epoch).is_err() {
            return false;
        }
        admission.allows_start()
    }

    async fn stop_internal_with_writer(
        &self,
        failure_code: Option<&str>,
        clear_recovery_episode: bool,
        identity: StopIdentity<'_>,
        accept_warm_as_finished: bool,
        _writer: &tokio::sync::MutexGuard<'_, ()>,
        scope: (StartCancellationEpoch, &dyn StartAdmission),
    ) -> Result<Connection, CoreError> {
        let allowed = &|| self.stop_scope_is_current(scope);
        #[cfg(target_os = "macos")]
        let (epoch, admission) = scope;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // A second direct Stop joins the first one. A passive replay can
        // yield to Logout even before a legacy lease has a Stop journal.
        let (operation_id, replay_epoch) = match identity {
            StopIdentity::Direct => (None, None),
            StopIdentity::Passive => (None, Some(scope.0)),
            StopIdentity::Journaled(id) => (Some(id), Some(scope.0)),
        };
        self.require_core_stop_ownership(replay_epoch).await?;
        let current_state = self.stop_state(replay_epoch).await?.clone();
        let current = current_state
            .connection
            .ok_or(CoreError::SavedConnectionUnavailable)?;
        if clear_recovery_episode {
            *self.active_recovery_episode.lock().await = None;
        }
        // Older panels can replay Start with a stale Warm status after reactivating
        // the peer. A live connection or a durable Stop intent still requires ACK.
        let warm_requires_stop = current.status == LeaseStatus::Warm
            && (matches!(current_state.phase, Phase::Connected | Phase::Stopping)
                || operation_id.is_some());
        let panel_connection_finished = !warm_requires_stop
            && compensation_stop_confirms_finished(
                failure_code,
                accept_warm_as_finished,
                current.status,
            );
        // A wake-bound V2 replacement may be withdrawn before native dispatch.
        // Keep the live session until close succeeds, so neither the worker nor
        // an ordinary Start can mistake a deferred close for an engine outage.
        #[cfg(target_os = "macos")]
        let guarded_session = current.session_id.is_some()
            && admission.macos_wake().is_some()
            && !clear_recovery_episode;
        #[cfg(not(target_os = "macos"))]
        let guarded_session = false;
        if !guarded_session {
            self.stop_state(replay_epoch).await?.phase = Phase::Stopping;
        }
        let tunnel_status = self
            .await_with_start_cancellation(replay_epoch, self.tunnel.status())
            .await?;
        #[cfg(target_os = "macos")]
        let confirmed_running = matches!(tunnel_status, Ok(TunnelStatus::Running));
        let tunnel_status = tunnel_status.unwrap_or(TunnelStatus::Running);
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // A durable inferred release follows a confirmed close. It cannot
        // authorize another close if a different native owner has appeared.
        if guarded_session && operation_id.is_some() && tunnel_status != TunnelStatus::Stopped {
            return Err(CoreError::RecoveryDeferred);
        }
        let restore_off = match operation_id {
            Some(id) => self.restores_failed_start_guard(id, &current.lease_id)?,
            None => false,
        };
        if restore_off || tunnel_status != TunnelStatus::Stopped {
            #[cfg(target_os = "macos")]
            let result = if let Some(wake) = admission.macos_wake() {
                let guard = self
                    .stalled_start_guard(epoch, Some(wake))
                    .with_cancellation(self.desktop_epoch_cancelled(epoch));
                // Revocation may withdraw a queued Stop. An accepted Stop keeps
                // its waiter and the connection writer until the native reply.
                let result = self.tunnel.stop_if_unowned_guarded(guard).await;
                self.ensure_start_not_cancelled(epoch)?;
                if matches!(&result, Err(TunnelError::Backend(code)) if code == nelomai_client_tunnel::WAKE_DISPATCH_DEFERRED)
                {
                    return Err(CoreError::RecoveryDeferred);
                }
                result
            } else {
                self.tunnel.stop_if_unowned().await
            };
            #[cfg(not(target_os = "macos"))]
            let result = self.tunnel.stop_if_unowned().await;
            if let Err(error) = result {
                // A foreground poll may have observed Running during Stop.
                // Restore the retry only for this epoch, never after Logout.
                if !guarded_session {
                    let _ = self.set_start_phase(Phase::Stopping, scope.0).await;
                }
                return Err(error.into());
            }
        }
        if guarded_session {
            self.stop_state(replay_epoch).await?.phase = Phase::Stopping;
        }
        // V2 replacements are journaled before close, except when the macOS
        // wake guard can withdraw the close. Seal that one on native success,
        // even if the wake expired while the accepted Stop was running.
        let replacement_stop = if current.session_id.is_some() && !clear_recovery_episode {
            Some(if let Some(id) = operation_id {
                self.load_runtime()?
                    .pending_compensation_stop
                    .filter(|pending| {
                        pending.operation_id == id
                            && pending.lease_id == current.lease_id
                            && pending.redundant_session_id == current.session_id
                    })
                    .ok_or(CoreError::Storage)?
            } else {
                #[cfg(target_os = "macos")]
                let retain =
                    failure_code.is_none() && current.async_stop_v1 && confirmed_running && {
                        let owner = self.connection_owner.lock().await;
                        owner.base_ready_confirmed
                            && owner.connection.as_ref().is_some_and(|active| {
                                active.session_id == current.session_id
                                    && active.lease_id == current.lease_id
                            })
                    };
                #[cfg(not(target_os = "macos"))]
                let retain = false;
                self.ensure_start_not_cancelled(scope.0)?;
                self.pending_projected_stop_identity_with_reason(
                    &current,
                    retain || (!current.async_stop_v1 && failure_code.is_none()),
                    true,
                    failure_code.or(retain.then_some(DATA_PLANE_STALLED)),
                )?
            })
        } else {
            None
        };
        if restore_off {
            release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref())).await?;
        }
        match self.api.reset_transport() {
            Ok(()) => self.logger.record(CoreLogEvent {
                kind: "connection.transport_reset",
                operation_id: None,
                request_id: None,
                code: None,
            }),
            Err(error) => self.logger.record(CoreLogEvent {
                kind: "connection.transport_reset_failed",
                operation_id: None,
                request_id: None,
                code: Some(error.to_string()),
            }),
        }
        self.physical_network_change.lock().await.reset();
        self.clear_applied_physical_network_fingerprint();
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if current.session_id.is_some() {
            #[cfg(target_os = "macos")]
            let inferred = admission.macos_wake().is_some();
            #[cfg(not(target_os = "macos"))]
            let inferred = false;
            let pending = match replacement_stop {
                Some(pending) => pending,
                None => self.pending_projected_stop_identity(
                    &current,
                    failure_code.is_none() && stored_connection_accepts_warm(&current),
                    inferred,
                )?,
            };
            return self
                .release_restored_session(pending, allowed, replay_epoch)
                .await;
        }
        if panel_connection_finished {
            let mut state = self.stop_state(replay_epoch).await?;
            #[cfg(not(target_os = "android"))]
            self.connection_owner.lock().await.replace(None);
            *state = CoreState {
                phase: Phase::Ready,
                connection: Some(current.clone()),
            };
            return Ok(current);
        }
        let stored = self.load_runtime()?;
        let access_token = self.access_snapshot().await?;
        // A legacy user Stop may only have published Stopping. Persist its
        // identity before the first cancellable HTTP attempt so a retry can
        // join the same panel operation even after a process restart.
        let passive_stop = matches!(identity, StopIdentity::Passive)
            .then(|| self.pending_projected_stop_identity(&current, accept_warm_as_finished, false))
            .transpose()?;
        let request = ConnectionOperationRequest {
            session_id: None,
            operation_id: operation_id
                .map(str::to_string)
                .or_else(|| passive_stop.as_ref().map(|stop| stop.operation_id.clone()))
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            lease_id: current.lease_id.clone(),
            failure_code: failure_code.map(str::to_string),
        };
        let response = match self
            .retry_operation(
                &access_token,
                &request,
                ConnectionOperation::Stop(allowed, replay_epoch),
            )
            .await
        {
            Err(CoreError::StartCancelled) => return Err(CoreError::StartCancelled),
            Ok(response) => response,
            Err(error) => {
                let phase = match &error {
                    CoreError::SignedOut => Phase::SignedOut,
                    CoreError::AccessExpired => Phase::AccessExpired,
                    CoreError::UpdateRequired => Phase::UpdateRequired,
                    _ if self.stop_state(replay_epoch).await?.phase == Phase::Error => Phase::Error,
                    _ => Phase::Stopping,
                };
                *self.stop_state(replay_epoch).await? = CoreState {
                    phase,
                    connection: Some(current),
                };
                self.logger.record(CoreLogEvent {
                    kind: "connection.stop_failed",
                    operation_id: Some(request.operation_id),
                    request_id: None,
                    code: Some(error.to_string()),
                });
                return Err(error);
            }
        };
        if !compensation_stop_confirms_finished(
            failure_code,
            accept_warm_as_finished,
            response.connection.status,
        ) {
            *self.stop_state(replay_epoch).await? = CoreState {
                phase: Phase::Stopping,
                connection: Some(response.connection.clone()),
            };
            return Ok(response.connection);
        }
        if let Some(pending) = &stored.pending_start {
            self.clear_pending_start(&pending.operation_id)?;
        }
        if let Some(stop) = passive_stop {
            self.clear_pending_compensation_stop(&stop.operation_id, &stop.lease_id)?;
        }
        {
            let mut state = self.stop_state(replay_epoch).await?;
            #[cfg(not(target_os = "android"))]
            self.connection_owner.lock().await.replace(None);
            *state = CoreState {
                phase: Phase::Ready,
                connection: Some(response.connection.clone()),
            };
        }
        self.logger.record(CoreLogEvent {
            kind: "connection.stopped",
            operation_id: Some(request.operation_id),
            request_id: Some(response.request_id),
            code: None,
        });
        Ok(response.connection)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn compensate_stale_connection_intent_result(
        &self,
        scope: &mut StaleStartCompensation,
    ) -> Result<(), CoreError> {
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        let pending = {
            let _split = self.split_tunnel_gate.lock().await;
            let _writer = self.connection_gate.lock().await;
            let stored = match self.load_runtime() {
                Ok(stored) => stored,
                Err(CoreError::SignedOut) => return Ok(()),
                Err(error) => return Err(error),
            };
            if stored.auth_scope != scope.auth_scope {
                return Ok(());
            }
            if let StaleStartStop::Panel(operation_id) = &scope.stop {
                // A different caller can finish the durable Stop between retries.
                // A settled operation cannot authorize a new Stop of the projection.
                match stored.pending_compensation_stop {
                    Some(pending) if &pending.operation_id == operation_id => pending,
                    _ => return Ok(()),
                }
            } else {
                let state = self.state.lock().await;
                if self.connection_owner.lock().await.revision != scope.owner_revision {
                    return Ok(());
                }
                let pair = stored.desktop_redundancy.as_ref();
                let matches_pair = pair.is_some_and(|pair| {
                    scope.session_id.as_deref() == Some(pair.session.session_id.as_str())
                        && scope.start_operation_id == pair.start_operation_id
                });
                if pair.is_some() && !matches_pair {
                    return Ok(());
                }
                let current = state
                    .connection
                    .as_ref()
                    .or_else(|| pair.map(|pair| &pair.connection));
                if pair.is_none()
                    && (matches!(scope.stop, StaleStartStop::NativeOnly)
                        || current.is_none_or(|connection| {
                            connection.lease_id != scope.lease_id
                                || connection.session_id != scope.session_id
                        }))
                {
                    // Bootstrap can project another lease or session while this
                    // Start still owns the native singleton. Freeze a local-only
                    // Stop so a later projection cannot authorize a panel Stop.
                    scope.stop = StaleStartStop::NativeOnly;
                    if stored.pending_compensation_stop.is_some()
                        || stored.pending_stalled_stop.is_some()
                        || stored
                            .pending_start
                            .as_ref()
                            .is_some_and(|start| start.operation_id != scope.start_operation_id)
                    {
                        return Err(CoreError::RecoveryDeferred);
                    }
                    let epoch = self.start_cancellation_epoch();
                    drop(state);
                    return self.close_unprojected_stale_singleton(epoch).await;
                }
                let Some(current) = current else {
                    return Ok(());
                };
                // A protected pair with this exact Start and session still owns
                // native cleanup even after Bootstrap projects another connection.
                if let Some(pending) = stored.pending_compensation_stop {
                    if pending.redundant_session_id != scope.session_id
                        || (!matches_pair && pending.lease_id != scope.lease_id)
                    {
                        return Ok(());
                    }
                    scope.stop = StaleStartStop::Panel(pending.operation_id.clone());
                    pending
                } else {
                    let pending = if let Some(pair) = pair {
                        self.pending_panel_stop_identity(
                            &pair.connection.lease_id,
                            stored_connection_accepts_warm(&pair.connection),
                            None,
                            Some(&pair.session.session_id),
                            StopJournalOptions {
                                background_cleanup: pair.session.async_stop_v1,
                                start_operation_id: Some(&pair.start_operation_id),
                                invalidated_lease_ids: pair
                                    .session
                                    .invalidated_lease_ids
                                    .as_deref(),
                                ..Default::default()
                            },
                        )?
                    } else {
                        self.pending_projected_stop_identity(
                            current,
                            stored_connection_accepts_warm(current),
                            false,
                        )?
                    };
                    scope.stop = StaleStartStop::Panel(pending.operation_id.clone());
                    pending
                }
            }
        };
        *self.active_recovery_episode.lock().await = None;
        self.resume_pending_compensation_stop(
            pending,
            &|| true,
            self.start_cancellation_epoch(),
            StopReplay::StartReconciliation,
        )
        .await
        .map(|_| ())
    }

    // The caller holds the connection writer and has validated the Start's
    // auth scope and native ownership revision.
    #[cfg(not(target_os = "android"))]
    async fn close_unprojected_stale_singleton(
        &self,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        if !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped)) {
            self.ensure_start_not_cancelled(epoch)?;
            self.tunnel.stop_if_unowned().await?;
            if let Err(error) = self.api.reset_transport() {
                self.logger.record(CoreLogEvent {
                    kind: "connection.transport_reset_failed",
                    operation_id: None,
                    request_id: None,
                    code: Some(error.to_string()),
                });
            }
        }
        self.physical_network_change.lock().await.reset();
        self.clear_applied_physical_network_fingerprint();
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        *self.active_recovery_episode.lock().await = None;
        let mut state = self.state.lock().await;
        if self.ensure_start_not_cancelled(epoch).is_ok() {
            self.connection_owner.lock().await.replace(None);
            if matches!(
                state.phase,
                Phase::Connecting | Phase::Connected | Phase::Stopping
            ) {
                state.phase = Phase::Ready;
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, CoreError> {
        let cancel_epoch = self.begin_start_attempt();
        let result = self
            .replace_stalled_connection_with_cancellation_epoch(options, now_unix, cancel_epoch)
            .await;
        self.finish_start_attempt();
        result
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, CoreError> {
        self.replace_stalled_connection_guarded(options, now_unix, cancel_epoch, &|| true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<Connection, CoreError> {
        self.replace_stalled_connection_guarded_with_compensation(
            options,
            now_unix,
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_guarded_with_compensation(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn StartAdmission,
    ) -> Result<ConnectionIntentAttemptResult, CoreError> {
        let allowed = &|| admission.allows_start();
        let _intent_recovery_guard = self.intent_recovery_gate.lock().await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let options = options.normalized_for_layer();
        let (current, plan, stop_operation_id, stopped) = {
            let _split = self.split_tunnel_gate.lock().await;
            let writer = self.connection_gate.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            let current = self
                .state
                .lock()
                .await
                .connection
                .clone()
                .ok_or(CoreError::SavedConnectionUnavailable)?;
            let stored = self.load_runtime()?;
            let already_terminal = terminal_lease_status(current.status);
            let recovery_transport = match stored
                .saved_connection
                .as_ref()
                .into_iter()
                .chain(stored.pinned_connection.as_ref())
                .find(|saved| saved_matches_connection(saved, &current))
            {
                Some(saved)
                    if TunnelConfiguration::new(saved.configuration.clone()).transport()
                        == TunnelTransport::AmneziaWg3 =>
                {
                    RecoveryTransport::AmneziaWg3
                }
                Some(_) => RecoveryTransport::Other,
                // Canonical retirement also evicts the old dynamic configuration.
                None if already_terminal
                    && current.transport_protocol
                        == nelomai_contracts::TransportProtocol::Amneziawg3 =>
                {
                    RecoveryTransport::AmneziaWg3
                }
                None if already_terminal => RecoveryTransport::Other,
                None => return Err(CoreError::SavedConnectionUnavailable),
            };
            self.begin_recovery_episode(&current, options.clone()).await;
            let plan = stall_recovery_plan(&options, current.pinned, recovery_transport);
            let failure_code = match plan {
                StallRecoveryPlan::ReplaceDynamic { failure_code, .. } => Some(failure_code),
                StallRecoveryPlan::PreservePeer => None,
            };
            self.ensure_start_not_cancelled(cancel_epoch)?;
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            #[cfg(target_os = "macos")]
            let defer_journal = current.session_id.is_some()
                && admission.macos_wake().is_some()
                && stored.pending_compensation_stop.is_none();
            #[cfg(not(target_os = "macos"))]
            let defer_journal = false;
            let stop_operation_id = if defer_journal {
                None
            } else if current.session_id.is_some() {
                // Never recompute a previous Stop's reason or retention after
                // Bootstrap, a dropped response, or a rejected recycle hint.
                if let Some(pending) = stored.pending_compensation_stop.as_ref() {
                    if pending.lease_id != current.lease_id
                        || pending.redundant_session_id != current.session_id
                        || pending.start_operation_id.is_some()
                        || pending.recovery_contract_version != Some(2)
                    {
                        return Err(CoreError::Storage);
                    }
                    Some(pending.operation_id.clone())
                } else {
                    Some(
                        self.pending_projected_stop_identity_with_reason(
                            &current,
                            matches!(plan, StallRecoveryPlan::PreservePeer),
                            false,
                            failure_code,
                        )?
                        .operation_id,
                    )
                }
            } else {
                Some(match plan {
                    StallRecoveryPlan::ReplaceDynamic { .. } if !already_terminal => {
                        self.pending_stalled_stop_identity(&current.lease_id)?
                            .operation_id
                    }
                    StallRecoveryPlan::ReplaceDynamic { .. } | StallRecoveryPlan::PreservePeer => {
                        self.active_recovery_episode
                            .lock()
                            .await
                            .as_ref()
                            .map(|episode| episode.stop_operation_id.clone())
                            .ok_or(CoreError::Storage)?
                    }
                })
            };
            let stopped = self
                .stop_internal_with_writer(
                    failure_code,
                    false,
                    stop_operation_id
                        .as_deref()
                        .map_or(StopIdentity::Passive, StopIdentity::Journaled),
                    true,
                    &writer,
                    (cancel_epoch, admission),
                )
                .await?;
            (current, plan, stop_operation_id, stopped)
        };
        // release_restored_session only succeeds with a matching receipt
        // or a terminal reply. A receipt can still project an issued lease.
        let terminal = current.session_id.is_some()
            || match plan {
                StallRecoveryPlan::ReplaceDynamic { .. } => {
                    matches!(stopped.status, LeaseStatus::Released | LeaseStatus::Failed)
                }
                StallRecoveryPlan::PreservePeer => matches!(
                    stopped.status,
                    LeaseStatus::Warm | LeaseStatus::Released | LeaseStatus::Failed
                ),
            };
        if !terminal {
            return Err(CoreError::Api(CoreApiError::Rejected {
                code: "connection_release_failed".to_string(),
                message: "Панель ещё не завершила предыдущее подключение.".to_string(),
                retry_after_seconds: None,
            }));
        }
        if let (None, Some(id), StallRecoveryPlan::ReplaceDynamic { .. }) =
            (&current.session_id, stop_operation_id, plan)
        {
            self.retire_dynamic_stalled_stop(&id, &current.lease_id)?;
        }
        if let Err(error) = self.ensure_start_not_cancelled(cancel_epoch) {
            *self.active_recovery_episode.lock().await = None;
            return Err(error);
        }
        let mut replacement_options = options;
        if let StallRecoveryPlan::ReplaceDynamic {
            allow_alternate, ..
        } = plan
        {
            replacement_options.allow_alternate = allow_alternate;
        }
        let replacement = self
            .start_internal(
                replacement_options,
                now_unix,
                StartRetries::Disabled,
                StartPolicy {
                    contract: if current.session_id.is_some() {
                        ConnectionStartContract::RecoveryV2
                    } else {
                        ConnectionStartContract::RecoveryV1
                    },
                    reserve: false,
                    #[cfg(not(target_os = "android"))]
                    desktop_pair: false,
                },
                cancel_epoch,
                admission,
            )
            .await;
        if matches!(replacement, Err(CoreError::StartCancelled)) {
            *self.active_recovery_episode.lock().await = None;
        }
        let replacement = replacement?;
        *self.active_recovery_episode.lock().await = None;
        Ok(replacement)
    }

    pub async fn saved_stray(&self, device_id: &str) -> Result<Option<Connection>, CoreError> {
        let runtime = self.runtime_stop_epoch.load(Ordering::SeqCst);
        let _pin = self.stray_pin_gate.lock().await;
        let scope = self.load_runtime()?.auth_scope;
        let before = self.state.lock().await.clone();
        let access = self.access_snapshot().await?;
        let response = match self.api.bootstrap(&access).await {
            Err(CoreApiError::Unauthorized) => {
                let refreshed = self.refresh_access_token(&access).await?;
                self.api.bootstrap(&refreshed).await?
            }
            other => other?,
        };
        if response.device.id != device_id || self.runtime_channel_closed() {
            return Err(CoreError::SavedConnectionUnavailable);
        }
        // Never hold the writers during HTTP. Stop, Logout or a new Start
        // can supersede this view even when a lease ID is reused.
        let lifecycle = self.runtime_writers.lifecycle();
        let _lifecycle = lifecycle.lock().await;
        let _writer = self.connection_gate.lock().await;
        let mut state = self.state.lock().await;
        if self.runtime_stop_epoch.load(Ordering::SeqCst) != runtime || *state != before {
            return Err(CoreError::StartCancelled);
        }
        let mut stored = self.load_runtime()?;
        if stored.auth_scope != scope {
            return Err(CoreError::StartCancelled);
        }
        if state.phase == Phase::Connected && stored.desktop_redundancy.is_none() {
            if let Some(active) = state
                .connection
                .as_mut()
                .filter(|c| c.layer == Layer::Stray && c.session_id.is_some())
            {
                let observed = response
                    .connection
                    .as_ref()
                    .ok_or(CoreError::StartCancelled)?;
                let mut expected = active.clone();
                expected.pinned = observed.pinned;
                let active_pin = response.pinned_stray.as_ref().is_some_and(|pin| {
                    pin.pinned
                        && pin.lease_id == active.lease_id
                        && pin.session_id == active.session_id
                });
                if !split_tunnel::same_local_recovery_execution(observed, &expected)
                    || observed.pinned != active_pin
                {
                    return Err(CoreError::StartCancelled);
                }
                // Only update the exact live session, just as on cold bootstrap.
                // A stopped pin for a different Stray is returned separately.
                if stored.reconcile_session_pin(observed) {
                    self.store.save(&stored).map_err(|_| CoreError::Storage)?;
                }
                active.pinned = observed.pinned;
            }
        }
        Ok(response.pinned_stray)
    }

    pub async fn pin_stray(&self) -> Result<Connection, CoreError> {
        self.change_stray_pin(None).await
    }

    pub async fn unpin_stray(
        &self,
        lease_id: &str,
        now_unix: i64,
    ) -> Result<Connection, CoreError> {
        self.change_stray_pin(Some((lease_id, now_unix))).await
    }

    async fn change_stray_pin(&self, unpin: Option<(&str, i64)>) -> Result<Connection, CoreError> {
        // Serialize pin changes with one another, but never block local Stop
        // or its journal on a panel reply. Take the normal writers only to
        // capture the source and to merge an ACK into the current record.
        let runtime = self.runtime_stop_epoch.load(Ordering::SeqCst);
        let _pin = self.stray_pin_gate.lock().await;
        let lifecycle = self.runtime_writers.lifecycle();
        let (source, scope, operation, session_id) = {
            let _lifecycle = lifecycle.lock().await;
            let _writer = self.connection_gate.lock().await;
            let stored = self.load_runtime()?;
            let (saved, operation) = if let Some((lease_id, _)) = unpin {
                (
                    stored.pinned_connection.filter(|s| s.lease_id == lease_id),
                    ConnectionOperation::UnpinStray,
                )
            } else {
                let state = self.state.lock().await;
                let current = state
                    .connection
                    .as_ref()
                    .filter(|c| {
                        state.phase == Phase::Connected && c.layer == Layer::Stray && !c.pinned
                    })
                    .ok_or(CoreError::SavedConnectionUnavailable)?;
                (
                    stored
                        .saved_connection
                        .filter(|s| s.lease_id == current.lease_id),
                    ConnectionOperation::PinStray,
                )
            };
            let session_id = if let Some(StoredConnection {
                kind: StoredConnectionKind::SessionOnly(id),
                lease_id,
                ..
            }) = &saved
            {
                let state = self.state.lock().await;
                if state.phase != Phase::Connected
                    || state.connection.as_ref().is_none_or(|current| {
                        &current.lease_id != lease_id || current.session_id.as_ref() != Some(id)
                    })
                {
                    return Err(CoreError::SavedConnectionUnavailable);
                }
                Some(id.clone())
            } else {
                None
            };
            (saved, stored.auth_scope, operation, session_id)
        };
        if source.is_none() && (unpin.is_none() || cfg!(target_os = "android")) {
            return Err(CoreError::SavedConnectionUnavailable);
        }
        let access_token = self.access_snapshot().await?;
        let lease_id = if let Some(saved) = &source {
            saved.lease_id.clone()
        } else {
            // A worker can confirm an interrupted Pin only after Stop has
            // retired the local session. Verify the stopped pin afresh and
            // never turn this fallback into a sessionless active Unpin.
            self.api
                .bootstrap(&access_token)
                .await?
                .pinned_stray
                .filter(|pin| {
                    Some(pin.lease_id.as_str()) == unpin.map(|(id, _)| id)
                        && pin.layer == Layer::Stray
                        && pin.pinned
                        && pin.status == LeaseStatus::Warm
                        && pin.session_id.is_none()
                })
                .ok_or(CoreError::SavedConnectionUnavailable)?
                .lease_id
        };
        if self.runtime_stop_epoch.load(Ordering::SeqCst) != runtime {
            return Err(CoreError::StartCancelled);
        }
        let request = ConnectionOperationRequest {
            session_id,
            operation_id: Uuid::new_v4().to_string(),
            lease_id,
            failure_code: None,
        };
        let response = self
            .retry_operation(&access_token, &request, operation)
            .await?;
        if response.connection.lease_id != request.lease_id
            || response.connection.pinned != unpin.is_none()
        {
            return Err(invalid_operation_reconcile_response());
        }
        let _lifecycle = lifecycle.lock().await;
        let _writer = self.connection_gate.lock().await;
        let mut state = self.state.lock().await;
        if self.runtime_stop_epoch.load(Ordering::SeqCst) != runtime {
            return Err(CoreError::StartCancelled);
        }
        let mut stored = self.load_runtime()?;
        let current = if unpin.is_some() {
            &stored.pinned_connection
        } else {
            &stored.saved_connection
        };
        if stored.auth_scope != scope
            || current != &source
            || request.session_id.is_some()
                && state.connection.as_ref().is_none_or(|connection| {
                    connection.lease_id != request.lease_id
                        || connection.session_id != request.session_id
                })
        {
            return Err(CoreError::StartCancelled);
        }
        let Some(source) = source else {
            // There is no local configuration to move or restore.
            return Ok(response.connection);
        };
        let session_only = request.session_id.is_some();
        if let Some((_, now_unix)) = unpin {
            stored.pinned_connection = None;
            if stored.saved_connection.is_none()
                && source.kind != StoredConnectionKind::PinReference
            {
                stored.saved_connection = Some(StoredConnection {
                    kind: if session_only {
                        source.kind
                    } else {
                        StoredConnectionKind::DynamicWarm
                    },
                    valid_until_unix: (!session_only).then(|| now_unix.saturating_add(3_600)),
                    ..source
                });
            }
        } else {
            stored.saved_connection = None;
            stored.pinned_connection = Some(StoredConnection {
                kind: if session_only {
                    source.kind
                } else {
                    StoredConnectionKind::Pinned
                },
                valid_until_unix: None,
                ..source
            });
        }
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        if unpin.is_none() {
            self.clear_offline_connection_quarantine(&request.lease_id);
        }
        // A Stop or a reconnect may have advanced the lease status while
        // the request was in flight. Its phase and session stay authoritative.
        if let Some(connection) = state
            .connection
            .as_mut()
            .filter(|c| c.lease_id == request.lease_id)
        {
            connection.pinned = response.connection.pinned;
        }
        self.logger.record(CoreLogEvent {
            kind: if unpin.is_some() {
                "connection.unpinned"
            } else {
                "connection.pinned"
            },
            operation_id: Some(request.operation_id),
            request_id: Some(response.request_id),
            code: None,
        });
        Ok(response.connection)
    }

    pub async fn complete_unbind(&self) -> Result<(), CoreError> {
        let _guard = self.connection_gate.lock().await;
        self.tunnel.stop().await?;
        let mut stored = self.load_runtime()?;
        stored.saved_connection = None;
        stored.pinned_connection = None;
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        self.clear_all_offline_connection_quarantines();
        *self.state.lock().await = CoreState {
            phase: Phase::NeedsPeerBinding,
            connection: None,
        };
        self.logger.record(CoreLogEvent {
            kind: "device.peer_unbound",
            operation_id: None,
            request_id: None,
            code: None,
        });
        Ok(())
    }

    pub async fn start_saved_stray_offline(&self, now_unix: i64) -> Result<String, CoreError> {
        let cancel_epoch = StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst));
        if self.auth.state().await? != RuntimeAuthState::Active {
            return Err(CoreError::SignedOut);
        }
        let _split_guard = self.split_tunnel_gate.lock().await;
        let _guard = self.connection_gate.lock().await;
        if self
            .has_stalled_local_restart(self.state.lock().await.connection.as_ref())
            .await
        {
            return Err(CoreError::RecoveryDeferred);
        }
        let stored = self.load_runtime()?;
        if stored.pending_compensation_stop.is_some()
            || (cfg!(not(target_os = "android")) && stored.pending_stalled_stop.is_some())
            || stored.pending_start.as_ref().is_some_and(|pending| {
                cfg!(not(target_os = "android")) || pending.recovery_contract_version == Some(2)
            })
        {
            return Err(CoreError::SavedConnectionUnavailable);
        }
        if stored
            .compatibility
            .as_ref()
            .is_some_and(|compatibility| compatibility.update_required)
        {
            return Err(CoreError::UpdateRequired);
        }
        let initial_killswitch = self.starting_killswitch().await?;
        let saved = stored
            .saved_connection
            .filter(|connection| {
                connection.layer == Layer::Stray
                    && match connection.kind {
                        StoredConnectionKind::Pinned => {
                            pinned_connection_offline_allowed(connection)
                        }
                        StoredConnectionKind::DynamicWarm => connection
                            .valid_until_unix
                            .is_some_and(|expiry| expiry > now_unix),
                        StoredConnectionKind::Fixed
                        | StoredConnectionKind::SessionOnly(_)
                        | StoredConnectionKind::PinReference => false,
                    }
            })
            .or_else(|| {
                stored.pinned_connection.filter(|connection| {
                    connection.layer == Layer::Stray
                        && pinned_connection_offline_allowed(connection)
                })
            })
            .ok_or(CoreError::SavedConnectionUnavailable)?;
        if self.offline_connection_is_quarantined(&saved.lease_id) {
            self.logger.record(CoreLogEvent {
                kind: "connection.offline_cache_quarantined",
                operation_id: Some(saved.lease_id.clone()),
                request_id: None,
                code: Some("storage_reconciliation_pending".to_string()),
            });
            return Err(CoreError::SavedConnectionUnavailable);
        }
        let split_policy = self.cached_policy_for_start()?;
        let (tunnel_options, _) = match &split_policy {
            Some(policy) => {
                self.effective_tunnel_options(policy, saved.layer, saved.route_mode, now_unix, true)
                    .await?
            }
            None => self.fallback_tunnel_options().await?,
        };
        let tunnel_options = self.with_dns_servers(tunnel_options);
        if split_policy.is_some() {
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Sync)
                .await;
        }
        let configuration = TunnelConfiguration::new(saved.configuration.clone());
        let transport = configuration.transport();
        let connection = Connection {
            lease_id: saved.lease_id.clone(),
            session_id: None,
            async_stop_v1: false,
            pool_id: saved.pool_id.clone(),
            layer: saved.layer,
            transport_protocol: match transport {
                TunnelTransport::WireGuard => nelomai_contracts::TransportProtocol::Wireguard,
                TunnelTransport::AmneziaWg3 => nelomai_contracts::TransportProtocol::Amneziawg3,
            },
            tic_connection_mode: saved.tic_connection_mode,
            route_mode: saved.route_mode,
            egress_mode: saved.egress_mode,
            probe_url: saved.probe_url.clone(),
            status: nelomai_contracts::LeaseStatus::Connected,
            pinned: saved.kind == StoredConnectionKind::Pinned,
            stopped_at: None,
        };
        {
            let mut state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            #[cfg(not(target_os = "android"))]
            self.connection_owner.lock().await.replace(None);
            *state = CoreState {
                phase: Phase::Connecting,
                connection: Some(connection.clone()),
            };
        }
        let protect_start = cfg!(any(target_os = "linux", target_os = "macos", windows))
            && initial_killswitch.is_some();
        let restore_off = protect_start && initial_killswitch == Some(StartingKillSwitch::Off);
        let operation_id = Uuid::new_v4().to_string();
        if let Err(error) = self
            .tunnel
            .start_for_attempt(
                TunnelStartRequest {
                    protect_start,
                    configuration,
                    options: tunnel_options.clone(),
                    quick_reconnect: match (&saved.kind, saved.valid_until_unix) {
                        (StoredConnectionKind::DynamicWarm, Some(valid_until_unix)) => {
                            QuickReconnect::Until(valid_until_unix)
                        }
                        _ => QuickReconnect::Persistent,
                    },
                    quick_connection: Some(QuickConnection {
                        lease_id: saved.lease_id.clone(),
                        layer: saved.layer,
                        tic_connection_mode: saved.tic_connection_mode,
                        route_mode: saved.route_mode,
                        egress_mode: saved.egress_mode,
                        allow_alternate: false,
                    }),
                    redundancy: None,
                },
                &operation_id,
            )
            .await
        {
            // A lost reply can follow both firewall and route installation.
            if restore_off {
                self.rollback_offline_guard(&saved.lease_id, cancel_epoch, true)
                    .await?;
            } else {
                self.ensure_offline_start_current(cancel_epoch).await?;
            }
            let mut state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            *state = CoreState {
                phase: Phase::Ready,
                connection: None,
            };
            return Err(error.into());
        }
        if restore_off {
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                self.rollback_offline_guard(&saved.lease_id, cancel_epoch, true)
                    .await?;
                return Err(CoreError::StartCancelled);
            }
        } else {
            self.ensure_offline_start_current(cancel_epoch).await?;
        }
        if transport == TunnelTransport::AmneziaWg3 || initial_killswitch.is_some() {
            if let Err(error) = self
                .ensure_awg3_handshake(
                    &saved.lease_id,
                    None,
                    cancel_epoch,
                    #[cfg(target_os = "macos")]
                    None,
                )
                .await
            {
                // Android compensates an ordinary reconnect failure without
                // disarming retained protection. Desktop Stop owns engine exit.
                let cleanup = if restore_off {
                    self.rollback_offline_guard(&saved.lease_id, cancel_epoch, true)
                        .await?;
                    Ok(())
                } else if cfg!(target_os = "android")
                    && self.ensure_start_not_cancelled(cancel_epoch).is_ok()
                {
                    self.tunnel.stop_failed_start(&operation_id).await
                } else {
                    self.tunnel.stop().await
                };
                if let Err(stop_error) = cleanup {
                    let stop_error = CoreError::from(stop_error);
                    let mut state = self.state.lock().await;
                    if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                        // Cleanup failed, but logout still owns admission/presentation.
                        // Durable runtime references remain available for a later stop.
                        *state = CoreState {
                            phase: Phase::Error,
                            connection: None,
                        };
                        return Err(stop_error);
                    }
                    *state = CoreState {
                        phase: Phase::Stopping,
                        connection: Some(Connection {
                            lease_id: saved.lease_id.clone(),
                            session_id: None,
                            async_stop_v1: false,
                            pool_id: saved.pool_id.clone(),
                            layer: saved.layer,
                            transport_protocol: match transport {
                                TunnelTransport::WireGuard => {
                                    nelomai_contracts::TransportProtocol::Wireguard
                                }
                                TunnelTransport::AmneziaWg3 => {
                                    nelomai_contracts::TransportProtocol::Amneziawg3
                                }
                            },
                            tic_connection_mode: saved.tic_connection_mode,
                            route_mode: saved.route_mode,
                            egress_mode: saved.egress_mode,
                            probe_url: saved.probe_url.clone(),
                            status: nelomai_contracts::LeaseStatus::Connected,
                            pinned: saved.kind == StoredConnectionKind::Pinned,
                            stopped_at: None,
                        }),
                    };
                    self.logger.record(CoreLogEvent {
                        kind: "connection.offline_handshake_cleanup_failed",
                        operation_id: Some(saved.lease_id.clone()),
                        request_id: None,
                        code: Some(stop_error.to_string()),
                    });
                    return Err(stop_error);
                }
                let mut state = self.state.lock().await;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                *state = CoreState {
                    phase: Phase::Ready,
                    connection: None,
                };
                let error = if matches!(&error, CoreError::Tunnel(code) if code == "tunnel_handshake_timeout")
                {
                    match self.reconcile_handshake_timeout_storage(&saved.lease_id, &connection) {
                        Ok(()) => error,
                        Err(storage_error) => {
                            self.logger.record(CoreLogEvent {
                                kind: "connection.offline_handshake_storage_failed",
                                operation_id: Some(saved.lease_id.clone()),
                                request_id: None,
                                code: Some(storage_error.to_string()),
                            });
                            storage_error
                        }
                    }
                } else {
                    error
                };
                self.logger.record(CoreLogEvent {
                    kind: "connection.offline_handshake_failed",
                    operation_id: Some(saved.lease_id.clone()),
                    request_id: None,
                    code: Some(error.to_string()),
                });
                return Err(error);
            }
        }
        let applied_physical_network_fingerprint = self
            .initialize_physical_network_detector(&tunnel_options)
            .await;
        if restore_off {
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                self.rollback_offline_guard(&saved.lease_id, cancel_epoch, true)
                    .await?;
                return Err(CoreError::StartCancelled);
            }
        } else {
            self.ensure_offline_start_current(cancel_epoch).await?;
        }
        if initial_killswitch.is_some() {
            if let Err(error) = self.arm_killswitch().await {
                self.rollback_offline_guard(
                    &saved.lease_id,
                    cancel_epoch,
                    initial_killswitch == Some(StartingKillSwitch::Off),
                )
                .await?;
                let mut state = self.state.lock().await;
                if self.ensure_start_not_cancelled(cancel_epoch).is_ok() {
                    *state = CoreState {
                        phase: Phase::Error,
                        connection: None,
                    };
                }
                return Err(error);
            }
        }
        {
            let mut state = self.state.lock().await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                drop(state);
                if initial_killswitch == Some(StartingKillSwitch::Off) {
                    self.rollback_offline_guard(&saved.lease_id, cancel_epoch, true)
                        .await?;
                    return Err(CoreError::StartCancelled);
                }
                let result = self.ensure_offline_start_current(cancel_epoch).await;
                return result.map(|()| saved.lease_id);
            }
            *state = CoreState {
                phase: Phase::Connected,
                connection: Some(connection),
            };
        }
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        if let Some(policy) = &split_policy {
            if let Err(record_error) = self
                .record_started_split_tunnel_policy(
                    policy,
                    split_tunnel::RunningSplitTunnelOptions::confirmed(
                        tunnel_options,
                        &saved.lease_id,
                        cancel_epoch,
                    ),
                    applied_physical_network_fingerprint,
                    None,
                    now_unix,
                )
                .await
            {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
                self.logger.record(CoreLogEvent {
                    kind: "split_tunnel.state_record_failed",
                    operation_id: Some(saved.lease_id.clone()),
                    request_id: None,
                    code: Some(record_error.to_string()),
                });
            } else {
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                    .await;
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
                    .await;
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                    .await;
            }
        } else {
            if tunnel_options.exclude_local_networks && tunnel_options.policy_hash.is_none() {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_local_only",
                )
                .await;
            }
            *self.split_tunnel_options.lock().await =
                split_tunnel::RunningSplitTunnelOptions::confirmed(
                    tunnel_options,
                    &saved.lease_id,
                    cancel_epoch,
                );
            self.clear_applied_physical_network_fingerprint();
        }
        self.logger.record(CoreLogEvent {
            kind: "connection.started_offline",
            operation_id: Some(saved.lease_id.clone()),
            request_id: None,
            code: None,
        });
        Ok(saved.lease_id)
    }

    async fn rollback_offline_guard(
        &self,
        lease: &str,
        epoch: StartCancellationEpoch,
        restore_off: bool,
    ) -> Result<(), CoreError> {
        let cleanup: Result<(), TunnelError> = async {
            self.tunnel.stop_if_unowned().await?;
            if restore_off {
                release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref())).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = cleanup {
            let mut state = self.state.lock().await;
            if self.ensure_start_not_cancelled(epoch).is_ok() {
                state.phase = Phase::Stopping;
            }
            drop(state);
            // Retry under the same lease and native Stop fence after process restart.
            self.pending_panel_stop_identity(
                lease,
                true,
                None,
                None,
                StopJournalOptions {
                    restore_killswitch_off: restore_off,
                    ..Default::default()
                },
            )?;
            return Err(error.into());
        }
        Ok(())
    }

    async fn ensure_offline_start_current(
        &self,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        if self.ensure_start_not_cancelled(epoch).is_ok() {
            return Ok(());
        }
        // A late platform start may have physically started after logout's stop.
        // The connection gate still excludes another start while we stop it.
        let result = self.tunnel.stop().await;
        // Successful compensation must not overwrite an in-progress logout's
        // Stopping/Error presentation or imply remote acknowledgement.
        if result.is_err() {
            *self.state.lock().await = CoreState {
                phase: Phase::Error,
                connection: None,
            };
        }
        result.map_err(CoreError::from)?;
        Err(CoreError::StartCancelled)
    }

    async fn publish_local_start_state(
        &self,
        epoch: StartCancellationEpoch,
        phase: Phase,
        connection: Connection,
    ) -> Result<(), CoreError> {
        let mut state = self.state.lock().await;
        if self.ensure_start_not_cancelled(epoch).is_err() {
            drop(state);
            return self.ensure_offline_start_current(epoch).await;
        }
        *state = CoreState {
            phase,
            connection: Some(connection),
        };
        Ok(())
    }

    fn read_runtime(&self) -> Result<nelomai_client_storage::RuntimeStateV1, CoreError> {
        let stored = self
            .store
            .load()
            .map_err(|_| CoreError::Storage)?
            .ok_or(CoreError::SignedOut)?;
        if !stored.start_or_recovery_allowed() {
            return Err(CoreError::AuthRecoveryRequired);
        }
        Ok(stored)
    }

    fn load_runtime(&self) -> Result<nelomai_client_storage::RuntimeStateV1, CoreError> {
        let mut stored = self.read_runtime()?;
        if stored.normalize_pinned_connection() {
            self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        }
        self.pending_start_active
            .store(stored.pending_start.is_some(), Ordering::SeqCst);
        Ok(stored)
    }

    fn load_for_start(
        &self,
        android: bool,
    ) -> Result<nelomai_client_storage::RuntimeStateV1, CoreError> {
        let mut stored = self.load_runtime()?;
        // A marked Android Start was never sent or was definitively rejected.
        // Leave uncertain sends, desktop retries, and Stop-owned journals intact.
        if android
            && stored.pending_start.as_ref().is_some_and(|pending| {
                pending.refresh_probes_on_retry
                    && pending.cancel_operation_id.is_none()
                    && pending.issued_lease_id.is_none()
                    && pending.native_start_attempted != Some(true)
                    && matches!(
                        pending_start_contract(pending),
                        Ok((ConnectionStartContract::RecoveryV2, _, _, Some(_), _))
                    )
            })
        {
            stored.pending_start = None;
            self.store.save(&stored).map_err(|_| CoreError::Storage)?;
            self.pending_start_active.store(false, Ordering::SeqCst);
        }
        Ok(stored)
    }

    async fn connected_connection(&self) -> Option<Connection> {
        let state = self.state.lock().await;
        (state.phase == Phase::Connected)
            .then(|| state.connection.clone())
            .flatten()
    }

    async fn release_stale_panel_connection_before_start(
        &self,
        stored: &nelomai_client_storage::RuntimeStateV1,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<(), CoreError> {
        let stale = {
            let state = self.state.lock().await;
            state.connection.clone().filter(|connection| {
                state.phase != Phase::Connected
                    && (connection.session_id.is_some()
                        || matches!(
                            connection.status,
                            LeaseStatus::Allocating | LeaseStatus::Issued | LeaseStatus::Connected
                        ))
            })
        };
        let Some(connection) = stale else {
            return Ok(());
        };
        if stored
            .pending_start
            .as_ref()
            .is_some_and(|pending| pending.recovery_contract_version == Some(2))
        {
            // The exact v2 replay returns the session identity needed for a safe stop.
            // Never release one member through the legacy endpoint before that replay.
            return Ok(());
        }
        if !matches!(
            self.tunnel.status().await?,
            TunnelStatus::Stopped | TunnelStatus::Failed
        ) {
            return Ok(());
        }
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        if connection.session_id.is_some() {
            let pending = self.pending_projected_stop_identity(
                &connection,
                stored_connection_accepts_warm(&connection),
                cfg!(target_os = "macos"),
            )?;
            self.release_restored_session(pending, allowed, None)
                .await?;
            return Ok(());
        }
        let accept_warm = stored_connection_accepts_warm(&connection);
        // A macOS wake can expire after the panel accepted this Stop but
        // before its reply arrived. Retain the exact operation even when the
        // stale singleton did not originate from a pending Start.
        let pending_compensation = (cfg!(target_os = "macos") || stored.pending_start.is_some())
            .then(|| {
                self.pending_panel_stop_identity(
                    &connection.lease_id,
                    accept_warm,
                    None,
                    None,
                    StopJournalOptions {
                        inferred_release: cfg!(target_os = "macos"),
                        ..Default::default()
                    },
                )
            })
            .transpose()?;
        let access_token = self.access_snapshot().await?;
        let request = ConnectionOperationRequest {
            session_id: None,
            operation_id: pending_compensation
                .as_ref()
                .map(|pending| pending.operation_id.clone())
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            lease_id: connection.lease_id,
            failure_code: None,
        };
        let response = match self
            .retry_operation(
                &access_token,
                &request,
                ConnectionOperation::Stop(allowed, None),
            )
            .await
        {
            Ok(response) => response,
            Err(error) => {
                self.logger.record(CoreLogEvent {
                    kind: "connection.stale_release_failed",
                    operation_id: Some(request.operation_id),
                    request_id: None,
                    code: Some(error.to_string()),
                });
                return Err(error);
            }
        };
        require_compensation_stop_finished(None, accept_warm, response.connection.status)?;
        if let Some(pending) = &stored.pending_start {
            self.clear_pending_start(&pending.operation_id)?;
        }
        if let Some(pending) = pending_compensation {
            self.clear_pending_compensation_stop(&pending.operation_id, &pending.lease_id)?;
        }
        *self.state.lock().await = CoreState {
            phase: Phase::Ready,
            connection: Some(response.connection),
        };
        self.logger.record(CoreLogEvent {
            kind: "connection.stale_released",
            operation_id: Some(request.operation_id),
            request_id: Some(response.request_id),
            code: None,
        });
        Ok(())
    }

    // Called under connection_gate. Reuse the durable session Stop journal so
    // a lost response or restart never falls back to releasing one member.
    async fn release_restored_session(
        &self,
        pending: StoredPendingCompensationStop,
        allowed: &(dyn Fn() -> bool + Sync),
        replay_epoch: Option<StartCancellationEpoch>,
    ) -> Result<Connection, CoreError> {
        self.stop_state(replay_epoch).await?.phase = Phase::Stopping;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let access = self.access_snapshot().await?;
        let before_stop = self.load_runtime()?;
        let response = self
            .retry_compensation_stop(&access, &pending, true, false, allowed, replay_epoch)
            .await?;
        if response.stop_acceptance.is_some() {
            let recorded = self.record_accepted_stop(&before_stop, &pending, &response)?;
            *self.stop_state(replay_epoch).await? = CoreState {
                phase: Phase::Ready,
                connection: None,
            };
            return recorded
                .then_some(response.connection)
                .ok_or(CoreError::Storage);
        }
        require_compensation_stop_finished(None, pending.accept_warm, response.connection.status)?;
        self.clear_pending_compensation_stop(&pending.operation_id, &pending.lease_id)?;
        *self.stop_state(replay_epoch).await? = CoreState {
            phase: Phase::Ready,
            connection: Some(response.connection.clone()),
        };
        Ok(response.connection)
    }

    // A native Logout can finish while a replay is committing its journal.
    // Check under the presentation lock, including after the final storage write.
    async fn stop_state(
        &self,
        replay_epoch: Option<StartCancellationEpoch>,
    ) -> Result<tokio::sync::MutexGuard<'_, CoreState>, CoreError> {
        let state = self.state.lock().await;
        if let Some(epoch) = replay_epoch {
            self.ensure_start_not_cancelled(epoch)?;
        }
        Ok(state)
    }

    async fn set_phase(&self, phase: Phase) {
        self.state.lock().await.phase = phase;
    }

    async fn set_start_phase(
        &self,
        phase: Phase,
        epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        let mut state = self.state.lock().await;
        self.ensure_start_not_cancelled(epoch)?;
        state.phase = phase;
        Ok(())
    }

    fn clear_pending_start(&self, operation_id: &str) -> Result<(), CoreError> {
        self.resolve_pending_start(operation_id, PendingStartResolution::Retired(None))
    }

    fn resolve_pending_start(
        &self,
        operation_id: &str,
        resolution: PendingStartResolution<'_>,
    ) -> Result<(), CoreError> {
        self.resolve_or_replace_pending_start(operation_id, resolution, None)
    }

    fn resolve_or_replace_pending_start(
        &self,
        operation_id: &str,
        resolution: PendingStartResolution<'_>,
        replacement: Option<StoredPendingStart>,
    ) -> Result<(), CoreError> {
        let Some(mut stored) = self.store.load().map_err(|_| CoreError::Storage)? else {
            return if replacement.is_some() {
                Err(CoreError::Storage)
            } else {
                Ok(())
            };
        };
        let Some(pending) = stored
            .pending_start
            .as_ref()
            .filter(|pending| pending.operation_id == operation_id)
        else {
            return if replacement.is_some() {
                Err(CoreError::Storage)
            } else {
                Ok(())
            };
        };
        if cfg!(not(target_os = "android")) {
            let issued_lease = pending.issued_lease_id.as_deref();
            // Legacy panels can release a previous warm lease before
            // allocating this Start's lease, even in another layer.
            let legacy_warm_cleanup = pending.recovery_contract_version == Some(2)
                && matches!(
                    resolution,
                    PendingStartResolution::Cancelled {
                        invalidated_lease_ids: None,
                        ..
                    } | PendingStartResolution::Cancelled {
                        previous_warm_releases_unknown: true,
                        ..
                    }
                );
            let unknown_cancelled_lease = pending.recovery_contract_version == Some(2)
                && issued_lease.is_none()
                && matches!(
                    resolution,
                    PendingStartResolution::Cancelled {
                        lease_id: None,
                        invalidated_lease_ids: None,
                        ..
                    }
                );
            let (unadmitted_lease, terminal_lease, invalidated_lease_ids) = match resolution {
                PendingStartResolution::Admitted(lease_id) => (
                    issued_lease.filter(|issued| *issued != lease_id),
                    None,
                    &[][..],
                ),
                PendingStartResolution::Retired(terminal_lease) => (
                    issued_lease,
                    terminal_lease.filter(|_| pending.recovery_contract_version != Some(2)),
                    &[][..],
                ),
                PendingStartResolution::Cancelled {
                    lease_id,
                    invalidated_lease_ids,
                    ..
                } => (
                    issued_lease,
                    lease_id,
                    invalidated_lease_ids.unwrap_or_default(),
                ),
            };
            // Retire unaccepted configuration in the same write as its Start
            // journal so offline Start cannot mistake it for an admitted lease.
            for (cached, pinned) in [
                (&mut stored.saved_connection, false),
                (&mut stored.pinned_connection, true),
            ] {
                if cached.as_ref().is_some_and(|cached| {
                    let lease = Some(cached.lease_id.as_str());
                    lease == unadmitted_lease
                        || lease == terminal_lease
                        || invalidated_lease_ids.contains(&cached.lease_id)
                        || (legacy_warm_cleanup && cached.kind == StoredConnectionKind::DynamicWarm)
                        || (unknown_cancelled_lease && cached.layer == pending.layer)
                }) {
                    Self::discard_start_configuration(cached, pinned, invalidated_lease_ids);
                }
            }
        }
        stored.pending_start = replacement;
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        self.pending_start_active
            .store(stored.pending_start.is_some(), Ordering::SeqCst);
        Ok(())
    }

    fn pending_cancel_operation_id(
        &self,
        expected: &mut StoredPendingStart,
        lease_id: Option<&str>,
    ) -> Result<String, CoreError> {
        #[cfg(not(target_os = "android"))]
        self.check_transition_stop_write()?;
        let mut stored = self.load_runtime()?;
        if stored.pending_start.as_ref() != Some(expected) {
            return Err(unresolved_start_operation_error());
        }
        let mut updated = expected.clone();
        let mut changed = updated.cancel_operation_id.is_none();
        let cancel_operation_id = updated
            .cancel_operation_id
            .get_or_insert_with(|| Uuid::new_v4().to_string())
            .clone();
        #[cfg(not(target_os = "android"))]
        if let Some(lease_id) = lease_id.filter(|_| {
            updated.recovery_contract_version == Some(2) && updated.issued_lease_id.is_none()
        }) {
            updated.issued_lease_id = Some(lease_id.to_string());
            changed = true;
        }
        if updated.recovery_contract_version == Some(2)
            || (cfg!(not(target_os = "android")) && lease_id.is_some())
        {
            let issued_lease_id = updated.issued_lease_id.as_deref();
            for (cache, pinned) in [
                (&mut stored.saved_connection, false),
                (&mut stored.pinned_connection, true),
            ] {
                if cache.as_ref().is_some_and(|cached| {
                    let cached_lease_id = Some(cached.lease_id.as_str());
                    if lease_id.is_some() || issued_lease_id.is_some() {
                        return cached_lease_id == lease_id || cached_lease_id == issued_lease_id;
                    }
                    // The pending Start blocks offline use until the panel
                    // identifies which cached peers must be retired.
                    cfg!(target_os = "android") && cached.layer == updated.layer
                }) {
                    Self::discard_start_configuration(cache, pinned, &[]);
                    changed = true;
                }
            }
        }
        if changed {
            stored.pending_start = Some(updated.clone());
            self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        }
        // Advance only after persisting cancellation and cache invalidation
        // together, including repair of an older partially persisted intent.
        *expected = updated;
        Ok(cancel_operation_id)
    }

    #[cfg(not(target_os = "android"))]
    fn pending_stalled_stop_identity(
        &self,
        lease_id: &str,
    ) -> Result<StoredPendingStalledStop, CoreError> {
        let mut stored = self.load_runtime()?;
        if let Some(pending) = stored.pending_stalled_stop.as_ref() {
            let expected_fingerprint =
                connection_intent::stalled_stop_request_fingerprint_v1(lease_id);
            if pending.lease_id != lease_id
                || pending.contract_version != 1
                || pending.request_fingerprint != expected_fingerprint
            {
                return Err(CoreError::Storage);
            }
            return Ok(pending.clone());
        }
        let pending = StoredPendingStalledStop {
            operation_id: Uuid::new_v4().to_string(),
            lease_id: lease_id.to_string(),
            contract_version: 1,
            request_fingerprint: connection_intent::stalled_stop_request_fingerprint_v1(lease_id),
        };
        stored.pending_stalled_stop = Some(pending.clone());
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        Ok(pending)
    }

    fn pending_compensation_stop_identity(
        &self,
        lease_id: &str,
        accept_warm: bool,
        failure_code: Option<&str>,
        redundant_session_id: Option<&str>,
    ) -> Result<StoredPendingCompensationStop, CoreError> {
        self.pending_panel_stop_identity(
            lease_id,
            accept_warm,
            failure_code,
            redundant_session_id,
            StopJournalOptions::default(),
        )
    }

    fn pending_projected_stop_identity(
        &self,
        connection: &Connection,
        accept_warm: bool,
        inferred_release: bool,
    ) -> Result<StoredPendingCompensationStop, CoreError> {
        self.pending_projected_stop_identity_with_reason(
            connection,
            accept_warm,
            inferred_release,
            None,
        )
    }

    fn pending_projected_stop_identity_with_reason(
        &self,
        connection: &Connection,
        accept_warm: bool,
        inferred_release: bool,
        failure_code: Option<&str>,
    ) -> Result<StoredPendingCompensationStop, CoreError> {
        self.pending_panel_stop_identity(
            &connection.lease_id,
            accept_warm,
            failure_code,
            connection.session_id.as_deref(),
            StopJournalOptions {
                inferred_release,
                background_cleanup: cfg!(not(target_os = "android"))
                    && connection.session_id.is_some()
                    && connection.async_stop_v1,
                ..Default::default()
            },
        )
    }

    fn pending_panel_stop_identity(
        &self,
        lease_id: &str,
        accept_warm: bool,
        failure_code: Option<&str>,
        redundant_session_id: Option<&str>,
        options: StopJournalOptions<'_>,
    ) -> Result<StoredPendingCompensationStop, CoreError> {
        if redundant_session_id.is_some_and(str::is_empty) {
            return Err(CoreError::Storage);
        }
        let recovery_contract_version = redundant_session_id.map(|_| 2);
        let mut stored = self.load_runtime()?;
        if let Some(pending) = stored.pending_compensation_stop.as_ref() {
            if pending.lease_id != lease_id
                || pending.recovery_contract_version != recovery_contract_version
                || pending.redundant_session_id.as_deref() != redundant_session_id
                || pending.accept_warm != accept_warm
                || pending.failure_code.as_deref() != failure_code
            {
                return Err(CoreError::Storage);
            }
            return Ok(pending.clone());
        }
        if let Some(start) = stored
            .pending_start
            .as_ref()
            .filter(|start| options.start_operation_id == Some(start.operation_id.as_str()))
        {
            // A legacy Start response cannot identify the warm lease it
            // displaced. Seal cache invalidation together with the Stop.
            let legacy_warm_cleanup = start.recovery_contract_version == Some(2)
                && redundant_session_id.is_some()
                && options.invalidated_lease_ids.is_none();
            let invalidated_lease_ids = options.invalidated_lease_ids.unwrap_or_default();
            for (cached, pinned) in [
                (&mut stored.saved_connection, false),
                (&mut stored.pinned_connection, true),
            ] {
                if cached.as_ref().is_some_and(|cached| {
                    cached.lease_id == lease_id
                        || start.issued_lease_id.as_deref() == Some(cached.lease_id.as_str())
                        || invalidated_lease_ids.contains(&cached.lease_id)
                        || (legacy_warm_cleanup && cached.kind == StoredConnectionKind::DynamicWarm)
                }) {
                    Self::discard_start_configuration(cached, pinned, invalidated_lease_ids);
                }
            }
        }
        // Freeze the singleton's retention decision before the first send.
        // Bootstrap can replace the cached lease while its Stop is in flight.
        let accept_warm = if options.background_cleanup
            && stored.desktop_redundancy.is_none()
            && options.start_operation_id.is_none()
            && !options.inferred_release
        {
            accept_warm && stored.saved_connection.iter().chain(&stored.pinned_connection).any(|saved| {
                saved.lease_id == lease_id && matches!(&saved.kind,
                    StoredConnectionKind::SessionOnly(id) if redundant_session_id == Some(id.as_str()))
            })
        } else {
            accept_warm
        };
        let pending = StoredPendingCompensationStop {
            restore_killswitch_off: options.restore_killswitch_off,
            background_cleanup: options.background_cleanup,
            start_operation_id: options.start_operation_id.map(str::to_string),
            inferred_release: options.inferred_release,
            operation_id: Uuid::new_v4().to_string(),
            lease_id: lease_id.to_string(),
            recovery_contract_version,
            redundant_session_id: redundant_session_id.map(str::to_string),
            accept_warm,
            failure_code: failure_code.map(str::to_string),
        };
        stored.pending_compensation_stop = Some(pending.clone());
        if self.store.save(&stored).is_err()
            && self.store.load().ok().flatten().as_ref() != Some(&stored)
        {
            return Err(CoreError::Storage);
        }
        Ok(pending)
    }

    fn migrate_legacy_pending_compensation_stop(
        &self,
        mut pending: StoredPendingCompensationStop,
        current: Option<&Connection>,
    ) -> Result<StoredPendingCompensationStop, CoreError> {
        if pending.inferred_release
            || pending.background_cleanup
            || pending.accept_warm
            || !matches!(
                pending.failure_code.as_deref(),
                None | Some("tunnel_handshake_timeout")
            )
        {
            return Ok(pending);
        }
        let mut stored = self.load_runtime()?;
        if stored
            .desktop_redundancy
            .as_ref()
            .is_some_and(|pair| pair.stop.is_some())
        {
            // A new desktop stop seals retention in the operation payload.
            // Legacy response-acceptance migration must never change it.
            return Ok(pending);
        }
        let accepts_warm = current
            .map(stored_connection_accepts_warm)
            .unwrap_or_else(|| {
                stored
                    .saved_connection
                    .as_ref()
                    .into_iter()
                    .chain(stored.pinned_connection.as_ref())
                    .find(|connection| connection.lease_id == pending.lease_id)
                    .is_some_and(|connection| connection.kind != StoredConnectionKind::Fixed)
            });
        if !accepts_warm {
            return Ok(pending);
        }
        let stored_pending = stored
            .pending_compensation_stop
            .as_mut()
            .filter(|stored_pending| {
                stored_pending.operation_id == pending.operation_id
                    && stored_pending.lease_id == pending.lease_id
                    && stored_pending.failure_code == pending.failure_code
            })
            .ok_or(CoreError::Storage)?;
        stored_pending.accept_warm = true;
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        pending.accept_warm = true;
        Ok(pending)
    }

    // Cancelling a reissued Stray session discards the tunnel configuration.
    // An existing pin survives unless the panel explicitly invalidated it.
    fn discard_start_configuration(
        cached: &mut Option<StoredConnection>,
        pinned: bool,
        invalidated: &[String],
    ) {
        if let Some(pin) = cached.as_mut().filter(|pin| {
            pinned
                && matches!(
                    pin.kind,
                    StoredConnectionKind::SessionOnly(_) | StoredConnectionKind::PinReference
                )
                && !invalidated.contains(&pin.lease_id)
        }) {
            pin.kind = StoredConnectionKind::PinReference;
            pin.configuration.clear();
        } else {
            *cached = None;
        }
    }

    fn retire_base_configuration(
        stored: &mut nelomai_client_storage::RuntimeStateV1,
        session_id: &str,
        lease_id: &str,
        confirmed_pin: Option<bool>,
    ) {
        let retired = |saved: &StoredConnection| {
            saved.lease_id == lease_id
                && matches!(&saved.kind, StoredConnectionKind::SessionOnly(id) if id == session_id)
        };
        if stored.saved_connection.as_ref().is_some_and(retired) {
            let saved = stored.saved_connection.take();
            // Pin may have committed before Stop while its reply is still
            // in flight. Only the exact stopped session can supply the ID.
            if confirmed_pin == Some(true) && stored.pinned_connection.is_none() {
                stored.pinned_connection = saved;
            }
        }
        if stored.pinned_connection.as_ref().is_some_and(retired) {
            Self::discard_start_configuration(
                &mut stored.pinned_connection,
                confirmed_pin != Some(false),
                &[],
            );
        }
    }

    fn clear_pending_compensation_stop(
        &self,
        operation_id: &str,
        lease_id: &str,
    ) -> Result<(), CoreError> {
        let mut stored = self.load_runtime()?;
        if stored
            .pending_compensation_stop
            .as_ref()
            .is_some_and(|pending| {
                pending.operation_id == operation_id && pending.lease_id == lease_id
            })
        {
            let session_id = stored
                .pending_compensation_stop
                .as_ref()
                .and_then(|pending| pending.redundant_session_id.as_deref());
            if session_id.is_some()
                && stored
                    .desktop_redundancy
                    .as_ref()
                    .is_some_and(|pair| Some(pair.session.session_id.as_str()) == session_id)
            {
                stored.desktop_redundancy = None;
            } else if let Some(id) = session_id.map(str::to_owned) {
                Self::retire_base_configuration(&mut stored, &id, lease_id, None);
            }
            stored.pending_compensation_stop = None;
            self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        }
        Ok(())
    }

    fn record_accepted_stop(
        &self,
        before: &nelomai_client_storage::RuntimeStateV1,
        pending: &StoredPendingCompensationStop,
        response: &ConnectionOperationResponse,
    ) -> Result<bool, CoreError> {
        // The panel now owns cleanup. Remove the stopped pair and its offline
        // configuration atomically, without clearing a different auth scope.
        let mut current = self.load_runtime()?;
        if current.auth_scope != before.auth_scope
            || current.pending_compensation_stop.as_ref() != Some(pending)
            || current.desktop_redundancy != before.desktop_redundancy
            || current.pending_start != before.pending_start
        {
            return Err(CoreError::Storage);
        }
        let pair = before.desktop_redundancy.as_ref();
        let start_operation_id = pair
            .map(|pair| pair.start_operation_id.as_str())
            .or(pending.start_operation_id.as_deref());
        let retire_start = current.pending_start.as_ref().is_some_and(|start| {
            if let Some(id) = start_operation_id {
                return id == start.operation_id;
            }
            // The final admission write may have failed after native Start.
            // A lease can be reissued, so require its saved session as well.
            start.recovery_contract_version == Some(2)
                && start.reserve_enabled == Some(false)
                && start.native_start_attempted == Some(true)
                && start.issued_lease_id.as_ref() == Some(&pending.lease_id)
                && current
                    .saved_connection
                    .iter()
                    .chain(&current.pinned_connection)
                    .any(|saved| {
                        saved.lease_id == pending.lease_id
                            && matches!(&saved.kind, StoredConnectionKind::SessionOnly(id)
                            if pending.redundant_session_id.as_ref() == Some(id))
                    })
        });
        let retired_lease = |lease_id: &str| {
            lease_id == pending.lease_id
                || pair.is_some_and(|pair| {
                    pair.connection.lease_id == lease_id
                        || pair
                            .session
                            .standby
                            .as_ref()
                            .is_some_and(|member| member.connection.lease_id == lease_id)
                        || pair.stop.as_ref().is_some_and(|frozen| {
                            frozen
                                .committed_leases
                                .iter()
                                .flatten()
                                .any(|id| id == lease_id)
                        })
                        || pair
                            .candidate
                            .as_ref()
                            .is_some_and(|candidate| candidate.connection.lease_id == lease_id)
                })
                || retire_start
                    && before
                        .pending_start
                        .as_ref()
                        .and_then(|start| start.issued_lease_id.as_deref())
                        == Some(lease_id)
        };
        if let Some(id) = pending
            .redundant_session_id
            .as_deref()
            .filter(|_| pair.is_none())
        {
            Self::retire_base_configuration(
                &mut current,
                id,
                &pending.lease_id,
                Some(response.connection.pinned),
            );
        }
        for cached in [
            &mut current.saved_connection,
            &mut current.pinned_connection,
        ] {
            if cached.as_ref().is_some_and(|saved| {
                !matches!(
                    saved.kind,
                    StoredConnectionKind::SessionOnly(_) | StoredConnectionKind::PinReference
                ) && retired_lease(&saved.lease_id)
            }) {
                *cached = None;
            }
        }
        if retire_start {
            current.pending_start = None;
        }
        current.pending_compensation_stop = None;
        current.desktop_redundancy = None;
        if self.store.save(&current).is_err()
            && self.store.load().ok().flatten().as_ref() != Some(&current)
        {
            // The exact Stop has already closed locally and been accepted by
            // the panel. Keep its presentation out of Stopping even when the
            // write may have committed: a missing journal must not let the
            // worker infer a Stop from a successor's connection projection.
            // If the journal survived, it still blocks Start and replays.
            return Ok(false);
        }
        if retire_start {
            self.pending_start_active.store(false, Ordering::SeqCst);
        }
        self.clear_offline_connection_quarantine(&pending.lease_id);
        self.logger.record(CoreLogEvent {
            kind: "connection.stop_accepted",
            operation_id: Some(pending.operation_id.clone()),
            request_id: Some(response.request_id.clone()),
            code: None,
        });
        Ok(true)
    }

    #[cfg(not(target_os = "android"))]
    fn retire_dynamic_stalled_stop(
        &self,
        operation_id: &str,
        lease_id: &str,
    ) -> Result<(), CoreError> {
        let mut stored = self.load_runtime()?;
        if stored.pending_stalled_stop.as_ref().is_some_and(|pending| {
            pending.operation_id != operation_id || pending.lease_id != lease_id
        }) {
            return Err(CoreError::Storage);
        }
        let cached = stored.saved_connection.as_ref().is_some_and(|saved| {
            saved.lease_id == lease_id && saved.kind == StoredConnectionKind::DynamicWarm
        });
        if stored.pending_stalled_stop.is_some() || cached {
            stored.pending_stalled_stop = None;
            if cached {
                stored.saved_connection = None;
            }
            self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        }
        self.clear_offline_connection_quarantine(lease_id);
        Ok(())
    }

    async fn begin_recovery_episode(&self, connection: &Connection, options: ConnectOptions) {
        let mut active = self.active_recovery_episode.lock().await;
        if let Some(episode) = active
            .as_mut()
            .filter(|episode| episode.metrics.session_id == connection.lease_id)
        {
            episode.options = options;
            episode.armed = true;
            return;
        }
        *active = Some(ActiveRecoveryEpisode {
            metrics: ConnectionMetricsContext {
                traffic_session_id: connection.session_id.clone(),
                session_id: connection.lease_id.clone(),
                layer: connection.layer,
                probe_url: connection.probe_url.clone(),
            },
            options,
            armed: true,
            #[cfg(not(target_os = "android"))]
            stop_operation_id: Uuid::new_v4().to_string(),
            local_restart: None,
        });
    }

    fn reconcile_handshake_timeout_storage(
        &self,
        operation_id: &str,
        connection: &Connection,
    ) -> Result<(), CoreError> {
        let result = (|| {
            let Some(mut stored) = self.store.load().map_err(|_| CoreError::Storage)? else {
                return Ok(());
            };
            if stored
                .pending_start
                .as_ref()
                .is_some_and(|pending| pending.operation_id == operation_id)
            {
                stored.pending_start = None;
            }
            if connection.pinned {
                let retry_not_before = current_unix_timestamp()
                    .saturating_add(PINNED_HANDSHAKE_RETRY_COOLDOWN_SECONDS);
                for saved in [
                    stored.saved_connection.as_mut(),
                    stored.pinned_connection.as_mut(),
                ]
                .into_iter()
                .flatten()
                {
                    if saved.lease_id == connection.lease_id
                        && saved.kind == StoredConnectionKind::Pinned
                    {
                        saved.valid_until_unix = Some(retry_not_before);
                    }
                }
            } else if stored
                .saved_connection
                .as_ref()
                .is_some_and(|saved| saved.lease_id == connection.lease_id)
            {
                stored.saved_connection = None;
            }
            self.store.save(&stored).map_err(|_| CoreError::Storage)
        })();
        match result {
            Ok(()) => self.clear_offline_connection_quarantine(&connection.lease_id),
            Err(_) => self.quarantine_offline_connection(&connection.lease_id),
        }
        result
    }

    fn reconcile_pending_handshake_timeout_storage(
        &self,
        connection: &Connection,
    ) -> Result<(), CoreError> {
        let pending_operation_id = self
            .load_runtime()?
            .pending_start
            .map(|pending| pending.operation_id)
            .unwrap_or_default();
        self.reconcile_handshake_timeout_storage(&pending_operation_id, connection)
    }

    fn replace_pending_start_operation(
        &self,
        previous_operation_id: &str,
        replacement_operation_id: &str,
        require_warm_lookup: bool,
    ) -> Result<bool, CoreError> {
        let Some(mut stored) = self.store.load().map_err(|_| CoreError::Storage)? else {
            return Err(CoreError::Storage);
        };
        let Some(pending) = stored
            .pending_start
            .as_mut()
            .filter(|pending| pending.operation_id == previous_operation_id)
        else {
            return Err(CoreError::Storage);
        };
        // V1 uses the warm lease ID for ordinary quick reconnect. Promotion
        // to a pair can retire its journal while retaining the same lease.
        // Replace only that rejected lookup, never an issued or cancelled Start.
        if require_warm_lookup {
            if pending.cancel_operation_id.is_some()
                || pending.issued_lease_id.is_some()
                || pending.native_start_attempted != Some(false)
                || !stored.saved_connection.as_ref().is_some_and(|saved| {
                    saved.kind == StoredConnectionKind::DynamicWarm
                        && saved.lease_id == previous_operation_id
                        && saved.layer == pending.layer
                        && saved.tic_connection_mode == pending.tic_connection_mode
                        && saved.route_mode == pending.route_mode
                        && saved.egress_mode == pending.egress_mode
                })
            {
                return Ok(false);
            }
            stored.saved_connection = None;
        }
        #[cfg(not(target_os = "android"))]
        if let Some(lease_id) = pending.issued_lease_id.take() {
            for cache in [&mut stored.saved_connection, &mut stored.pinned_connection] {
                if cache
                    .as_ref()
                    .is_some_and(|cached| cached.lease_id == lease_id)
                {
                    *cache = None;
                }
            }
        }
        pending.operation_id = replacement_operation_id.to_string();
        pending.cancel_operation_id = None;
        pending.refresh_probes_on_retry = false;
        pending.native_start_attempted = cfg!(not(target_os = "android")).then_some(false);
        if self.store.save(&stored).is_err() {
            #[cfg(not(target_os = "android"))]
            let _ = self.clear_pending_start(replacement_operation_id);
            return Err(CoreError::Storage);
        }
        Ok(true)
    }

    async fn ensure_awg3_handshake(
        &self,
        operation_id: &str,
        request_id: Option<&str>,
        cancel_epoch: StartCancellationEpoch,
        #[cfg(target_os = "macos")] accepted_wake: Option<&MacosStartWake>,
    ) -> Result<(), CoreError> {
        #[cfg(target_os = "macos")]
        if let Some(initial) = accepted_wake {
            let mut renewed = None;
            loop {
                let wake = renewed.as_ref().unwrap_or(initial);
                if wake.allows_start() {
                    let result = self
                        .ensure_awg3_handshake_guarded(
                            operation_id,
                            request_id,
                            cancel_epoch,
                            &|| wake.allows_start(),
                            Some(wake),
                        )
                        .await;
                    self.ensure_start_not_cancelled(cancel_epoch)?;
                    if wake.allows_start() && !matches!(result, Err(CoreError::RecoveryDeferred)) {
                        return result;
                    }
                }
                // Keep Connecting and the original Start journal until this
                // tunnel can be verified. Explicit Stop wakes this wait.
                self.await_with_start_cancellation(
                    Some(cancel_epoch),
                    tokio::time::sleep(Duration::from_secs(1)),
                )
                .await?;
                renewed = initial
                    .handshake_wake
                    .as_ref()
                    .and_then(|current| current());
            }
        }
        self.ensure_awg3_handshake_guarded(
            operation_id,
            request_id,
            cancel_epoch,
            &|| true,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    async fn ensure_awg3_handshake_guarded(
        &self,
        operation_id: &str,
        request_id: Option<&str>,
        cancel_epoch: StartCancellationEpoch,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<(), CoreError> {
        let handshake_started = Instant::now();
        let event = |kind, code| CoreLogEvent {
            kind,
            operation_id: Some(operation_id.to_string()),
            request_id: request_id.map(str::to_string),
            code,
        };
        let mut initial_metrics_error = None;
        let handshake_outcome = match self
            .wait_for_handshake(INITIAL_HANDSHAKE_TIMEOUT, Some(cancel_epoch))
            .await
        {
            Ok(outcome) => outcome,
            Err(CoreError::StartCancelled) => return Err(CoreError::StartCancelled),
            Err(metrics_error) => {
                self.logger.record(event(
                    "connection.handshake_metrics_failed",
                    Some(metrics_error.to_string()),
                ));
                if !self
                    .tunnel_is_running_after_metrics_failure(Some(cancel_epoch))
                    .await?
                {
                    return Err(metrics_error);
                }
                initial_metrics_error = Some(metrics_error);
                HandshakeWaitOutcome::TimedOut
            }
        };
        match handshake_outcome {
            HandshakeWaitOutcome::Established => {
                self.logger.record_timed(
                    event("connection.handshake_established", None),
                    elapsed_millis(handshake_started),
                );
                return Ok(());
            }
            HandshakeWaitOutcome::MetricsUnsupported => {
                self.logger.record(event(
                    "connection.handshake_gate_skipped",
                    Some("metrics_unsupported".to_string()),
                ));
                return Ok(());
            }
            HandshakeWaitOutcome::TimedOut if initial_metrics_error.is_none() => {
                self.logger.record_timed(
                    event(
                        "connection.handshake_wait_timed_out",
                        Some("initial".to_string()),
                    ),
                    elapsed_millis(handshake_started),
                )
            }
            HandshakeWaitOutcome::TimedOut => {}
        }

        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let mut rebind_error = None;
        let rebound = match self
            .rebind_udp_with_deadline(
                cancel_epoch,
                UDP_REBIND_TIMEOUT,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await
        {
            Ok(rebound) => rebound,
            Err(CoreError::StartCancelled) => return Err(CoreError::StartCancelled),
            Err(error) => {
                self.logger.record(event(
                    "connection.udp_rebind_failed",
                    Some(error.to_string()),
                ));
                rebind_error = Some(error);
                false
            }
        };
        if rebound {
            self.logger.record(event("connection.udp_rebound", None));
        }
        let rebound_started = Instant::now();
        let recovered = if rebound {
            match self
                .wait_for_handshake(POST_REBIND_HANDSHAKE_TIMEOUT, Some(cancel_epoch))
                .await
            {
                Ok(HandshakeWaitOutcome::Established) => true,
                Ok(HandshakeWaitOutcome::TimedOut) => false,
                Ok(HandshakeWaitOutcome::MetricsUnsupported) => {
                    self.logger.record(event(
                        "connection.handshake_gate_skipped",
                        Some("metrics_unsupported_after_rebind".to_string()),
                    ));
                    return Ok(());
                }
                Err(CoreError::StartCancelled) => return Err(CoreError::StartCancelled),
                Err(metrics_error) => {
                    self.logger.record(event(
                        "connection.handshake_metrics_failed",
                        Some(metrics_error.to_string()),
                    ));
                    return Err(metrics_error);
                }
            }
        } else {
            false
        };
        if recovered {
            self.logger.record_timed(
                event("connection.handshake_recovered", None),
                elapsed_millis(rebound_started),
            );
            return Ok(());
        }

        if let Some(error) = rebind_error {
            self.logger.record_timed(
                event("connection.handshake_failed", Some(error.to_string())),
                elapsed_millis(handshake_started),
            );
            return Err(error);
        }
        if !rebound {
            if let Some(error) = initial_metrics_error {
                self.logger.record_timed(
                    event("connection.handshake_failed", Some(error.to_string())),
                    elapsed_millis(handshake_started),
                );
                return Err(error);
            }
        }

        self.logger.record_timed(
            event(
                "connection.handshake_failed",
                Some("tunnel_handshake_timeout".to_string()),
            ),
            elapsed_millis(handshake_started),
        );
        Err(CoreError::Tunnel("tunnel_handshake_timeout".to_string()))
    }

    async fn rebind_udp_with_deadline(
        &self,
        cancel_epoch: StartCancellationEpoch,
        timeout: Duration,
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<bool, CoreError> {
        let deadline = tokio::time::Instant::now() + timeout;
        #[cfg(target_os = "macos")]
        let rebind = {
            // The Core waiter can be dropped before a blocking IPC worker
            // reaches the native engine. Carry the deadline and cancellation
            // authority with the request up to its final dispatch check.
            let start_epoch = self.start_cancel_epoch.clone();
            let stop_gate = self.local_stop_gate.clone();
            let guard =
                nelomai_client_tunnel::StallRebindGuard::new(deadline.into_std(), move || {
                    start_is_current(&stop_gate, &start_epoch, cancel_epoch)
                });
            let guard = match wake_scope {
                Some(wake) => guard.with_wake(self.stalled_start_guard(cancel_epoch, Some(wake))),
                None => guard,
            };
            self.tunnel.rebind_udp_for_stall(guard)
        };
        #[cfg(not(target_os = "macos"))]
        let rebind = self.tunnel.rebind_udp();
        let result = self
            .await_with_start_cancellation(
                Some(cancel_epoch),
                tokio::time::timeout_at(deadline, rebind),
            )
            .await?;
        match result {
            Ok(result) if !cfg!(target_os = "macos") || tokio::time::Instant::now() < deadline => {
                Ok(result?)
            }
            _ => Err(CoreError::Tunnel("udp_rebind_timeout".into())),
        }
    }

    async fn tunnel_is_running_after_metrics_failure(
        &self,
        cancel_epoch: Option<StartCancellationEpoch>,
    ) -> Result<bool, CoreError> {
        Ok(matches!(
            self.await_with_start_cancellation(
                cancel_epoch,
                tokio::time::timeout(HANDSHAKE_STATUS_TIMEOUT, self.tunnel.status()),
            )
            .await?,
            Ok(Ok(TunnelStatus::Running))
        ))
    }

    async fn wait_for_handshake(
        &self,
        timeout: Duration,
        cancel_epoch: Option<StartCancellationEpoch>,
    ) -> Result<HandshakeWaitOutcome, CoreError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_metrics_error = None;
        loop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let metrics = match self
                .await_with_start_cancellation(
                    cancel_epoch,
                    tokio::time::timeout_at(deadline, self.tunnel.metrics(false)),
                )
                .await?
            {
                Ok(metrics) => metrics,
                Err(_) => {
                    last_metrics_error =
                        Some(CoreError::Tunnel("tunnel_metrics_timeout".to_string()));
                    break;
                }
            };
            match metrics {
                Ok(Some(metrics))
                    if metrics
                        .latest_handshake_epoch_millis
                        .is_some_and(|timestamp| timestamp > 0) =>
                {
                    return Ok(HandshakeWaitOutcome::Established);
                }
                Ok(Some(_)) => {
                    last_metrics_error = None;
                }
                Ok(None) => return Ok(HandshakeWaitOutcome::MetricsUnsupported),
                Err(TunnelError::Backend(code))
                    if matches!(
                        code.as_str(),
                        "metrics_unavailable" | "metrics_not_supported"
                    ) =>
                {
                    return Ok(HandshakeWaitOutcome::MetricsUnsupported);
                }
                Err(error) => last_metrics_error = Some(CoreError::from(error)),
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            self.await_with_start_cancellation(
                cancel_epoch,
                tokio::time::sleep(
                    HANDSHAKE_POLL_INTERVAL
                        .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
                ),
            )
            .await?;
        }
        if let Some(error) = last_metrics_error {
            Err(error)
        } else {
            Ok(HandshakeWaitOutcome::TimedOut)
        }
    }

    /// Wait for work that can be dropped when a Start is cancelled, such as
    /// an HTTP request. Owner IPC exchanges must finish before this wait.
    pub async fn await_with_start_cancellation<Output, F>(
        &self,
        cancel_epoch: Option<StartCancellationEpoch>,
        future: F,
    ) -> Result<Output, CoreError>
    where
        F: Future<Output = Output>,
    {
        let Some(cancel_epoch) = cancel_epoch else {
            return Ok(future.await);
        };
        self.await_while_current(future, || self.ensure_start_not_cancelled(cancel_epoch))
            .await
    }

    async fn await_while_current<Output>(
        &self,
        future: impl Future<Output = Output>,
        check: impl Fn() -> Result<(), CoreError>,
    ) -> Result<Output, CoreError> {
        tokio::pin!(future);
        loop {
            let notified = self.start_retry_wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            check()?;
            tokio::select! {
                output = &mut future => {
                    check()?;
                    return Ok(output);
                }
                _ = &mut notified => {}
            }
        }
    }

    async fn compensate_failed_start(
        &self,
        context: FailedStartContext<'_>,
        stage: FailedStartStage,
        error: &CoreError,
    ) -> Result<(), CoreError> {
        self.compensate_failed_start_with_killswitch(context, stage, error, context.start_guard)
            .await
    }

    async fn compensate_failed_start_with_killswitch(
        &self,
        context: FailedStartContext<'_>,
        stage: FailedStartStage,
        error: &CoreError,
        initial_killswitch: Option<StartingKillSwitch>,
    ) -> Result<(), CoreError> {
        let presentation_epoch = {
            let state = self.state.lock().await;
            // A signal-only manual cancellation still owns Connecting and its
            // cleanup presentation. An independent owner Stop owns its state.
            (self
                .ensure_start_not_cancelled(context.cancel_epoch)
                .is_ok()
                || state.phase == Phase::Connecting)
                .then(|| StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst)))
        };
        if stage.local_start_may_be_incomplete()
            && initial_killswitch.is_none()
            && self.tunnel.owns_redundant_session().await?
        {
            // Native recovery owns its whole session, including a prepared or
            // promoted replacement. An old Start reply is not user Stop and
            // must not create a competing cleanup journal or panel operation.
            return Ok(());
        }
        let FailedStartContext {
            access_token,
            connection,
            request_id,
            operation_id,
            redundant_session_id,
            async_stop_v1,
            invalidated_lease_ids,
            ..
        } = context;
        self.physical_network_change.lock().await.reset();
        let failure_code = match error {
            CoreError::Tunnel(code) if code == "tunnel_handshake_timeout" => Some(code.clone()),
            _ => None,
        };
        let mut storage_error = None;
        let accept_warm = stored_connection_accepts_warm(connection);
        let background_cleanup =
            cfg!(not(target_os = "android")) && async_stop_v1 && redundant_session_id.is_some();
        let durable_compensation = match self.pending_panel_stop_identity(
            &connection.lease_id,
            accept_warm,
            failure_code.as_deref(),
            redundant_session_id,
            StopJournalOptions {
                restore_killswitch_off: stage.local_start_may_be_incomplete()
                    && initial_killswitch == Some(StartingKillSwitch::Off),
                background_cleanup,
                start_operation_id: (cfg!(not(target_os = "android"))
                    && redundant_session_id.is_some())
                .then_some(operation_id),
                invalidated_lease_ids,
                ..Default::default()
            },
        ) {
            Ok(pending) => pending,
            Err(storage_error) => {
                let mut phase = phase_for_start_error(&storage_error);
                if stage.local_start_may_be_incomplete()
                    && !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped))
                {
                    phase = Phase::Stopping;
                }
                self.set_compensation_state(
                    CoreState {
                        phase,
                        connection: Some(connection.clone()),
                    },
                    presentation_epoch,
                )
                .await;
                self.logger.record(CoreLogEvent {
                    kind: stage.log_kind(),
                    operation_id: Some(operation_id.to_string()),
                    request_id: Some(request_id.to_string()),
                    code: Some(error.to_string()),
                });
                self.logger.record(CoreLogEvent {
                    kind: "connection.start_compensation_storage_failed",
                    operation_id: Some(operation_id.to_string()),
                    request_id: Some(request_id.to_string()),
                    code: Some(storage_error.to_string()),
                });
                return Err(storage_error);
            }
        };
        #[cfg(not(target_os = "android"))]
        let mut closed_scope = None;
        if stage.local_start_may_be_incomplete() {
            let native_stop: Result<(), CoreError> = async {
                #[cfg(not(target_os = "android"))]
                if redundant_session_id.is_some() {
                    let stored = self.load_runtime()?;
                    if let Some(pair) = stored.desktop_redundancy.as_ref() {
                        if redundant_session_id != Some(pair.session.session_id.as_str())
                            || connection.lease_id != pair.connection.lease_id
                        {
                            return Err(CoreError::Storage);
                        }
                        // A stopped dataplane is not proof that native guard,
                        // route and DNS cleanup has finished. Close only the
                        // scope persisted before this Start, even on a lost ACK.
                        let scope = desktop_redundancy::scope(pair, stored.slot)?;
                        self.close_desktop_pair(scope.clone()).await?;
                        closed_scope = Some(scope);
                        return Ok(());
                    }
                }
                #[cfg(not(target_os = "android"))]
                // Stopped alone does not acknowledge native configuration cleanup.
                if durable_compensation.restore_killswitch_off
                    || !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped))
                {
                    self.tunnel.stop_if_unowned().await?;
                }
                #[cfg(target_os = "android")]
                self.tunnel.stop_failed_start(operation_id).await?;
                Ok(())
            }
            .await;
            #[cfg(target_os = "android")]
            if native_stop.is_err() && self.tunnel.owns_redundant_session().await? {
                // Native responsibility is a handoff, even if an old attempt's
                // compensation arrived after execution moved to that owner.
                return Ok(());
            }
            let local_cleanup = match native_stop {
                Ok(()) if initial_killswitch == Some(StartingKillSwitch::Off) => {
                    release_killswitch(self.tunnel.as_ref(), Some(self.logger.as_ref()))
                        .await
                        .map_err(CoreError::from)
                }
                result => result,
            };
            if let Err(cleanup_error) = local_cleanup {
                self.set_compensation_state(
                    CoreState {
                        phase: Phase::Stopping,
                        connection: Some(connection.clone()),
                    },
                    presentation_epoch,
                )
                .await;
                if matches!(error, CoreError::StartCancelled)
                    && matches!(&cleanup_error, CoreError::Tunnel(code) if code == "redundancy_stop_pending")
                {
                    self.logger.record(CoreLogEvent {
                        kind: "connection.stop_cleanup_pending",
                        operation_id: Some(durable_compensation.operation_id),
                        request_id: None,
                        code: Some("redundancy_stop_pending".into()),
                    });
                    return Ok(());
                }
                if matches!(error, CoreError::StartCancelled) {
                    self.logger.record(CoreLogEvent {
                        kind: "connection.cancelled_start_cleanup_failed",
                        operation_id: Some(operation_id.to_string()),
                        request_id: Some(request_id.to_string()),
                        code: Some(cleanup_error.to_string()),
                    });
                } else if matches!(error, CoreError::Tunnel(code) if code == "tunnel_handshake_timeout")
                {
                    self.logger.record(CoreLogEvent {
                        kind: "connection.handshake_cleanup_failed",
                        operation_id: Some(operation_id.to_string()),
                        request_id: Some(request_id.to_string()),
                        code: Some(cleanup_error.to_string()),
                    });
                }
                self.logger.record(CoreLogEvent {
                    kind: stage.log_kind(),
                    operation_id: Some(operation_id.to_string()),
                    request_id: Some(request_id.to_string()),
                    code: Some(error.to_string()),
                });
                return Err(cleanup_error);
            }
        }
        if stage.local_start_may_be_incomplete() && self.tunnel.owns_redundant_session().await? {
            // Even a delayed Stopped reply cannot grant Core ownership of a
            // replacement. Keep any exact journal already saved for later.
            return Ok(());
        }
        let before_stop = self.load_runtime()?;
        // A foreground Stop waits for this writer. After a scoped native
        // close, hand the already durable request to the same worker as Stop.
        // Leave the pair and pending Start intact until the panel confirms.
        #[cfg(not(target_os = "android"))]
        if matches!(error, CoreError::StartCancelled)
            && stage.local_start_may_be_incomplete()
            && presentation_epoch.is_some()
            && background_cleanup
            && durable_compensation.background_cleanup
            && durable_compensation.start_operation_id.as_deref() == Some(operation_id)
            && before_stop.pending_compensation_stop.as_ref() == Some(&durable_compensation)
            && before_stop.desktop_redundancy.as_ref().is_some_and(|pair| {
                pair.stop.is_none()
                    && pair.connection.lease_id == connection.lease_id
                    && Some(pair.session.session_id.as_str()) == redundant_session_id
            })
            && closed_scope.is_some_and(|scope| {
                self.foreground_stop.lock().is_ok_and(|mut stop| {
                    if stop.waiters == 0 {
                        return false;
                    }
                    stop.confirmed = Some((durable_compensation.clone(), scope));
                    true
                })
            })
        {
            self.set_compensation_state(
                CoreState {
                    phase: Phase::Stopping,
                    connection: Some(connection.clone()),
                },
                presentation_epoch,
            )
            .await;
            self.logger.record(CoreLogEvent {
                kind: "connection.stop_cleanup_pending",
                operation_id: Some(durable_compensation.operation_id),
                request_id: None,
                code: Some("local_stop_confirmed".into()),
            });
            return Ok(());
        }
        let (connection, mut phase) = match self
            .retry_compensation_stop(
                access_token,
                &durable_compensation,
                false,
                false,
                &|| true,
                None,
            )
            .await
        {
            Ok(compensation) if compensation.stop_acceptance.is_some() => {
                let recorded =
                    self.record_accepted_stop(&before_stop, &durable_compensation, &compensation)?;
                self.set_compensation_state(
                    CoreState {
                        phase: Phase::Ready,
                        connection: None,
                    },
                    presentation_epoch,
                )
                .await;
                if !matches!(error, CoreError::StartCancelled) {
                    self.logger.record(CoreLogEvent {
                        kind: stage.log_kind(),
                        operation_id: Some(operation_id.to_string()),
                        request_id: Some(request_id.to_string()),
                        code: Some(error.to_string()),
                    });
                }
                return recorded.then_some(()).ok_or(CoreError::Storage);
            }
            Ok(compensation) => {
                let authoritative = compensation_stop_confirms_finished(
                    durable_compensation.failure_code.as_deref(),
                    durable_compensation.accept_warm,
                    compensation.connection.status,
                );
                if !authoritative {
                    let compensation_error = compensation_stop_not_terminal_error();
                    self.set_compensation_state(
                        CoreState {
                            phase: Phase::Stopping,
                            connection: Some(compensation.connection),
                        },
                        presentation_epoch,
                    )
                    .await;
                    self.logger.record(CoreLogEvent {
                        kind: "connection.start_compensation_failed",
                        operation_id: Some(durable_compensation.operation_id.clone()),
                        request_id: None,
                        code: Some(compensation_error.to_string()),
                    });
                    self.logger.record(CoreLogEvent {
                        kind: stage.log_kind(),
                        operation_id: Some(operation_id.to_string()),
                        request_id: Some(request_id.to_string()),
                        code: Some(error.to_string()),
                    });
                    return Err(compensation_error);
                }
                if matches!(error, CoreError::Tunnel(code) if code == "tunnel_handshake_timeout") {
                    storage_error = self
                        .reconcile_handshake_timeout_storage(operation_id, connection)
                        .err();
                } else {
                    storage_error =
                        storage_error.or_else(|| self.clear_pending_start(operation_id).err());
                }
                if storage_error.is_none() {
                    storage_error = self
                        .clear_pending_compensation_stop(
                            &durable_compensation.operation_id,
                            &durable_compensation.lease_id,
                        )
                        .err();
                }
                (compensation.connection, phase_for_start_error(error))
            }
            Err(compensation_error)
                if cfg!(not(target_os = "android"))
                    && compensation_stop_is_pending(&compensation_error) =>
            {
                self.set_compensation_state(
                    CoreState {
                        phase: Phase::Stopping,
                        connection: Some(connection.clone()),
                    },
                    presentation_epoch,
                )
                .await;
                self.logger.record(CoreLogEvent {
                    kind: "connection.stop_cleanup_pending",
                    operation_id: Some(durable_compensation.operation_id),
                    request_id: None,
                    code: Some(compensation_error.to_string()),
                });
                if !matches!(error, CoreError::StartCancelled) {
                    self.logger.record(CoreLogEvent {
                        kind: stage.log_kind(),
                        operation_id: Some(operation_id.to_string()),
                        request_id: Some(request_id.to_string()),
                        code: Some(error.to_string()),
                    });
                }
                return Ok(());
            }
            Err(compensation_error) => {
                self.logger.record(CoreLogEvent {
                    kind: "connection.start_compensation_failed",
                    operation_id: Some(durable_compensation.operation_id.clone()),
                    request_id: None,
                    code: Some(compensation_error.to_string()),
                });
                let phase = phase_for_start_error(&compensation_error);
                (
                    connection.clone(),
                    if phase == Phase::ServerUnavailable {
                        Phase::Stopping
                    } else {
                        phase
                    },
                )
            }
        };
        if stage.local_start_may_be_incomplete()
            && !matches!(self.tunnel.status().await, Ok(TunnelStatus::Stopped))
        {
            phase = Phase::Stopping;
        }
        self.set_compensation_state(
            CoreState {
                phase,
                connection: Some(connection),
            },
            presentation_epoch,
        )
        .await;
        self.logger.record(CoreLogEvent {
            kind: stage.log_kind(),
            operation_id: Some(operation_id.to_string()),
            request_id: Some(request_id.to_string()),
            code: Some(error.to_string()),
        });
        if let Some(storage_error) = storage_error {
            self.logger.record(CoreLogEvent {
                kind: "connection.start_compensation_storage_failed",
                operation_id: Some(operation_id.to_string()),
                request_id: Some(request_id.to_string()),
                code: Some(storage_error.to_string()),
            });
            return Err(storage_error);
        }
        Ok(())
    }

    async fn set_compensation_state(&self, next: CoreState, epoch: Option<StartCancellationEpoch>) {
        let mut state = self.state.lock().await;
        if epoch.is_some_and(|epoch| self.ensure_start_not_cancelled(epoch).is_ok()) {
            *state = next;
        }
    }

    async fn compensate_cancelled_start(
        &self,
        context: FailedStartContext<'_>,
        stage: FailedStartStage,
    ) -> CoreError {
        let cancellation_error = CoreError::StartCancelled;
        if context.async_stop_v1 && !stage.local_start_may_be_incomplete() {
            let cleanup = async {
                let mut pending = self
                    .load_runtime()?
                    .pending_start
                    .filter(|pending| {
                        pending.operation_id == context.operation_id
                            && pending.recovery_contract_version == Some(2)
                    })
                    .ok_or_else(unresolved_start_operation_error)?;
                let epoch = StartCancellationEpoch(self.start_cancel_epoch.load(Ordering::SeqCst));
                #[cfg(not(target_os = "android"))]
                if context.desktop_pair
                    && pending.cancel_operation_id.is_none()
                    && context.redundant_session_id.is_some_and(|session_id| {
                        !session_id.is_empty()
                            && context.connection.session_id.as_deref() == Some(session_id)
                    })
                {
                    // Record cancellation before IPC so a failed ownership
                    // check leaves enough state for the normal cancel replay.
                    self.pending_cancel_operation_id(
                        &mut pending,
                        Some(&context.connection.lease_id),
                    )?;
                    self.set_start_phase(Phase::Stopping, epoch).await?;
                    if pending_start_before_native_dispatch(&pending) {
                        self.prepare_pending_start_cleanup(&pending, epoch).await?;
                    } else {
                        self.ensure_pending_cleanup_scope(Some((&pending, epoch)))
                            .await?;
                    }
                    return self
                        .compensate_failed_start(
                            FailedStartContext {
                                cancel_epoch: epoch,
                                ..context
                            },
                            stage,
                            &cancellation_error,
                        )
                        .await;
                }
                let mut auth_refresh_used = false;
                self.cancel_pending_start(
                    &mut pending,
                    Some(epoch),
                    &mut auth_refresh_used,
                    Some(&context.connection.lease_id),
                )
                .await?;
                let mut state = self.state.lock().await;
                self.ensure_start_not_cancelled(epoch)?;
                if state
                    .connection
                    .as_ref()
                    .is_some_and(|current| current.lease_id == context.connection.lease_id)
                {
                    state.connection = None;
                }
                Ok::<(), CoreError>(())
            }
            .await;
            return cleanup.err().unwrap_or(cancellation_error);
        }
        let compensation_error = self
            .compensate_failed_start(context, stage, &cancellation_error)
            .await
            .err();
        compensation_error.unwrap_or(cancellation_error)
    }

    async fn reconcile_rejected_redundant_start(
        &self,
        request: &ConnectionStartRequest,
        epoch: StartCancellationEpoch,
        allowed: &(dyn Fn() -> bool + Sync),
        error_code: &str,
        replacement_id: Option<&str>,
    ) -> Result<AccessSnapshot, CoreError> {
        self.ensure_start_not_cancelled(epoch)?;
        let pending = self
            .load_runtime()?
            .pending_start
            .filter(|pending| {
                pending.operation_id == request.operation_id
                    && pending.recovery_contract_version == Some(2)
                    && pending.request_fingerprint == request.request_fingerprint
                    && pending.cancel_operation_id.is_none()
            })
            .ok_or_else(unresolved_start_operation_error)?;
        let mut auth_refresh_used = false;
        let mut reconciliation = OperationReconcileRequest {
            operation_id: pending.operation_id.clone(),
            kind: OperationKind::RedundantStart,
            contract_version: 2,
            request_fingerprint: pending
                .request_fingerprint
                .clone()
                .ok_or(CoreError::Storage)?,
            cancel_if_absent: false,
        };
        let (mut access, mut reply) = self
            .reconcile_operation(
                ReconcileScope::PendingStart(&pending, epoch),
                reconciliation.clone(),
                &mut auth_refresh_used,
                allowed,
            )
            .await?;
        let mut legacy_cancel_confirmed = false;
        let legacy_projection = error_code == "connection_no_longer_active"
            && (legacy_start_projects_only_lease(&reply)
                || legacy_cancelled_start_has_reused_lease(&reply));
        let unseen_rejection = error_code == "request_fingerprint_mismatch"
            && reply.state == OperationState::NotFound
            && reply.lease_id.is_none()
            && reply.lease_status.is_none();
        if legacy_projection || unseen_rejection {
            // A legacy lease projection can refer to a successor. A panel
            // declining unmeasured selection can reject before journaling.
            // In either case fence this exact Start before clearing it.
            let projected_lease = reply.lease_id.clone();
            reconciliation.cancel_if_absent = true;
            (access, reply) = self
                .reconcile_operation(
                    ReconcileScope::PendingStart(&pending, epoch),
                    reconciliation,
                    &mut auth_refresh_used,
                    allowed,
                )
                .await?;
            if !reply.cancel_requested {
                return Err(invalid_operation_reconcile_response());
            }
            legacy_cancel_confirmed = legacy_projection
                && legacy_cancelled_start_has_reused_lease(&reply)
                && reply.lease_id == projected_lease;
        }
        self.ensure_start_not_cancelled(epoch)?;
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        match reply.state {
            OperationState::Terminal | OperationState::Cancelled
                if legacy_cancel_confirmed
                    || reconcile_confirms_terminal_or_absent(
                        reply.lease_id.as_deref(),
                        reply.lease_status,
                        true,
                    ) => {}
            OperationState::Pending | OperationState::Applying | OperationState::Compensating => {
                return Err(unresolved_start_operation_retry_error(reply.retry_count));
            }
            _ => return Err(invalid_operation_reconcile_response()),
        }
        let resolution = PendingStartResolution::cancelled(&reply);
        let operation_id = pending.operation_id.clone();
        let replacement = replacement_id.map(|id| StoredPendingStart {
            operation_id: id.to_string(),
            issued_lease_id: None,
            native_start_attempted: Some(false),
            refresh_probes_on_retry: false,
            cancel_operation_id: None,
            ..pending
        });
        self.resolve_or_replace_pending_start(&operation_id, resolution, replacement)?;
        Ok(access)
    }

    /// Optional desktop cache validation. A slow or absent helper must
    /// neither stall Start nor authorize reuse of measurements.
    #[cfg(not(target_os = "android"))]
    pub async fn desktop_probe_network(&self) -> Option<String> {
        let read = self.tunnel.probe_network_reader()?;
        tokio::time::timeout(
            Duration::from_millis(300),
            tokio::task::spawn_blocking(read),
        )
        .await
        .ok()?
        .ok()?
        .filter(|identity| !identity.is_empty())
    }

    pub fn start_network_change_observer(&self) -> Option<watch::Receiver<()>> {
        self.start_network_changes.as_ref().map(|transport| {
            transport
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last_reset
                .clone()
        })
    }

    /// Associate a probe batch with the same network generation as its HTTP
    /// pool. A fresh cursor alone would discard an earlier handoff notification.
    pub fn prepare_probe_route(&self) -> Result<Option<MeasuredRoute>, CoreError> {
        if self.android_start_route.is_none() || self.start_network_changes.is_none() {
            return Ok(None);
        }
        Ok(self
            .refresh_start_transport(false)?
            .map(|transport| MeasuredRoute {
                id: transport.route,
                probe_id: self.android_probe_route.as_ref().and_then(|read| read()),
                changes: transport.last_reset,
                started: Instant::now(),
            }))
    }

    pub fn measured_start_route(&self) -> Option<MeasuredRoute> {
        self.android_start_route.as_ref()?;
        let mut changes = self.start_network_change_observer()?;
        // Snapshot this measurement independently of the transport pool.
        // Resetting the pool must never consume the measurement's handoff.
        changes.borrow_and_update();
        Some(MeasuredRoute {
            id: self.read_android_start_route(&changes),
            probe_id: None,
            changes,
            started: Instant::now(),
        })
    }

    pub fn measured_start_route_is_current(&self, route: &MeasuredRoute) -> bool {
        route.id.is_some()
            && (self.android_probe_route.is_none() || route.probe_id.is_some())
            && self.measurement_network_unchanged(route)
    }

    /// Validate a private copy for this attempt. Preserve the measurement age
    /// and original change cursor, including any intervening A -> B -> A.
    pub fn reuse_measured_route(&self, route: &mut MeasuredRoute) -> bool {
        if self.android_probe_route.is_some() && route.probe_id.is_some() {
            route.id = self.read_android_start_route(&route.changes);
        }
        self.measured_start_route_is_current(route)
    }

    fn measurement_network_unchanged(&self, route: &MeasuredRoute) -> bool {
        // A fresh batch can also span an address or routing change on the
        // same Android Network. An initially unknown link permits a cold
        // measurement, never a cache hit.
        route
            .probe_id
            .is_none_or(|id| self.android_probe_route.as_ref().and_then(|read| read()) == Some(id))
            && self.read_android_start_route(&route.changes) == route.id
            && !route.changes.has_changed().unwrap_or(true)
    }

    fn read_android_start_route(&self, changes: &watch::Receiver<()>) -> Option<NonZeroU64> {
        let route = self
            .android_start_route
            .as_ref()
            .and_then(|route| route())?;
        (!changes.has_changed().ok()?).then_some(route)
    }

    /// Only read-only HTTP is droppable. Owner credential requests must finish.
    /// Keep the original cursor intact for the one pre-dispatch remeasurement.
    pub async fn await_probe_read<Response>(
        &self,
        epoch: Option<StartCancellationEpoch>,
        route: Option<&MeasuredRoute>,
        read: impl Future<Output = Response>,
    ) -> Result<Response, CoreError> {
        let Some(route) = route else {
            return self.await_with_start_cancellation(epoch, read).await;
        };
        let mut available = self.android_start_network_available.clone();
        if let Some(available) = &mut available {
            available.borrow_and_update();
        }
        let mut changes = route.changes.clone();
        self.await_with_start_cancellation(epoch, async {
            tokio::pin!(read);
            loop {
                if !self.measurement_network_unchanged(route) {
                    return Err(CoreError::Api(CoreApiError::Retryable));
                }
                tokio::select! {
                    biased;
                    result = &mut read => {
                        // A response (including a 401) can arrive before the
                        // network notification. Never refresh auth for a stale GET.
                        if !self.measurement_network_unchanged(route) {
                            return Err(CoreError::Api(CoreApiError::Retryable));
                        }
                        return Ok(result);
                    }
                    _ = wait_for_start_network(&mut changes, available.as_mut()) => (),
                }
            }
        })
        .await?
    }

    pub fn prepare_android_start_transport(
        &self,
        provision_elapsed: Duration,
    ) -> Result<(), CoreError> {
        const MAX_PROVISION_POOL_IDLE: Duration = Duration::from_secs(2);
        // The preflight socket was idle while Common provisioned using its own pool.
        // After a prolonged wait, start any following mutation on a fresh socket.
        self.refresh_start_transport(provision_elapsed >= MAX_PROVISION_POOL_IDLE)
            .map(|_| ())
    }

    fn refresh_start_transport(
        &self,
        force: bool,
    ) -> Result<Option<StartNetworkTransport>, CoreError> {
        self.refresh_start_transport_with_reuse(force)
            .map(|transport| transport.map(|(transport, _)| transport))
    }

    fn refresh_start_transport_with_reuse(
        &self,
        force: bool,
    ) -> Result<Option<(StartNetworkTransport, bool)>, CoreError> {
        let Some(transport) = &self.start_network_changes else {
            self.api.reset_transport()?;
            return Ok(None);
        };
        let mut transport = transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reused = self.replace_start_transport(&mut transport, force)?;
        Ok(Some((transport.clone(), reused)))
    }

    fn prepare_android_start_send(
        &self,
        network_changes: &mut Option<watch::Receiver<()>>,
    ) -> Result<(), CoreError> {
        if self.android_start_route.is_some() {
            let transport = self.refresh_start_transport(false)?;
            if network_changes.is_some() {
                *network_changes = transport.map(|transport| transport.last_reset);
            }
        }
        Ok(())
    }

    fn replace_start_transport(
        &self,
        transport: &mut StartNetworkTransport,
        force: bool,
    ) -> Result<bool, CoreError> {
        if !force
            && transport.route.is_some()
            && self.read_android_start_route(&transport.last_reset) == transport.route
        {
            return Ok(true);
        }
        let mut next_reset = transport.last_reset.clone();
        next_reset.borrow_and_update();
        let route = self.read_android_start_route(&next_reset);
        self.api
            .reset_transport()
            .map_err(|_| CoreApiError::Retryable)?;
        // A route change during replacement must remain pending, and an
        // unknown route cannot attest which network opened the next socket.
        transport.route =
            route.filter(|route| self.read_android_start_route(&next_reset) == Some(*route));
        transport.last_reset = next_reset;
        Ok(false)
    }

    /// Wait for a foreground binding request. The cursor follows the pool
    /// across authentication refresh; only the immediate replay is one-shot.
    pub async fn await_start_binding<Response, F>(
        &self,
        cancel_epoch: StartCancellationEpoch,
        network_changes: &mut Option<watch::Receiver<()>>,
        replayed_after_handoff: &mut bool,
        retry_at: &std::sync::Mutex<Option<tokio::time::Instant>>,
        send: impl Fn() -> F,
    ) -> Result<Result<Response, CoreApiError>, CoreError>
    where
        F: Future<Output = Result<Response, CoreApiError>>,
    {
        self.ensure_start_not_cancelled(cancel_epoch)?;
        self.prepare_android_start_send(network_changes)?;
        let Some(changes) = network_changes.as_mut() else {
            return self
                .await_with_start_cancellation(Some(cancel_epoch), send())
                .await;
        };
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if changes.has_changed().unwrap_or(false) {
            self.reset_start_transport(changes)?;
        }
        if *replayed_after_handoff {
            return self
                .await_with_start_cancellation(Some(cancel_epoch), send())
                .await;
        }
        if let Some(response) = self
            .await_start_request_or_network_change(cancel_epoch, changes, send())
            .await?
        {
            return Ok(response);
        }
        let retry_at = *retry_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(retry_at) = retry_at {
            self.await_with_start_cancellation(
                Some(cancel_epoch),
                tokio::time::sleep_until(retry_at),
            )
            .await?;
        }
        self.reset_start_transport(changes)?;
        *replayed_after_handoff = true;
        self.logger.record(CoreLogEvent {
            kind: "connection.start_binding_network_replay",
            operation_id: None,
            request_id: None,
            code: None,
        });
        self.await_with_start_cancellation(Some(cancel_epoch), send())
            .await
    }

    async fn await_start_request_or_network_change<Response>(
        &self,
        cancel_epoch: StartCancellationEpoch,
        changes: &mut watch::Receiver<()>,
        send: impl Future<Output = Result<Response, CoreApiError>>,
    ) -> Result<Option<Result<Response, CoreApiError>>, CoreError> {
        let response = self
            .await_with_start_cancellation(Some(cancel_epoch), async {
                tokio::select! {
                    biased;
                    response = send => Some(response),
                    Ok(()) = changes.changed() => None,
                }
            })
            .await?;
        // A socket error can become ready on the same wake as the new route.
        // Completed replies such as Retry-After still govern the next send.
        if matches!(&response, Some(Err(CoreApiError::Retryable)))
            && changes.has_changed().unwrap_or(false)
        {
            return Ok(None);
        }
        Ok(response)
    }

    fn reset_start_transport(&self, changes: &mut watch::Receiver<()>) -> Result<(), CoreError> {
        changes.borrow_and_update();
        if let Some(transport) = self.refresh_start_transport(true)? {
            *changes = transport.last_reset;
        }
        Ok(())
    }

    // Android can withdraw A before it reports a validated B. Only wait if
    // we had a known route to lose. A device without a usable route observer
    // must still be able to start. Observe both signals before sampling.
    async fn prepare_probe_retry_route(
        &self,
        previous: Option<&MeasuredRoute>,
        changes: &mut Option<watch::Receiver<()>>,
        epoch: StartCancellationEpoch,
        grace_until: &mut Option<tokio::time::Instant>,
    ) -> Result<Option<MeasuredRoute>, CoreError> {
        let known = previous.is_some_and(|route| route.id.is_some());
        let mut available = self.android_start_network_available.clone();
        if let Some(available) = &mut available {
            available.borrow_and_update();
        }
        loop {
            self.ensure_start_not_cancelled(epoch)?;
            // Sample the route and pool together. If a change raced the reset,
            // the returned cursor still has the wakeup pending.
            let Some(mut route) = self.prepare_probe_route()? else {
                return Ok(None);
            };
            self.ensure_start_not_cancelled(epoch)?;
            if !known || route.id.is_some() {
                *changes = Some(route.changes.clone());
                return Ok(Some(route));
            }
            let deadline = *grace_until
                .get_or_insert_with(|| tokio::time::Instant::now() + START_HANDOFF_GRACE);
            if tokio::time::Instant::now() >= deadline {
                return Err(CoreApiError::Retryable.into());
            }
            // Spurious availability does not extend the budget or consume
            // the one remaining measurement. Sample once more at expiry.
            self.await_with_start_cancellation(Some(epoch), async {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => (),
                    _ = wait_for_start_network(&mut route.changes, available.as_mut()) => (),
                }
            })
            .await?;
        }
    }

    fn update_probe_start(
        &self,
        request: &mut ConnectionStartRequest,
        update: ProbeStartUpdate,
    ) -> Result<(), CoreError> {
        let mut stored = self.load_runtime()?;
        let pending = stored
            .pending_start
            .as_mut()
            .filter(|pending| {
                pending.operation_id == request.operation_id
                    && pending.request_fingerprint == request.request_fingerprint
                    && pending.recovery_contract_version == request.recovery_contract_version
                    && pending.redundancy_contract_version == request.redundancy_contract_version
                    && pending.reserve_enabled == request.reserve_enabled
                    && pending.probes == request.probes
                    && pending.issued_lease_id.is_none()
                    && pending.native_start_attempted != Some(true)
                    && pending.cancel_operation_id.is_none()
            })
            .ok_or_else(unresolved_start_operation_error)?;
        let (replacement_id, probes) = match update {
            ProbeStartUpdate::NeedsRefresh => {
                pending.refresh_probes_on_retry = true;
                return self.store.save(&stored).map_err(|_| CoreError::Storage);
            }
            ProbeStartUpdate::Retire => {
                // Only a known unsent or definitively rejected operation may be retired.
                stored.pending_start = None;
                self.store.save(&stored).map_err(|_| CoreError::Storage)?;
                self.pending_start_active.store(false, Ordering::SeqCst);
                return Ok(());
            }
            ProbeStartUpdate::Dispatch(None) => {
                pending.refresh_probes_on_retry = false;
                return self.store.save(&stored).map_err(|_| CoreError::Storage);
            }
            ProbeStartUpdate::Dispatch(Some(replacement)) => replacement,
        };
        // The fingerprint covers the selection policy, not the measurements.
        // ID and probes must survive a lost reply as one exact replay.
        pending.operation_id.clone_from(&replacement_id);
        pending.probes.clone_from(&probes);
        pending.refresh_probes_on_retry = false;
        self.store.save(&stored).map_err(|_| CoreError::Storage)?;
        request.operation_id = replacement_id;
        request.probes = probes;
        Ok(())
    }

    async fn retry_start(
        &self,
        access_token: &AccessSnapshot,
        request: &mut ConnectionStartRequest,
        retries: StartRetries<'_>,
        cancel_epoch: StartCancellationEpoch,
        mut pending_unsent: bool,
        admission: &dyn StartAdmission,
    ) -> Result<ConnectionStartResponse, CoreError> {
        let allowed = &|| admission.allows_start();
        #[cfg(any(target_os = "android", test))]
        let capture = admission.android_auth_replay().filter(|_| pending_unsent);
        let allow_internal_retry = !matches!(retries, StartRetries::Disabled);
        // A journal loaded from disk may describe an already applied Start.
        // Its measurements are immutable, even when the current route differs.
        let (mut probe_route, mut valid_until, mut dispatch_refresh, mut probe_refresh) =
            match retries {
                StartRetries::Android(refresh) if pending_unsent => (
                    refresh.measured_route,
                    refresh.valid_until,
                    Some(refresh.before_dispatch),
                    Some(refresh.after_rejection),
                ),
                StartRetries::Android(refresh) => (None, None, None, Some(refresh.after_rejection)),
                _ => (None, None, None, None),
            };
        let android_probe_retry = probe_refresh.is_some();
        let delays = if allow_internal_retry {
            self.retry_policy.delays_millis()
        } else {
            Vec::new()
        };
        let mut retry_index = 0;
        let mut access_token = access_token.clone();
        let mut refreshed = false;
        #[cfg(any(target_os = "android", test))]
        let replay_only = admission
            .android_auth_replay()
            .is_some_and(AndroidAuthReplay::interrupted);
        #[cfg(not(any(target_os = "android", test)))]
        let replay_only = false;
        let mut replaced_finished_operation = replay_only;
        let desktop_redundant =
            cfg!(not(target_os = "android")) && request.recovery_contract_version == Some(2);
        let mut network_changes =
            if allow_internal_retry && request.recovery_contract_version == Some(2) {
                self.start_network_change_observer()
            } else {
                None
            };
        let cancel_network_send = network_changes.is_some().then_some(cancel_epoch);
        let mut replayed_after_handoff = false;
        let mut replacement_probes: Option<(String, Vec<ProbeResult>)> = None;
        let mut replacement_code = None;
        let mut extra_read_until = None;
        let mut interrupted = false;
        loop {
            let may_send = allowed();
            let cancelled = self.start_cancel_epoch.load(Ordering::SeqCst) != cancel_epoch.0;
            if cancelled || !may_send {
                if pending_unsent && android_probe_retry {
                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                } else if pending_unsent {
                    self.clear_pending_start(&request.operation_id)?;
                }
                let error = if cancelled {
                    CoreError::StartCancelled
                } else {
                    CoreError::RecoveryDeferred
                };
                return Err(error);
            }
            let checking_probes = pending_unsent && android_probe_retry;
            let mut check_transport = |result: Result<(), CoreError>| {
                if result.is_err() && checking_probes {
                    // A failed reset must not leave the old route's measurements
                    // in the journal as a possible in-flight Start.
                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                }
                result
            };
            if let Some(changes) = network_changes
                .as_mut()
                .filter(|changes| changes.has_changed().unwrap_or(false))
            {
                // A route change during preflight or Retry-After invalidates
                // the idle connections before the next dispatch.
                check_transport(self.reset_start_transport(changes))?;
                self.logger.record(CoreLogEvent {
                    kind: "connection.start_network_transport_reset",
                    operation_id: Some(request.operation_id.clone()),
                    request_id: None,
                    code: None,
                });
                continue;
            }
            if self.android_start_route.is_some() {
                check_transport(self.prepare_android_start_send(&mut network_changes))?;
                if self.start_cancel_epoch.load(Ordering::SeqCst) != cancel_epoch.0 || !allowed() {
                    continue;
                }
            }
            // A route may first become available during preflight. Even on
            // an unchanged or unknown route, the measurements can expire.
            let route_changed = || match probe_route.as_ref() {
                Some(route) => !self.measurement_network_unchanged(route),
                None => self
                    .measured_start_route()
                    .is_some_and(|route| route.id.is_some()),
            };
            let mut moved = checking_probes && (interrupted || route_changed());
            let mut needs_measurement = checking_probes && (moved || probes_expired(valid_until));
            if checking_probes && !needs_measurement {
                // Commit the replay identity and measurements together, after
                // all transport and probe waits and before polling the POST.
                self.update_probe_start(
                    request,
                    ProbeStartUpdate::Dispatch(replacement_probes.take()),
                )?;
                if let Some(code) = replacement_code.take() {
                    self.logger.record(CoreLogEvent {
                        kind: "connection.start_operation_replaced",
                        operation_id: Some(request.operation_id.clone()),
                        request_id: None,
                        code: Some(code),
                    });
                }
                if self.start_cancel_epoch.load(Ordering::SeqCst) != cancel_epoch.0 || !allowed() {
                    continue;
                }
                // Expiry or a handoff can race the save. No POST was polled,
                // so mark the journal again before awaiting another measurement.
                moved = route_changed();
                needs_measurement = moved || probes_expired(valid_until);
                if needs_measurement && dispatch_refresh.is_some() {
                    self.update_probe_start(request, ProbeStartUpdate::NeedsRefresh)?;
                    // Refresh the transport on the new route before probing.
                    continue;
                }
            }
            if needs_measurement {
                // A Wi-Fi callback can invalidate the first batch and cellular
                // loss can interrupt its replacement. Only a route change may
                // spend the extra read, never expiry alone or a POST failure.
                let Some(refresh) = dispatch_refresh.as_ref().filter(|_| {
                    extra_read_until
                        .is_none_or(|until| moved && tokio::time::Instant::now() < until)
                }) else {
                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                    return Err(CoreApiError::Retryable.into());
                };
                let refresh = refresh();
                let last_read = extra_read_until.is_some();
                interrupted = false;
                if last_read {
                    dispatch_refresh = None;
                }
                let route = match self
                    .prepare_probe_retry_route(
                        probe_route.as_ref(),
                        &mut network_changes,
                        cancel_epoch,
                        &mut extra_read_until,
                    )
                    .await
                {
                    Ok(route) => route,
                    Err(error) => {
                        self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                        return Err(error);
                    }
                };
                if !allowed() {
                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                    return Err(CoreError::RecoveryDeferred);
                }
                // Share the handoff wait. Bound admission of the last read,
                // without aborting an in-flight credential refresh.
                let now = tokio::time::Instant::now();
                if last_read {
                    if extra_read_until.is_some_and(|until| now >= until) {
                        self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                        return Err(CoreApiError::Retryable.into());
                    }
                    self.logger.record(CoreLogEvent {
                        kind: "connection.start_probe_handoff_retry",
                        operation_id: Some(request.operation_id.clone()),
                        request_id: None,
                        code: None,
                    });
                } else {
                    extra_read_until.get_or_insert(now + START_HANDOFF_GRACE);
                }
                let result = refresh.await;
                let result = self.ensure_start_not_cancelled(cancel_epoch).and(result);
                let changed = network_changes
                    .as_ref()
                    .is_some_and(|c| c.has_changed().unwrap_or(true))
                    || route
                        .as_ref()
                        .is_some_and(|r| !self.measurement_network_unchanged(r));
                let (probes, until) = match result {
                    Ok(measured) if !changed => measured,
                    Ok(_) | Err(CoreError::Api(CoreApiError::Retryable))
                        if changed && !last_read =>
                    {
                        // Keep the unsent journal marker. Re-enter the admission
                        // and transport checks even if the old route returns.
                        interrupted = true;
                        probe_route = route;
                        continue;
                    }
                    other => {
                        self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                        return Err(other
                            .err()
                            .unwrap_or_else(|| CoreApiError::Retryable.into()));
                    }
                };
                replacement_probes = Some((request.operation_id.clone(), probes));
                probe_route = route;
                valid_until = until;
                continue;
            }
            // Preserve the measured route across exact replays. Only a
            // definitive rejection can authorize new measurements.
            valid_until = None;
            dispatch_refresh = None;
            pending_unsent = false;
            let mut observed_retry_at = None;
            let send = self.api.start_connection_observing_retry_after(
                &access_token,
                request,
                cancel_network_send.map(|_| &mut observed_retry_at),
            );
            let response = match network_changes.as_mut() {
                Some(changes) if !replayed_after_handoff => {
                    let response = self
                        .await_start_request_or_network_change(cancel_epoch, changes, send)
                        .await?;
                    let Some(response) = response else {
                        // The old send has been dropped. The panel may have
                        // applied it, so replay the exact durable request.
                        self.ensure_start_not_cancelled(cancel_epoch)?;
                        if !allowed() {
                            return Err(CoreError::RecoveryDeferred);
                        }
                        self.reset_start_transport(changes)?;
                        // An expired backoff budget cannot strand the last
                        // request on the retired network.
                        retry_index = (retry_index + 1).min(delays.len());
                        replayed_after_handoff = true;
                        self.logger.record(CoreLogEvent {
                            kind: "connection.start_network_replay",
                            operation_id: Some(request.operation_id.clone()),
                            request_id: None,
                            code: None,
                        });
                        if let Some(retry_at) = observed_retry_at {
                            self.await_with_start_cancellation(
                                Some(cancel_epoch),
                                tokio::time::sleep_until(retry_at),
                            )
                            .await?;
                        }
                        continue;
                    };
                    response
                }
                _ => {
                    self.await_with_start_cancellation(cancel_network_send, send)
                        .await?
                }
            };
            match response {
                Ok(response) => return Ok(response),
                Err(_) if !allowed() => return Err(CoreError::RecoveryDeferred),
                Err(CoreApiError::Unauthorized) if !refreshed => {
                    let refresh = self.refresh_access_token(&access_token).await;
                    #[cfg(any(target_os = "android", test))]
                    if let Some(replay) = capture {
                        // Only the refresh following a real Start 401 may arm this retry.
                        // A transport failure here can leave a pending native ticket.
                        if matches!(
                            &refresh,
                            Err(CoreError::AuthRecoveryRequired
                                | CoreError::Api(CoreApiError::Retryable))
                        ) {
                            if let Ok(stored) = self.read_runtime() {
                                replay.capture(&stored, &request.operation_id, &access_token);
                            }
                        }
                    }
                    access_token = refresh?;
                    refreshed = true;
                }
                Err(CoreApiError::Retryable) if retry_index < delays.len() => {
                    let delay = delays[retry_index];
                    retry_index += 1;
                    if let Some(retry_at) = observed_retry_at {
                        let local_retry_at =
                            tokio::time::Instant::now() + Duration::from_millis(delay);
                        self.await_with_start_cancellation(
                            Some(cancel_epoch),
                            tokio::time::sleep_until(retry_at.max(local_retry_at)),
                        )
                        .await?;
                    } else if let Some(mut changed) = network_changes
                        .as_ref()
                        .filter(|_| !replayed_after_handoff)
                        .cloned()
                    {
                        // Only the local transport backoff can end early.
                        // Leave the pool's cursor unread so the next dispatch refreshes it.
                        replayed_after_handoff = self
                            .await_with_start_cancellation(Some(cancel_epoch), async {
                                tokio::select! {
                                    biased;
                                    Ok(()) = changed.changed() => true,
                                    _ = tokio::time::sleep(Duration::from_millis(delay)) => false,
                                }
                            })
                            .await?;
                    } else {
                        self.wait_for_start_retry(delay, cancel_epoch).await?;
                    }
                }
                Err(error) => {
                    let code = match &error {
                        CoreApiError::Rejected { code, .. } => code.as_str(),
                        _ => "",
                    };
                    // Owner recovery may replay only the saved POST. A definite
                    // measurement rejection still retires it, even for codes
                    // otherwise classified as RetrySameOperation.
                    let measured_replay =
                        replay_only && request.tic_connection_mode == TicConnectionMode::Dynamic;
                    if (android_probe_retry || measured_replay)
                        && android_start_requires_remeasurement(code)
                    {
                        // Only the structured Start rejection settles the old send.
                        // Transport errors and handoffs above keep its exact request.
                        if let Some(refresh) = probe_refresh
                            .take()
                            .filter(|_| !replaced_finished_operation)
                        {
                            // Persist the rejection before either wait. A crash
                            // must never turn it into an ambiguous replay.
                            self.update_probe_start(request, ProbeStartUpdate::NeedsRefresh)?;
                            self.ensure_start_not_cancelled(cancel_epoch)?;
                            if let Some(retry_at) = observed_retry_at {
                                self.await_with_start_cancellation(
                                    Some(cancel_epoch),
                                    tokio::time::sleep_until(retry_at),
                                )
                                .await?;
                            } else if let CoreApiError::Rejected {
                                retry_after_seconds: Some(seconds),
                                ..
                            } = &error
                            {
                                self.wait_for_start_retry(
                                    (*seconds).min(900) * 1_000,
                                    cancel_epoch,
                                )
                                .await?;
                            }
                            // Recheck the route even if the refusal arrived together
                            // with a network change. Do not drop owner IPC on Stop:
                            // only the probe gate and HTTP work are cancellable.
                            let measured_route = match self
                                .prepare_probe_retry_route(
                                    probe_route.as_ref(),
                                    &mut network_changes,
                                    cancel_epoch,
                                    // A definitive rejection starts its own wait after Retry-After.
                                    &mut None,
                                )
                                .await
                            {
                                Ok(route) => route,
                                Err(error) => {
                                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                                    return Err(error);
                                }
                            };
                            if !allowed() {
                                self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                                return Err(CoreError::RecoveryDeferred);
                            }
                            self.ensure_start_not_cancelled(cancel_epoch)?;
                            let probes = refresh.await;
                            self.ensure_start_not_cancelled(cancel_epoch)?;
                            let (probes, until) = match probes {
                                Ok(measured) => measured,
                                Err(error) => {
                                    self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                                    return Err(error);
                                }
                            };
                            let moved_again = network_changes.as_ref().is_some_and(|changes| {
                                changes.has_changed().unwrap_or(true)
                                    || self.read_android_start_route(changes)
                                        != measured_route.as_ref().and_then(|route| route.id)
                            });
                            if !moved_again
                                && !probes_expired(until)
                                && probes.iter().any(|probe| probe.latency_ms.is_some())
                            {
                                replacement_probes = Some((Uuid::new_v4().to_string(), probes));
                                replacement_code = Some(code.to_owned());
                                valid_until = until;
                                // No further probe retry is available here.
                                probe_route = measured_route;
                                pending_unsent = true;
                                replaced_finished_operation = true;
                                // A new UUID gets one exact handoff replay. Keep the
                                // shared retry index and the spent probe budget.
                                replayed_after_handoff = false;
                                continue;
                            }
                        }
                        self.update_probe_start(request, ProbeStartUpdate::Retire)?;
                        if code != "probe_targets_unreachable" {
                            return Err(error.into());
                        }
                        return Err(CoreApiError::Rejected {
                            code: code.to_owned(),
                            message: "Ни один доступный сервер не ответил на проверку. Повторите подключение.".into(),
                            retry_after_seconds: None,
                        }.into());
                    }
                    let warm_lookup = !allow_internal_retry
                        && cfg!(not(target_os = "android"))
                        && request.recovery_contract_version == Some(1)
                        && request.tic_connection_mode == TicConnectionMode::Dynamic;
                    let replace = (allow_internal_retry || warm_lookup)
                        && !replaced_finished_operation
                        && code == "connection_no_longer_active";
                    let rejected_panel_selection = code == "request_fingerprint_mismatch"
                        && request.reserve_enabled.is_some()
                        && !request.require_measured_selection
                        && request.probes.is_empty();
                    let reconcile = desktop_redundant
                        && (matches!(code, "connection_no_longer_active" | "operation_cancelled")
                            || rejected_panel_selection);
                    if replace || reconcile {
                        let replacement_id = replace.then(|| Uuid::new_v4().to_string());
                        if reconcile {
                            access_token = self
                                .reconcile_rejected_redundant_start(
                                    request,
                                    cancel_epoch,
                                    allowed,
                                    code,
                                    replacement_id.as_deref(),
                                )
                                .await?;
                            if rejected_panel_selection {
                                // This panel could not select without probes. The exact
                                // operation is settled, so keep the intent and remeasure
                                // on its normal backoff, even across a panel upgrade.
                                return Err(CoreApiError::Rejected {
                                    code: "probe_targets_unreachable".into(),
                                    message: "Панель не смогла выбрать сервер без замеров. Повторяем проверку.".into(),
                                    retry_after_seconds: None,
                                }
                                .into());
                            }
                        } else if let Some(replacement_id) = &replacement_id {
                            if !self.replace_pending_start_operation(
                                &request.operation_id,
                                replacement_id,
                                warm_lookup,
                            )? {
                                return Err(error.into());
                            }
                        }
                        let Some(replacement_id) = replacement_id else {
                            return Err(error.into());
                        };
                        request.operation_id.clone_from(&replacement_id);
                        pending_unsent = cfg!(not(target_os = "android"));
                        replaced_finished_operation = true;
                        retry_index = 0;
                        self.logger.record(CoreLogEvent {
                            kind: "connection.start_operation_replaced",
                            operation_id: Some(replacement_id),
                            request_id: None,
                            code: Some("connection_no_longer_active".to_string()),
                        });
                        continue;
                    }
                    if desktop_redundant
                        && request.require_measured_selection
                        && redundant_start_probe_rejected(code)
                    {
                        // Keep the specific rejection until the journal records
                        // the refresh, then map it to the intent's retry code.
                        return Err(error.into());
                    }
                    if retry_index < delays.len() {
                        if let Some(delay) = structured_retry_delay_millis(&error) {
                            let delay = delays[retry_index].max(delay);
                            retry_index += 1;
                            self.wait_for_start_retry(delay, cancel_epoch).await?;
                            continue;
                        }
                    }
                    self.set_start_phase(phase_for_api_error(&error), cancel_epoch)
                        .await?;
                    return Err(error.into());
                }
            }
        }
    }

    async fn wait_for_start_retry(
        &self,
        delay_millis: u64,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<(), CoreError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(delay_millis);
        loop {
            let notified = self.start_retry_wake.notified();
            tokio::pin!(notified);
            if self.start_cancel_epoch.load(Ordering::SeqCst) != cancel_epoch.0 {
                return Err(CoreError::StartCancelled);
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    return if self.start_cancel_epoch.load(Ordering::SeqCst) == cancel_epoch.0 {
                        Ok(())
                    } else {
                        Err(CoreError::StartCancelled)
                    };
                }
                _ = &mut notified => {}
            }
        }
    }

    async fn retry_operation(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
        operation: ConnectionOperation<'_>,
    ) -> Result<ConnectionOperationResponse, CoreError> {
        let mut auth_refresh_used = false;
        self.retry_operation_scoped(
            access_token,
            request,
            operation,
            None,
            &mut auth_refresh_used,
            true,
        )
        .await
    }

    async fn retry_operation_scoped(
        &self,
        access_token: &AccessSnapshot,
        request: &ConnectionOperationRequest,
        operation: ConnectionOperation<'_>,
        cleanup_scope: Option<(&StoredPendingStart, StartCancellationEpoch)>,
        auth_refresh_used: &mut bool,
        present_error: bool,
    ) -> Result<ConnectionOperationResponse, CoreError> {
        let delays = self.retry_policy.delays_millis();
        let mut retry_index = 0;
        let mut access_token = access_token.clone();
        loop {
            self.ensure_pending_cleanup_scope(cleanup_scope).await?;
            let cancel_epoch = cleanup_scope.map(|(_, epoch)| epoch).or(match operation {
                ConnectionOperation::Stop(_, epoch) => epoch,
                _ => None,
            });
            if matches!(operation, ConnectionOperation::Stop(allowed, _) if !allowed()) {
                return Err(CoreError::RecoveryDeferred);
            }
            let request_future = async {
                match operation {
                    ConnectionOperation::Stop(..) => {
                        self.api.stop_connection(&access_token, request).await
                    }
                    ConnectionOperation::PinStray => {
                        self.api.pin_stray(&access_token, request).await
                    }
                    ConnectionOperation::UnpinStray => {
                        self.api.unpin_stray(&access_token, request).await
                    }
                }
            };
            let result = self
                .await_with_start_cancellation(cancel_epoch, request_future)
                .await?;
            self.ensure_pending_cleanup_scope(cleanup_scope).await?;
            match result {
                Ok(response)
                    if matches!(operation, ConnectionOperation::Stop(..))
                        && !singleton_stop_response_matches(&request.lease_id, &response) =>
                {
                    return Err(invalid_operation_reconcile_response());
                }
                Ok(response) => return Ok(response),
                Err(CoreApiError::Unauthorized) if !*auth_refresh_used => {
                    if matches!(operation, ConnectionOperation::Stop(allowed, _) if !allowed()) {
                        return Err(CoreError::RecoveryDeferred);
                    }
                    access_token = self
                        .refresh_cleanup_access(&access_token, cleanup_scope, auth_refresh_used)
                        .await?;
                }
                Err(CoreApiError::Retryable) if retry_index < delays.len() => {
                    let delay = delays[retry_index];
                    retry_index += 1;
                    if delay > 0 {
                        if let Some(epoch) = cancel_epoch {
                            self.wait_for_start_retry(delay, epoch).await?;
                        } else {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                    }
                }
                Err(error) => {
                    if present_error && matches!(operation, ConnectionOperation::Stop(..)) {
                        self.stop_state(cancel_epoch).await?.phase = phase_for_api_error(&error);
                    }
                    return Err(error.into());
                }
            }
        }
    }

    async fn retry_compensation_stop(
        &self,
        access_token: &AccessSnapshot,
        pending: &StoredPendingCompensationStop,
        present_error: bool,
        reconcile_reused_lease: bool,
        allowed: &(dyn Fn() -> bool + Sync),
        replay_epoch: Option<StartCancellationEpoch>,
    ) -> Result<ConnectionOperationResponse, CoreError> {
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let Some(session_id) = pending_compensation_redundant_session(pending)? else {
            let mut auth_refresh_used = false;
            return self
                .retry_operation_scoped(
                    access_token,
                    &ConnectionOperationRequest {
                        session_id: None,
                        operation_id: pending.operation_id.clone(),
                        lease_id: pending.lease_id.clone(),
                        failure_code: pending.failure_code.clone(),
                    },
                    ConnectionOperation::Stop(allowed, replay_epoch),
                    None,
                    &mut auth_refresh_used,
                    present_error,
                )
                .await;
        };
        #[cfg(not(target_os = "android"))]
        let retain_active_peer = if session_stop_preserves_peer(pending) {
            true
        } else if pending.inferred_release {
            false
        } else {
            self.desktop_stop_retention(access_token, pending, replay_epoch)
                .await?
        };
        #[cfg(target_os = "android")]
        let retain_active_peer = false;
        let stored = self.load_runtime()?;
        if pending.background_cleanup && stored.pending_compensation_stop.as_ref() != Some(pending)
        {
            return Err(CoreError::Storage);
        }
        if pending.inferred_release
            && (stored.pending_compensation_stop.as_ref() != Some(pending)
                || (stored.desktop_redundancy.is_some()
                    && !inferred_pair_stop_matches(&stored, pending)))
        {
            return Err(CoreError::Storage);
        }
        let background_cleanup = match stored.desktop_redundancy.as_ref() {
            Some(pair) => match pair.stop.as_ref() {
                Some(stop)
                    if pair.session.session_id == session_id
                        && stop.operation_id == pending.operation_id
                        && stop.active_lease_id == pending.lease_id
                        && stop.retain_active_peer == pending.accept_warm
                        && (!stop.retain_active_peer || stop.role_confirmed)
                        && stored.pending_compensation_stop.as_ref() == Some(pending) =>
                {
                    stop.background_cleanup
                }
                None if pending.background_cleanup
                    && (pair.session.session_id != session_id
                        || pair.connection.lease_id != pending.lease_id) =>
                {
                    return Err(CoreError::Storage);
                }
                None => pending.background_cleanup,
                _ => return Err(CoreError::Storage),
            },
            None => pending.background_cleanup,
        };
        let hint = match session_stop_failure_code(pending) {
            Some("tunnel_handshake_timeout")
                if pending.start_operation_id.is_some()
                    && stored.desktop_redundancy.is_none()
                    && stored.pinned_connection.as_ref().is_some_and(|pin| {
                        pin.layer == Layer::Stray && pin.lease_id == pending.lease_id
                    }) =>
            {
                Some(SessionStopHint::HandshakeTimeout)
            }
            Some(DATA_PLANE_STALLED)
                if cfg!(not(target_os = "android"))
                    && pending.start_operation_id.is_none()
                    && stored.desktop_redundancy.is_none()
                    && !pending.accept_warm =>
            {
                if let Some(error) = self
                    .stalled_session_retry
                    .lock()
                    .await
                    .as_ref()
                    .and_then(|retry| retry.remaining(&pending.operation_id))
                {
                    return Err(error.into());
                }
                Some(SessionStopHint::DataPlaneStalled)
            }
            _ => None,
        };
        let request = RedundantStopRequest {
            background_cleanup,
            retain_active_peer,
            operation_id: pending.operation_id.clone(),
            lease_id: pending.lease_id.clone(),
            recovery_contract_version: RecoveryContractV2,
            session_id: session_id.to_string(),
        };
        let delays = self.retry_policy.delays_millis();
        let mut retry_index = 0;
        let mut access_token = access_token.clone();
        let mut refreshed = false;
        loop {
            if !allowed() {
                return Err(CoreError::RecoveryDeferred);
            }
            // Only the HTTP exchange is disposable. The durable identity
            // survives cancellation; owner IPC and native Stop still finish.
            let send = self
                .api
                .stop_redundant_connection(&access_token, &request, hint);
            let result = if let Some(epoch) = replay_epoch.filter(|_| reconcile_reused_lease) {
                // Shutdown may queue just as the old session's receipt arrives.
                // Prefer that ready receipt over another Stop of a reused lease.
                // Logout still fences the old runtime, even on a simultaneous reply.
                let runtime = self.runtime_stop_epoch.load(Ordering::SeqCst);
                self.ensure_start_not_cancelled(epoch)?;
                let reply = tokio::select! {
                    biased;
                    reply = send => reply,
                    _ = self.await_with_start_cancellation(Some(epoch), std::future::pending::<()>()) => {
                        return Err(CoreError::StartCancelled);
                    }
                };
                if self.runtime_stop_epoch.load(Ordering::SeqCst) != runtime
                    || !matches!(&reply, Ok(response) if response.stop_acceptance.is_some())
                {
                    self.ensure_start_not_cancelled(epoch)?;
                }
                reply
            } else {
                self.await_with_start_cancellation(replay_epoch, send)
                    .await?
            };
            match result {
                Ok(mut response) => {
                    if response.connection.lease_id != pending.lease_id {
                        return Err(invalid_operation_reconcile_response());
                    }
                    if let Some(acceptance) = response.stop_acceptance.as_ref() {
                        if (!request.background_cleanup
                            && (acceptance.cleanup_pending || cfg!(target_os = "android")))
                            || !acceptance.accepted
                            || acceptance.operation_id != request.operation_id
                            || acceptance.session_id != request.session_id
                            || acceptance.lease_id != request.lease_id
                        {
                            return Err(invalid_operation_reconcile_response());
                        }
                        // The lease view can already describe a successor.
                        // The persisted receipt is scoped to this exact Stop.
                        if response
                            .connection
                            .session_id
                            .as_ref()
                            .is_some_and(|id| *id != request.session_id)
                        {
                            response.connection.session_id = Some(request.session_id.clone());
                        }
                        return Ok(response);
                    }
                    if reconcile_reused_lease {
                        if request.background_cleanup {
                            return Err(compensation_stop_not_terminal_error());
                        }
                        let (_, proof) = self.reconcile_operation(
                            replay_epoch.map_or(ReconcileScope::Unscoped, ReconcileScope::Stop),
                            OperationReconcileRequest {
                                operation_id: request.operation_id.clone(),
                                kind: OperationKind::RedundantStop,
                                contract_version: 2,
                                request_fingerprint: connection_intent::blocking_redundant_stop_request_fingerprint(&request),
                                cancel_if_absent: false,
                            },
                            &mut refreshed,
                            allowed,
                        ).await?;
                        // Older panels validate the complete signature but may
                        // omit lease metadata for blocking redundant Stop.
                        let matching_lease = match proof.lease_id.as_deref() {
                            Some(lease_id) => lease_id == request.lease_id,
                            None => proof.lease_status.is_none(),
                        };
                        if proof.state != OperationState::Applied
                            || proof.cancel_requested
                            || !matching_lease
                        {
                            return Err(compensation_stop_not_terminal_error());
                        }
                        return Ok(response);
                    }
                    // A released primary is not proof that the reserve is clean.
                    if response.connection.session_id.is_some() {
                        return Err(compensation_stop_not_terminal_error());
                    }
                    return Ok(response);
                }
                Err(CoreApiError::Unauthorized) if !refreshed => {
                    if !allowed() {
                        return Err(CoreError::RecoveryDeferred);
                    }
                    access_token = self.refresh_access_token(&access_token).await?;
                    refreshed = true;
                }
                Err(CoreApiError::Retryable) if retry_index < delays.len() => {
                    let delay = delays[retry_index];
                    retry_index += 1;
                    if delay > 0 {
                        self.await_with_start_cancellation(
                            replay_epoch,
                            tokio::time::sleep(Duration::from_millis(delay)),
                        )
                        .await?;
                    }
                }
                Err(error) => {
                    if hint == Some(SessionStopHint::DataPlaneStalled) {
                        self.record_stalled_session_rejection(pending, &error)
                            .await?;
                    }
                    // Failed-Start compensation owns presentation only through
                    // its captured epoch. Normal Stop retains its old behavior.
                    if present_error {
                        self.stop_state(replay_epoch).await?.phase = phase_for_api_error(&error);
                    }
                    return Err(error.into());
                }
            }
        }
    }

    async fn record_stalled_session_rejection(
        &self,
        pending: &StoredPendingCompensationStop,
        error: &CoreApiError,
    ) -> Result<(), CoreError> {
        let CoreApiError::Rejected {
            code,
            retry_after_seconds,
            ..
        } = error
        else {
            return Ok(());
        };
        let default_delay = match code.as_str() {
            "connection_stall_not_recyclable" => {
                // Only this definitive rejection permits the same Stop to
                // continue without recycling. Keep the ID and cold request.
                let mut stored = self.load_runtime()?;
                let stop = stored
                    .pending_compensation_stop
                    .as_mut()
                    .filter(|stop| *stop == pending)
                    .ok_or(CoreError::Storage)?;
                stop.failure_code = None;
                if self.store.save(&stored).is_err()
                    && self.store.load().ok().flatten().as_ref() != Some(&stored)
                {
                    return Err(CoreError::Storage);
                }
                return Err(compensation_stop_not_terminal_error());
            }
            "connection_stall_recycle_rate_limited" => 300,
            "connection_stall_verification_unavailable" => 2,
            _ => return Ok(()),
        };
        let delay = retry_after_seconds.unwrap_or(default_delay).clamp(1, 900);
        *self.stalled_session_retry.lock().await = Some(StalledSessionRetry {
            operation_id: pending.operation_id.clone(),
            deadline: tokio::time::Instant::now() + Duration::from_secs(delay),
            error: error.clone(),
        });
        // Keep the locally closed session in Stopping for the pending worker.
        Err(error.clone().into())
    }
}

fn reusable_operation_id(
    stored: &nelomai_client_storage::RuntimeStateV1,
    options: &ConnectOptions,
    now_unix: i64,
) -> Option<String> {
    stored
        .saved_connection
        .as_ref()
        .filter(|saved| {
            saved.layer == options.layer
                && saved.tic_connection_mode == options.tic_connection_mode
                && saved.route_mode == options.route_mode
                && saved.egress_mode == options.egress_mode
                && match saved.kind {
                    StoredConnectionKind::Pinned => {
                        pinned_connection_retry_allowed(saved, now_unix)
                    }
                    StoredConnectionKind::Fixed
                    | StoredConnectionKind::SessionOnly(_)
                    | StoredConnectionKind::PinReference => false,
                    StoredConnectionKind::DynamicWarm => saved
                        .valid_until_unix
                        .is_some_and(|expiry| expiry > now_unix),
                }
        })
        .or_else(|| {
            stored.pinned_connection.as_ref().filter(|saved| {
                !matches!(
                    saved.kind,
                    StoredConnectionKind::SessionOnly(_) | StoredConnectionKind::PinReference
                ) && saved.layer == options.layer
                    && saved.tic_connection_mode == options.tic_connection_mode
                    && saved.route_mode == options.route_mode
                    && saved.egress_mode == options.egress_mode
                    && pinned_connection_retry_allowed(saved, now_unix)
            })
        })
        .map(|saved| saved.lease_id.clone())
}

// For a guarded PreservePeer replacement the reason records why native close
// was authorized, while the frozen warm decision forbids a recycle request.
// Older inferred journals have no such proof and always replay a cold Stop.
fn session_stop_preserves_peer(pending: &StoredPendingCompensationStop) -> bool {
    pending.failure_code.as_deref() == Some(DATA_PLANE_STALLED)
        && pending.accept_warm
        && pending.background_cleanup
        && pending.redundant_session_id.is_some()
        && pending.start_operation_id.is_none()
}

fn session_stop_failure_code(pending: &StoredPendingCompensationStop) -> Option<&str> {
    pending
        .failure_code
        .as_deref()
        .filter(|_| !session_stop_preserves_peer(pending))
}

fn pending_compensation_redundant_session(
    pending: &StoredPendingCompensationStop,
) -> Result<Option<&str>, CoreError> {
    match (
        pending.recovery_contract_version,
        pending.redundant_session_id.as_deref(),
    ) {
        (None, None) => Ok(None),
        (Some(2), Some(session_id)) if !session_id.is_empty() => Ok(Some(session_id)),
        _ => Err(CoreError::Storage),
    }
}

#[cfg(not(target_os = "android"))]
fn projected_member_of_pair(
    pair: &nelomai_client_storage::StoredDesktopRedundancy,
    lease_id: &str,
) -> bool {
    pair.connection.lease_id == lease_id
        || pair
            .session
            .standby
            .as_ref()
            .is_some_and(|member| member.connection.lease_id == lease_id)
        || pair
            .candidate
            .as_ref()
            .is_some_and(|member| member.connection.lease_id == lease_id)
        || pair.stop.as_ref().is_some_and(|stop| {
            stop.committed_leases
                .iter()
                .flatten()
                .any(|id| id == lease_id)
        })
}

#[cfg(not(target_os = "android"))]
fn pending_start_before_native_dispatch(pending: &StoredPendingStart) -> bool {
    pending.refresh_probes_on_retry
        || (matches!(pending.recovery_contract_version, Some(1 | 2))
            && pending.native_start_attempted == Some(false))
}

fn pending_start_matches_options(pending: &StoredPendingStart, options: &ConnectOptions) -> bool {
    pending.layer == options.layer
        && pending.tic_connection_mode == options.tic_connection_mode
        && pending.route_mode == options.route_mode
        && pending.egress_mode == options.egress_mode
        && pending.allow_alternate == options.allow_alternate
}

type PendingStartContractParts = (
    ConnectionStartContract,
    Option<u32>,
    Option<u32>,
    Option<bool>,
    Option<String>,
);

fn pending_start_contract(
    pending: &StoredPendingStart,
) -> Result<PendingStartContractParts, CoreError> {
    match (
        pending.recovery_contract_version,
        pending.redundancy_contract_version,
        pending.reserve_enabled,
        pending.request_fingerprint.as_ref(),
    ) {
        (None, None, None, None) => Ok((ConnectionStartContract::Legacy, None, None, None, None)),
        (Some(1), None, None, Some(fingerprint)) if !fingerprint.is_empty() => Ok((
            ConnectionStartContract::RecoveryV1,
            Some(1),
            None,
            None,
            Some(fingerprint.clone()),
        )),
        (Some(2), Some(1), Some(reserve_enabled), Some(fingerprint)) if !fingerprint.is_empty() => {
            Ok((
                ConnectionStartContract::RecoveryV2,
                Some(2),
                Some(1),
                Some(reserve_enabled),
                Some(fingerprint.clone()),
            ))
        }
        _ => Err(CoreError::Storage),
    }
}

fn unresolved_start_operation_error() -> CoreError {
    unresolved_start_operation_error_after(1)
}

fn unresolved_start_operation_retry_error(retry_count: u32) -> CoreError {
    let retry_index = usize::try_from(retry_count).unwrap_or(usize::MAX);
    let retry_after_seconds = RetrySchedule::default().delay_seconds(retry_index).max(1);
    unresolved_start_operation_error_after(retry_after_seconds)
}

fn unresolved_start_operation_error_after(retry_after_seconds: u64) -> CoreError {
    CoreError::Api(CoreApiError::Rejected {
        code: "operation_in_progress".to_string(),
        message: "Предыдущее подключение ещё не завершено.".to_string(),
        retry_after_seconds: Some(retry_after_seconds),
    })
}

fn singleton_stop_response_matches(lease_id: &str, response: &ConnectionOperationResponse) -> bool {
    response.connection.lease_id == lease_id
        && response.connection.session_id.is_none()
        && response.stop_acceptance.is_none()
}

fn invalid_operation_reconcile_response() -> CoreError {
    CoreError::Api(CoreApiError::Rejected {
        code: "invalid_client_api_response".to_string(),
        message: "Панель вернула некорректное состояние операции подключения.".to_string(),
        retry_after_seconds: None,
    })
}

#[cfg(not(target_os = "android"))]
fn stalled_stop_not_recyclable_error() -> CoreError {
    CoreError::Api(CoreApiError::Rejected {
        code: "connection_stall_not_recyclable".to_string(),
        message: "Панель не подтвердила завершение stalled подключения.".to_string(),
        retry_after_seconds: None,
    })
}

fn compensation_stop_not_terminal_error() -> CoreError {
    CoreError::Api(CoreApiError::Rejected {
        code: "connection_release_pending".to_string(),
        message: "Панель ещё не завершила отменённое подключение.".to_string(),
        retry_after_seconds: None,
    })
}

fn compensation_stop_is_pending(error: &CoreError) -> bool {
    matches!(error, CoreError::Api(CoreApiError::Rejected { code, .. })
        if code == "connection_release_pending")
}

fn terminal_lease_status(status: LeaseStatus) -> bool {
    matches!(status, LeaseStatus::Released | LeaseStatus::Failed)
}

fn compensation_stop_confirms_finished(
    failure_code: Option<&str>,
    accept_warm: bool,
    status: LeaseStatus,
) -> bool {
    terminal_lease_status(status)
        || (matches!(failure_code, None | Some("tunnel_handshake_timeout"))
            && accept_warm
            && status == LeaseStatus::Warm)
}

fn require_compensation_stop_finished(
    failure_code: Option<&str>,
    accept_warm: bool,
    status: LeaseStatus,
) -> Result<(), CoreError> {
    if compensation_stop_confirms_finished(failure_code, accept_warm, status) {
        Ok(())
    } else {
        Err(compensation_stop_not_terminal_error())
    }
}

fn legacy_start_projects_only_lease(reply: &OperationReconcileResponse) -> bool {
    reply.invalidated_lease_ids.is_none()
        && reply.lease_id.is_some()
        && reply.lease_status.is_some_and(|status| {
            reply.state == OperationState::Applied
                || (reply.state == OperationState::Terminal
                    && (status == LeaseStatus::Warm || terminal_lease_status(status)))
        })
}

fn legacy_cancelled_start_has_reused_lease(reply: &OperationReconcileResponse) -> bool {
    // Old desktop panels commit Cancelled only after settling the original
    // Start. Their lease projection can already belong to a successor.
    reply.state == OperationState::Cancelled
        && reply.cancel_requested
        && reply.invalidated_lease_ids.is_none()
        && reply.lease_id.is_some()
        && matches!(
            reply.lease_status,
            Some(LeaseStatus::Allocating | LeaseStatus::Issued | LeaseStatus::Connected)
        )
}

fn reconcile_confirms_terminal_or_absent(
    lease_id: Option<&str>,
    lease_status: Option<LeaseStatus>,
    redundant: bool,
) -> bool {
    match (lease_id, lease_status) {
        (None, None) => true,
        // Old panels can project a retained or restored base peer even when
        // the redundant operation and its session are already terminal.
        (Some(_), Some(status)) => {
            terminal_lease_status(status) || (redundant && status == LeaseStatus::Warm)
        }
        _ => false,
    }
}

fn start_probe_rejected(code: &str) -> bool {
    matches!(
        code,
        "probe_results_required"
            | "invalid_probe_results"
            | "duplicate_candidate"
            | "stale_probe_result"
            | "invalid_probe_result"
            | "invalid_candidate"
            | "candidate_expired"
            | "candidate_unavailable"
    )
}

fn probes_expired(valid_until: Option<tokio::time::Instant>) -> bool {
    valid_until.is_some_and(|deadline| deadline <= tokio::time::Instant::now())
}

/// Only a definitive rejection can release a sent Android Start for replacement.
/// A closed operation also needs fresh probes: its replay can predate a handoff.
pub fn android_start_requires_remeasurement(code: &str) -> bool {
    redundant_start_probe_rejected(code) || code == "connection_no_longer_active"
}

fn redundant_start_probe_rejected(code: &str) -> bool {
    start_probe_rejected(code) || code == "probe_targets_unreachable"
}

fn stored_connection_kind(connection: &Connection) -> StoredConnectionKind {
    if connection.pinned {
        StoredConnectionKind::Pinned
    } else if connection.layer == Layer::Tic
        && connection.tic_connection_mode == TicConnectionMode::Personal
    {
        StoredConnectionKind::Fixed
    } else {
        StoredConnectionKind::DynamicWarm
    }
}

fn stored_connection_accepts_warm(connection: &Connection) -> bool {
    stored_connection_kind(connection) != StoredConnectionKind::Fixed
}

fn phase_for_api_error(error: &CoreApiError) -> Phase {
    match error {
        CoreApiError::Unauthorized => Phase::SignedOut,
        CoreApiError::AccessExpired => Phase::AccessExpired,
        CoreApiError::Retryable => Phase::ServerUnavailable,
        CoreApiError::Rejected { code, .. } if transient_start_rejection(code) => {
            Phase::ServerUnavailable
        }
        CoreApiError::Rejected { .. } => Phase::Error,
    }
}

fn phase_for_start_error(error: &CoreError) -> Phase {
    match error {
        CoreError::SignedOut
        | CoreError::AuthenticationOutcomeUnknown
        | CoreError::AuthRecoveryRequired
        | CoreError::Api(CoreApiError::Unauthorized) => Phase::SignedOut,
        CoreError::AccessExpired | CoreError::Api(CoreApiError::AccessExpired) => {
            Phase::AccessExpired
        }
        CoreError::UpdateRequired => Phase::UpdateRequired,
        CoreError::StartCancelled | CoreError::RecoveryDeferred => Phase::Ready,
        CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable) => {
            Phase::ServerUnavailable
        }
        CoreError::Api(CoreApiError::Rejected { code, .. }) if transient_start_rejection(code) => {
            Phase::ServerUnavailable
        }
        CoreError::Api(CoreApiError::Rejected { .. }) => Phase::Error,
        CoreError::SavedConnectionUnavailable
        | CoreError::Storage
        | CoreError::Tunnel(_)
        | CoreError::SplitTunnel(_) => Phase::Ready,
    }
}

fn start_error_preserves_operation(error: &CoreError, contract: ConnectionStartContract) -> bool {
    match error {
        // A 401 on a replay says nothing about an earlier POST on the old
        // network. Android must keep that V2 operation until owner recovery.
        CoreError::AuthRecoveryRequired => contract == ConnectionStartContract::RecoveryV2,
        CoreError::StartCancelled | CoreError::RecoveryDeferred | CoreError::AuthRefreshPending => {
            true
        }
        CoreError::Api(CoreApiError::Retryable) => {
            classify_recovery("transport_error", RecoveryPolicyContext::default())
                .preserves_operation()
        }
        CoreError::Api(CoreApiError::Rejected {
            code,
            retry_after_seconds,
            ..
        }) => classify_recovery(
            code,
            RecoveryPolicyContext {
                retry_after_seconds: *retry_after_seconds,
                ..RecoveryPolicyContext::default()
            },
        )
        .preserves_operation(),
        _ => false,
    }
}

fn structured_retry_delay_millis(error: &CoreApiError) -> Option<u64> {
    let CoreApiError::Rejected {
        code,
        retry_after_seconds,
        ..
    } = error
    else {
        return None;
    };
    let RecoveryDecision::RetryAfter(delay_seconds) = classify_recovery(
        code,
        RecoveryPolicyContext {
            retry_after_seconds: *retry_after_seconds,
            ..RecoveryPolicyContext::default()
        },
    ) else {
        return None;
    };
    Some(delay_seconds.saturating_mul(1_000))
}

fn transient_start_rejection(code: &str) -> bool {
    matches!(
        code,
        "configuration_fetch_failed" | "probe_targets_unreachable" | "connection_retryable"
    )
}

fn redundant_tunnel_start(
    response: &ConnectionStartResponse,
    operation_id: &str,
    request_fingerprint: Option<&str>,
    reserve_enabled: Option<bool>,
) -> Result<Option<RedundantTunnelStart>, CoreError> {
    let Some(redundancy) = response.redundancy.as_ref() else {
        return Ok(None);
    };
    let Some(request_fingerprint) = request_fingerprint.filter(|value| value.len() == 64) else {
        return Err(CoreError::Api(CoreApiError::Rejected {
            code: "invalid_client_api_response".to_string(),
            message: "Панель вернула резервную сессию без отпечатка операции.".to_string(),
            retry_after_seconds: None,
        }));
    };
    let Some(reserve_enabled) = reserve_enabled else {
        return Err(CoreError::Api(CoreApiError::Rejected {
            code: "invalid_client_api_response".to_string(),
            message: "Панель вернула резервную сессию без исходного режима резерва.".to_string(),
            retry_after_seconds: None,
        }));
    };
    let primary_probe = response.health_probe.clone();
    if redundancy.state != RedundancyState::Disabled && primary_probe.is_none() {
        return Err(CoreError::Api(CoreApiError::Rejected {
            code: "invalid_client_api_response".to_string(),
            message: "Панель не вернула проверку основного подключения.".to_string(),
            retry_after_seconds: None,
        }));
    }
    if redundancy.state == RedundancyState::Disabled
        && (redundancy.standby_desired || redundancy.standby.is_some() || primary_probe.is_some())
    {
        return Err(CoreError::Api(CoreApiError::Rejected {
            code: "invalid_client_api_response".to_string(),
            message: "Панель вернула противоречивую отключённую резервную сессию.".to_string(),
            retry_after_seconds: None,
        }));
    }
    let standby = redundancy
        .standby
        .as_ref()
        .map(|member| RedundantTunnelStandbyStart {
            member: RedundantTunnelMemberStart {
                slot: RedundancyMemberSlot::B,
                lease_id: member.connection.lease_id.clone(),
                health_probe: Some(member.health_probe.clone()),
            },
            configuration: TunnelConfiguration::new(member.configuration.clone()),
        });
    Ok(Some(RedundantTunnelStart {
        warm_stop_v1: redundancy.warm_stop_v1,
        async_stop_v1: redundancy.async_stop_v1,
        session_id: redundancy.session_id.clone(),
        state: redundancy.state,
        operation_id: operation_id.to_string(),
        request_fingerprint: request_fingerprint.to_string(),
        reserve_enabled,
        virtual_address_v4: redundancy.virtual_address_v4.clone(),
        standby_desired: redundancy.standby_desired,
        active_lease_id: response.connection.lease_id.clone(),
        local_active_lease_id: response.connection.lease_id.clone(),
        role_generation: redundancy.role_generation,
        membership_generation: redundancy.membership_generation,
        primary: RedundantTunnelMemberStart {
            slot: RedundancyMemberSlot::A,
            lease_id: response.connection.lease_id.clone(),
            health_probe: primary_probe,
        },
        standby,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nelomai_client_tunnel::TunnelStatus;

    #[test]
    fn independent_start_checks_do_not_look_like_a_local_stop() {
        let gate = tokio::sync::RwLock::new(());
        let epoch = AtomicU64::new(7);
        let check = || start_is_current(&gate, &epoch, StartCancellationEpoch(7));
        let other_reader = gate.try_read().unwrap();
        assert!(check());
        drop(other_reader);
        let stop = gate.try_write().unwrap();
        assert!(!check());
        epoch.fetch_add(1, Ordering::SeqCst);
        drop(stop);
        assert!(!check());
    }

    #[test]
    fn pair_diagnostics_retain_only_recognized_service_failures() {
        for code in [
            "truncated_frame",
            "missing_redundancy_snapshot",
            "redundancy_scope_mismatch",
            "engine_channel_failed",
        ] {
            assert_eq!(killswitch_tunnel_diagnostic_code(code), code);
        }
        assert_eq!(
            killswitch_tunnel_diagnostic_code("truncated_frame: private"),
            "unclassified_failure"
        );
    }

    #[test]
    fn redundant_response_maps_both_members_into_tunnel_start() {
        let response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();

        let start =
            redundant_tunnel_start(&response, "operation-1", Some(&"f".repeat(64)), Some(true))
                .unwrap()
                .unwrap();

        assert_eq!(start.session_id, "20000000-0000-4000-8000-000000000001");
        assert_eq!(start.state, RedundancyState::Warming);
        assert!(start.reserve_enabled);
        assert_eq!(
            start.primary.slot,
            nelomai_contracts::RedundancyMemberSlot::A
        );
        assert_eq!(
            start.primary.lease_id,
            "20000000-0000-4000-8000-000000000002"
        );
        let standby = start.standby.as_ref().unwrap();
        assert_eq!(
            standby.member.slot,
            nelomai_contracts::RedundancyMemberSlot::B
        );
        assert_eq!(
            standby.member.lease_id,
            "20000000-0000-4000-8000-000000000003"
        );
        assert!(standby
            .configuration
            .expose()
            .contains("standby-delivered-only-to-core"));
        assert!(!format!("{start:?}").contains("standby-delivered-only-to-core"));
    }

    #[test]
    fn android_deferred_member_lookup_follows_only_the_confirmed_lease() {
        use sha2::{Digest, Sha256};
        let response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();
        let mut pair = response.redundancy.unwrap();
        let mut a = response.connection;
        let mut b = pair.standby.take().unwrap().connection;
        a.session_id = Some(pair.session_id.clone());
        b.session_id = a.session_id.clone();
        a.probe_url = Some("https://a.example/health".into());
        b.probe_url = Some("https://b.example/health".into());
        let hash = |c: &Connection| format!("{:x}", Sha256::digest(c.lease_id.as_bytes()));
        let mut targets = AndroidProbeMembers::new(&a, &pair);
        let now = Instant::now();
        assert!(!targets.begin_lookup(&a, &hash(&a), now));
        assert!(targets.resolve(&a, &hash(&b)).is_none());
        assert!(targets.begin_lookup(&a, &hash(&b), now));
        targets.remember(&a, &hash(&b), &a); // The panel has not received the role change yet.
        assert!(targets.resolve(&a, &hash(&b)).is_none());
        assert!(!targets.begin_lookup(&a, &hash(&b), now + Duration::from_secs(1)));
        assert!(targets.begin_lookup(&a, &hash(&b), now + Duration::from_secs(10)));
        let mut stale = b.clone();
        stale.session_id = Some("old-session".into());
        targets.remember(&a, &hash(&b), &stale);
        assert!(targets.resolve(&a, &hash(&b)).is_none());
        targets.remember(&a, &hash(&b), &b);
        let active = targets.resolve(&a, &hash(&b)).unwrap();
        assert_eq!(active.probe_url, b.probe_url);
        assert_eq!(active.android_traffic_key(), pair.session_id);
        assert!(!targets.begin_lookup(&a, &hash(&b), now + Duration::from_secs(30)));
        assert_eq!(
            targets.resolve(&b, &hash(&a)).unwrap().probe_url,
            a.probe_url
        );
        let mut c = b.clone();
        c.lease_id = "replacement".into();
        c.probe_url = Some("https://c.example/health".into());
        assert!(targets.begin_lookup(&b, &hash(&c), now + Duration::from_secs(31)));
        targets.remember(&b, &hash(&c), &c);
        assert_eq!(
            targets.resolve(&b, &hash(&c)).unwrap().probe_url,
            c.probe_url
        );
        assert_eq!(
            targets.resolve(&c, &hash(&b)).unwrap().probe_url,
            b.probe_url
        );
    }

    #[test]
    fn android_probe_follows_native_member_even_when_bootstrap_points_at_standby() {
        use sha2::{Digest, Sha256};
        let response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();
        let mut pair = response.redundancy.unwrap();
        let mut a = response.connection;
        a.session_id = Some(pair.session_id.clone());
        a.probe_url = Some("https://a.example/health".into());
        let b = &mut pair.standby.as_mut().unwrap().connection;
        b.session_id = a.session_id.clone();
        b.probe_url = Some("https://b.example/health".into());
        let mut b = b.clone();
        let targets = AndroidProbeMembers::new(&a, &pair);
        let hash = |c: &Connection| format!("{:x}", Sha256::digest(c.lease_id.as_bytes()));
        for (active, reported) in [(&a, &b), (&b, &a), (&a, &b)] {
            let selected = targets.resolve(reported, &hash(active)).unwrap();
            assert_eq!(selected.session_id, active.lease_id);
            assert_eq!(selected.android_traffic_key(), pair.session_id);
            assert_eq!(selected.probe_url, active.probe_url);
            assert!(targets.resolve(reported, "unknown").is_none());
            assert!(targets.resolve(active, &hash(active)).is_none());
        }
        b.session_id = Some("next-session".to_string());
        assert!(targets.resolve(&b, &hash(&a)).is_none());
        b.session_id = None;
        assert!(targets.resolve(&b, &hash(&a)).is_none());
    }

    #[test]
    fn disabled_redundant_response_rejects_a_primary_health_probe() {
        let mut response: ConnectionStartResponse = serde_json::from_str(include_str!(
            "../../../contracts/fixtures/valid/connection-start-redundant-response.json"
        ))
        .unwrap();
        let redundancy = response.redundancy.as_mut().unwrap();
        redundancy.state = RedundancyState::Disabled;
        redundancy.standby_desired = false;
        redundancy.standby = None;

        let result =
            redundant_tunnel_start(&response, "operation-1", Some(&"f".repeat(64)), Some(false));

        assert!(matches!(
            result,
            Err(CoreError::Api(CoreApiError::Rejected { ref code, .. }))
                if code == "invalid_client_api_response"
        ));
    }

    #[test]
    fn pending_compensation_uses_a_generic_release_error() {
        let error = require_compensation_stop_finished(
            Some("tunnel_handshake_timeout"),
            false,
            LeaseStatus::Warm,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            CoreError::Api(CoreApiError::Rejected { ref code, .. })
                if code == "connection_release_pending"
        ));
    }

    #[test]
    fn reducer_covers_the_primary_connection_lifecycle() {
        let mut state = CoreState::default();
        for (event, expected) in [
            (CoreEvent::AuthStarted, Phase::Authenticating),
            (CoreEvent::Authenticated, Phase::NeedsPeerBinding),
            (CoreEvent::PeerBound, Phase::Ready),
            (CoreEvent::MeasurementStarted, Phase::Measuring),
            (CoreEvent::ConnectionStarted, Phase::Connecting),
            (CoreEvent::ConnectionEstablished, Phase::Connected),
            (CoreEvent::StopStarted, Phase::Stopping),
            (CoreEvent::Stopped, Phase::Ready),
        ] {
            state = reduce(state, event);
            assert_eq!(state.phase, expected);
        }
    }

    #[test]
    fn every_transient_phase_recovers_from_persisted_facts() {
        for phase in [
            Phase::Authenticating,
            Phase::Measuring,
            Phase::Connecting,
            Phase::Stopping,
        ] {
            let recovered = recover_phase(
                phase,
                RecoveryFacts {
                    signed_in: true,
                    peer_bound: true,
                    access_active: true,
                    update_required: false,
                    tunnel_status: TunnelStatus::Stopped,
                },
            );
            assert_eq!(recovered, Phase::Ready, "failed to recover {phase:?}");
        }
    }

    #[test]
    fn recovery_prioritizes_auth_access_update_and_real_tunnel_status() {
        let base = RecoveryFacts {
            signed_in: true,
            peer_bound: true,
            access_active: true,
            update_required: false,
            tunnel_status: TunnelStatus::Stopped,
        };
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    signed_in: false,
                    ..base
                }
            ),
            Phase::SignedOut
        );
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    update_required: true,
                    ..base
                }
            ),
            Phase::UpdateRequired
        );
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    peer_bound: false,
                    ..base
                }
            ),
            Phase::NeedsPeerBinding
        );
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    access_active: false,
                    ..base
                }
            ),
            Phase::AccessExpired
        );
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    tunnel_status: TunnelStatus::Running,
                    ..base
                }
            ),
            Phase::Connected
        );
        assert_eq!(
            recover_phase(
                Phase::Error,
                RecoveryFacts {
                    peer_bound: false,
                    access_active: false,
                    ..base
                }
            ),
            Phase::AccessExpired
        );
    }

    #[test]
    fn probe_scheduler_is_idle_in_background_or_while_connected() {
        let mut scheduler = ProbeScheduler::new(300);
        scheduler.set_bootstrapped(true);
        assert!(scheduler.should_probe(1_000));
        scheduler.mark_probed(1_000);
        assert!(!scheduler.should_probe(1_299));
        assert!(scheduler.should_probe(1_300));
        scheduler.set_foreground(false);
        assert!(!scheduler.should_probe(2_000));
        scheduler.set_foreground(true);
        scheduler.set_connected(true);
        assert!(!scheduler.should_probe(2_000));
    }

    #[test]
    fn start_auth_replay_rejects_replaced_cancelled_or_missing_journals() {
        use nelomai_client_storage::{RuntimeAuthScope, RuntimePaths, RuntimeStateV1};
        use nelomai_contracts::{RuntimeIdentity, RuntimeSlot};
        let identity = RuntimeIdentity {
            slot: RuntimeSlot::Latest,
            runtime_version: "0.5.3".into(),
            container_version: "0.5.3".into(),
            runtime_contract_version: 1,
            session_generation: Some(2),
        };
        let access =
            AccessSnapshot::new("test".into(), identity.clone(), 1, "family".into()).unwrap();
        let paths = RuntimePaths::new("test", RuntimeSlot::Latest, "0.5.3").unwrap();
        let mut stored = RuntimeStateV1::empty(&paths, false);
        stored.auth_scope = Some(RuntimeAuthScope {
            family: "family".into(),
            auth_epoch: 1,
            identity,
        });
        stored.pending_start = Some(StoredPendingStart {
            operation_id: "a".into(),
            issued_lease_id: None,
            native_start_attempted: None,
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            allow_alternate: false,
            probes: Vec::new(),
            refresh_probes_on_retry: false,
            recovery_contract_version: Some(2),
            redundancy_contract_version: Some(1),
            reserve_enabled: Some(true),
            request_fingerprint: Some("a".repeat(64)),
            cancel_operation_id: None,
        });
        let receipt = AndroidAuthReplay::default();
        receipt.capture(&stored, "different", &access);
        assert!(!receipt.interrupted());
        receipt.capture(&stored, "a", &access);
        assert!(receipt.interrupted());
        assert!(receipt.check(&stored).is_ok());
        for change in 0..6 {
            let mut other = stored.clone();
            match change {
                0 => other.pending_start = None,
                1 => other.pending_start.as_mut().unwrap().operation_id = "other".into(),
                2 => {
                    other.pending_start.as_mut().unwrap().cancel_operation_id =
                        Some("cancel".into())
                }
                3 => other.pending_start.as_mut().unwrap().issued_lease_id = Some("issued".into()),
                4 => other.auth_scope.as_mut().unwrap().auth_epoch += 1,
                _ => other.pending_start.as_mut().unwrap().native_start_attempted = Some(true),
            }
            assert!(matches!(
                receipt.check(&other),
                Err(CoreError::StartCancelled)
            ));
            let empty = AndroidAuthReplay::default();
            empty.capture(&other, "a", &access);
            assert!(!empty.interrupted());
        }
    }

    #[test]
    fn android_owner_recovery_preserves_only_the_v2_start_journal() {
        for contract in [
            ConnectionStartContract::Legacy,
            ConnectionStartContract::RecoveryV1,
            ConnectionStartContract::RecoveryV2,
        ] {
            assert_eq!(
                start_error_preserves_operation(&CoreError::AuthRecoveryRequired, contract),
                contract == ConnectionStartContract::RecoveryV2
            );
            assert!(!start_error_preserves_operation(
                &CoreError::SignedOut,
                contract
            ));
        }
    }

    #[test]
    fn retry_policy_is_bounded_exponential_backoff() {
        assert_eq!(
            RetryPolicy::default().delays_millis(),
            vec![250, 500, 1_000]
        );
    }

    #[test]
    fn panel_access_expired_error_maps_to_a_distinct_core_state() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::FORBIDDEN,
            request_id: "req".to_string(),
            code: "access_expired".to_string(),
            message: "expired".to_string(),
            retry_after_seconds: None,
        };
        assert_eq!(CoreApiError::from(error), CoreApiError::AccessExpired);
    }

    #[test]
    fn invalid_login_credentials_keep_their_actionable_error() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::UNAUTHORIZED,
            request_id: "req".to_string(),
            code: "invalid_credentials".to_string(),
            message: "Неверный логин или пароль.".to_string(),
            retry_after_seconds: None,
        };

        assert_eq!(
            CoreApiError::from(error),
            CoreApiError::Rejected {
                code: "invalid_credentials".to_string(),
                message: "Неверный логин или пароль.".to_string(),
                retry_after_seconds: None,
            },
        );
    }

    #[test]
    fn invalid_access_token_still_maps_to_signed_out_state() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::UNAUTHORIZED,
            request_id: "req".to_string(),
            code: "invalid_access_token".to_string(),
            message: "Недействительный токен доступа.".to_string(),
            retry_after_seconds: None,
        };

        assert_eq!(CoreApiError::from(error), CoreApiError::Unauthorized);
    }

    #[test]
    fn rejected_request_keeps_the_panel_message() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::CONFLICT,
            request_id: "req".to_string(),
            code: "connection_active".to_string(),
            message: "Сначала остановите текущее подключение.".to_string(),
            retry_after_seconds: None,
        };
        assert_eq!(
            CoreApiError::from(error),
            CoreApiError::Rejected {
                code: "connection_active".to_string(),
                message: "Сначала остановите текущее подключение.".to_string(),
                retry_after_seconds: None,
            },
        );
    }

    #[test]
    fn configuration_fetch_failure_keeps_its_stable_code() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            request_id: "req".to_string(),
            code: "configuration_fetch_failed".to_string(),
            message: "Не удалось получить конфигурацию. Повторите попытку.".to_string(),
            retry_after_seconds: None,
        };

        assert_eq!(
            CoreApiError::from(error),
            CoreApiError::Rejected {
                code: "configuration_fetch_failed".to_string(),
                message: "Не удалось получить конфигурацию. Повторите попытку.".to_string(),
                retry_after_seconds: None,
            },
        );
    }

    #[test]
    fn structured_recovery_service_error_keeps_its_stable_code() {
        for (status, code, expected) in [
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "connection_stall_verification_unavailable",
                CoreApiError::Rejected {
                    code: "connection_stall_verification_unavailable".to_string(),
                    message: "Retry later".to_string(),
                    retry_after_seconds: Some(15),
                },
            ),
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "standby_unavailable",
                CoreApiError::Rejected {
                    code: "standby_unavailable".to_string(),
                    message: "Retry later".to_string(),
                    retry_after_seconds: Some(15),
                },
            ),
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                CoreApiError::Retryable,
            ),
            (
                reqwest::StatusCode::UNAUTHORIZED,
                "standby_unavailable",
                CoreApiError::Unauthorized,
            ),
        ] {
            let error = ClientApiError::Api {
                status,
                request_id: "req".to_string(),
                code: code.to_string(),
                message: "Retry later".to_string(),
                retry_after_seconds: Some(15),
            };

            assert_eq!(CoreApiError::from(error), expected, "{status}: {code}");
        }
    }

    #[test]
    fn start_cleanup_wait_keeps_its_code_and_retry_after() {
        let error = || ClientApiError::Api {
            status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            request_id: "req".into(),
            code: "connection_retryable".into(),
            message: "Retry later".into(),
            retry_after_seconds: Some(2),
        };
        assert!(matches!(
            start_api_error(error(), true),
            CoreApiError::Rejected { code, retry_after_seconds: Some(2), .. }
                if code == "connection_retryable"
        ));
        assert_eq!(start_api_error(error(), false), CoreApiError::Retryable);
    }

    #[test]
    fn device_operation_busy_keeps_its_code_and_retry_after() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            request_id: "req".to_string(),
            code: "device_operation_busy".to_string(),
            message: "Операция устройства ещё завершается.".to_string(),
            retry_after_seconds: Some(30),
        };

        assert_eq!(
            CoreApiError::from(error),
            CoreApiError::Rejected {
                code: "device_operation_busy".to_string(),
                message: "Операция устройства ещё завершается.".to_string(),
                retry_after_seconds: Some(30),
            },
        );
    }

    #[test]
    fn structured_rate_limit_keeps_bounded_retry_after() {
        let error = ClientApiError::Api {
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            request_id: "req".to_string(),
            code: "connection_stall_recycle_rate_limited".to_string(),
            message: "Retry later".to_string(),
            retry_after_seconds: Some(120),
        };

        assert!(matches!(
            CoreApiError::from(error),
            CoreApiError::Rejected {
                retry_after_seconds: Some(120),
                ..
            }
        ));
    }

    #[test]
    fn critical_update_rejection_opens_the_required_update_state() {
        let error = CoreApiError::Rejected {
            code: "critical_update_required".to_string(),
            message: "Для подключения необходимо обновить приложение.".to_string(),
            retry_after_seconds: None,
        };

        assert!(matches!(CoreError::from(error), CoreError::UpdateRequired));
    }
}
