use async_trait::async_trait;
use futures_util::{stream, StreamExt};
use nelomai_client_api::{
    AccessSnapshot, BackgroundTokenResponse, ClientApi, ClientApiError, DiagnosticUploadRequest,
    DiagnosticUploadResponse, ProbePath, RuntimeLogin,
};
use nelomai_client_core::{
    AllowRuntimeStart, ClientCore, ConnectOptions, ConnectionMetricsContext, CoreApi, CoreApiError,
    CoreError, CoreLocalStop, CoreLogEvent, CoreLogger, CoreState, MeasuredRoute, Phase,
    PhysicalNetworkPollOutcome, RuntimeAuthProvider, RuntimeStartPreflight,
    SavedSplitTunnelAddressRules, SplitTunnelSyncOutcome, StalledDataPlaneRecovery,
    StalledDataPlaneRecoveryOutcome, StartCancellationEpoch, StartProbeRefresh, StartProbeRetries,
};
use nelomai_client_storage::{MemorySplitTunnelStore, RuntimeStateStore, SplitTunnelStore};
use nelomai_client_tunnel::{TunnelController, TunnelPlatform};
use nelomai_contracts::{
    AppNotificationList, AppNotificationReadResponse, BindPeerRequest, Bootstrap, Connection,
    ConnectionIntentCapabilityResponse, EgressMode, Layer, OperationReconcileRequest,
    OperationReconcileResponse, PeerBinding, PeerBindingResponse, PeerOptions, ProbeFailureCode,
    ProbeResult, ProbeResults, RouteMode, ServerCandidatesResponse, SplitTunnelAddressRuleScope,
    SplitTunnelAddressRuleUpdate, SplitTunnelPolicy, SplitTunnelSelectedPackage,
    SplitTunnelSettingsUpdate, TicConnectionMode, UpdateState,
};
#[cfg(not(target_os = "android"))]
use std::sync::Weak;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
#[cfg(not(target_os = "android"))]
use tokio::sync::{watch, OwnedMutexGuard};
use tokio::sync::{Mutex as AsyncMutex, Notify};

const PROBE_REFRESH_SECONDS: i64 = 300;
const START_PROBE_EXPIRY_MARGIN_SECONDS: i64 = 30;

// Diagnostic uploads retry every failure through their own persistent queue.
// Preserve a bounded reason here before the general CoreApiError conversion
// collapses transport failures and HTTP 5xx into Retryable. Never copy URLs,
// server messages, response bodies or arbitrary server codes into the journal.
fn diagnostic_upload_error(error: ClientApiError) -> CoreApiError {
    if matches!(&error, ClientApiError::Api { status, code, .. }
        if status.as_u16() == 401 || code == "access_expired")
    {
        let mut error = CoreApiError::from(error);
        if let CoreApiError::Rejected { message, .. } = &mut error {
            *message = "Не удалось отправить диагностику.".into();
        }
        return error;
    }
    let code = match &error {
        ClientApiError::Transport(error) if error.is_timeout() => "diagnostics_timeout".into(),
        ClientApiError::Transport(error) if error.is_connect() => {
            "diagnostics_connect_failed".into()
        }
        ClientApiError::Transport(error) if error.is_decode() => {
            "diagnostics_response_decode_failed".into()
        }
        ClientApiError::Transport(error) if error.is_body() => "diagnostics_body_failed".into(),
        ClientApiError::Transport(_) => "diagnostics_transport_failed".into(),
        ClientApiError::ControlTransportUnavailable => "diagnostics_connect_failed".into(),
        ClientApiError::Api { status, .. }
        | ClientApiError::InvalidErrorResponse { status, .. } => {
            format!("diagnostics_http_{}", status.as_u16())
        }
        ClientApiError::InvalidBaseUrl(_)
        | ClientApiError::InvalidAppVersion(_)
        | ClientApiError::InvalidPayload { .. }
        | ClientApiError::PayloadTooLarge { .. } => "diagnostics_invalid_request".into(),
    };
    CoreApiError::Rejected {
        code,
        message: "Не удалось отправить диагностику.".into(),
        retry_after_seconds: error.retry_after_seconds(),
    }
}

pub type LoginParameters = RuntimeLogin;

#[async_trait]
pub trait ApplicationApi: CoreApi {
    #[cfg(not(target_os = "android"))]
    fn standby_probe_batch(self: Arc<Self>) -> Result<Arc<Self>, CoreApiError> {
        Ok(self)
    }

    async fn peer_options(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<PeerOptions, CoreApiError>;
    async fn bind_peer(
        &self,
        access_token: &AccessSnapshot,
        request: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, CoreApiError>;
    async fn bind_peer_observing_retry_after(
        &self,
        access_token: &AccessSnapshot,
        request: &BindPeerRequest,
        _retry_at: &StdMutex<Option<tokio::time::Instant>>,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        self.bind_peer(access_token, request).await
    }
    async fn unbind_peer(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<PeerBindingResponse, CoreApiError>;
    async fn server_candidates(
        &self,
        access_token: &AccessSnapshot,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError>;
    async fn probe_latency_ms(&self, probe_url: &str) -> Option<f64>;
    async fn probe_fresh_latency_ms(&self, probe_url: &str) -> Option<f64> {
        self.probe_latency_ms(probe_url).await
    }
    async fn probe_fresh_latency_ms_resolved(
        &self,
        probe_url: &str,
        _resolved_ip: std::net::IpAddr,
    ) -> Option<f64> {
        self.probe_fresh_latency_ms(probe_url).await
    }
    async fn probe_candidate_latency_ms(&self, probe_url: &str) -> Result<f64, ProbeFailureCode> {
        self.probe_latency_ms(probe_url)
            .await
            .ok_or(ProbeFailureCode::Unknown)
    }
    async fn probe_candidate_sample(
        &self,
        probe_url: &str,
    ) -> Result<(f64, Option<ProbePath>), ProbeFailureCode> {
        self.probe_candidate_latency_ms(probe_url)
            .await
            .map(|ms| (ms, None))
    }
    async fn background_token(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<BackgroundTokenResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_capabilities(
        &self,
        _background_token: &str,
    ) -> Result<ConnectionIntentCapabilityResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn background_candidates(
        &self,
        _background_token: &str,
        _layer: Layer,
        _egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn reconcile_background_operation(
        &self,
        _background_token: &str,
        _request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn upload_diagnostics(
        &self,
        _access_token: &AccessSnapshot,
        _request: &DiagnosticUploadRequest,
    ) -> Result<DiagnosticUploadResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn notifications(
        &self,
        _access_token: &AccessSnapshot,
        _cursor: Option<i64>,
        _limit: u32,
    ) -> Result<AppNotificationList, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn mark_notification_read(
        &self,
        _access_token: &AccessSnapshot,
        _message_id: i64,
    ) -> Result<AppNotificationReadResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn mark_all_notifications_read(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<AppNotificationReadResponse, CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn register_push_token(
        &self,
        _access_token: &AccessSnapshot,
        _token: &str,
    ) -> Result<(), CoreApiError> {
        Err(CoreApiError::Retryable)
    }
    async fn unregister_push_token(
        &self,
        _access_token: &AccessSnapshot,
    ) -> Result<(), CoreApiError> {
        Ok(())
    }
}

#[async_trait]
impl ApplicationApi for ClientApi {
    #[cfg(windows)]
    fn standby_probe_batch(self: Arc<Self>) -> Result<Arc<Self>, CoreApiError> {
        // Pre-VPN sockets can still be pooled after Windows changes routes.
        // Leave WFP and the control transport intact, and measure on new sockets.
        Ok(Arc::new(self.isolated_probe_client()?))
    }

    async fn peer_options(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<PeerOptions, CoreApiError> {
        ClientApi::peer_options(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn bind_peer(
        &self,
        access_token: &AccessSnapshot,
        request: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        ClientApi::bind_peer(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(Into::into)
    }

    async fn bind_peer_observing_retry_after(
        &self,
        access_token: &AccessSnapshot,
        request: &BindPeerRequest,
        retry_at: &StdMutex<Option<tokio::time::Instant>>,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        ClientApi::bind_peer_observing_retry_after(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
            Some(retry_at),
        )
        .await
        .map_err(|error| {
            let acknowledged_delay = retry_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some();
            match error {
                ClientApiError::Api {
                    status,
                    code,
                    message,
                    retry_after_seconds,
                    ..
                } if acknowledged_delay && status.is_server_error() => CoreApiError::Rejected {
                    code,
                    message,
                    retry_after_seconds,
                },
                ClientApiError::InvalidErrorResponse { .. } if acknowledged_delay => {
                    CoreApiError::Retryable
                }
                other => other.into(),
            }
        })
    }

    async fn unbind_peer(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<PeerBindingResponse, CoreApiError> {
        ClientApi::unbind_peer(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn server_candidates(
        &self,
        access_token: &AccessSnapshot,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError> {
        ClientApi::server_candidates(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            layer,
            egress_mode,
        )
        .await
        .map_err(Into::into)
    }

    async fn probe_latency_ms(&self, probe_url: &str) -> Option<f64> {
        ClientApi::probe_latency_ms(self, probe_url).await
    }

    async fn probe_fresh_latency_ms(&self, probe_url: &str) -> Option<f64> {
        ClientApi::probe_fresh_latency_ms(self, probe_url).await
    }

    async fn probe_fresh_latency_ms_resolved(
        &self,
        probe_url: &str,
        resolved_ip: std::net::IpAddr,
    ) -> Option<f64> {
        ClientApi::probe_fresh_latency_ms_resolved(self, probe_url, resolved_ip).await
    }

    async fn probe_candidate_latency_ms(&self, probe_url: &str) -> Result<f64, ProbeFailureCode> {
        ClientApi::probe_candidate_latency_ms(self, probe_url).await
    }
    async fn probe_candidate_sample(
        &self,
        probe_url: &str,
    ) -> Result<(f64, Option<ProbePath>), ProbeFailureCode> {
        ClientApi::probe_candidate_sample(self, probe_url).await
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

    async fn background_capabilities(
        &self,
        background_token: &str,
    ) -> Result<ConnectionIntentCapabilityResponse, CoreApiError> {
        ClientApi::background_capabilities(self, background_token)
            .await
            .map_err(Into::into)
    }

    async fn background_candidates(
        &self,
        background_token: &str,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, CoreApiError> {
        ClientApi::background_candidates(self, background_token, layer, egress_mode)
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

    async fn upload_diagnostics(
        &self,
        access_token: &AccessSnapshot,
        request: &DiagnosticUploadRequest,
    ) -> Result<DiagnosticUploadResponse, CoreApiError> {
        ClientApi::upload_diagnostics(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            request,
        )
        .await
        .map_err(diagnostic_upload_error)
    }

    async fn notifications(
        &self,
        access_token: &AccessSnapshot,
        cursor: Option<i64>,
        limit: u32,
    ) -> Result<AppNotificationList, CoreApiError> {
        ClientApi::notifications(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            cursor,
            limit,
        )
        .await
        .map_err(Into::into)
    }

    async fn mark_notification_read(
        &self,
        access_token: &AccessSnapshot,
        message_id: i64,
    ) -> Result<AppNotificationReadResponse, CoreApiError> {
        ClientApi::mark_notification_read(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            message_id,
        )
        .await
        .map_err(Into::into)
    }

    async fn mark_all_notifications_read(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<AppNotificationReadResponse, CoreApiError> {
        ClientApi::mark_all_notifications_read(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map_err(Into::into)
    }

    async fn register_push_token(
        &self,
        access_token: &AccessSnapshot,
        token: &str,
    ) -> Result<(), CoreApiError> {
        ClientApi::register_push_token(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
            token,
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }

    async fn unregister_push_token(
        &self,
        access_token: &AccessSnapshot,
    ) -> Result<(), CoreApiError> {
        ClientApi::unregister_push_token(
            &self.clone().with_access_snapshot(access_token)?,
            access_token.access_token(),
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
}

#[derive(Debug, Error)]
pub enum ApplicationError {
    #[error("автоматическое восстановление отложено до пробуждения")]
    RecoveryDeferred,
    #[error("защищённое хранилище недоступно")]
    Storage,
    #[error("не удалось определить текущее время")]
    Clock,
    #[error(transparent)]
    Api(#[from] CoreApiError),
    #[error(transparent)]
    Core(CoreError),
}

impl From<CoreError> for ApplicationError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::RecoveryDeferred => Self::RecoveryDeferred,
            other => Self::Core(other),
        }
    }
}

#[derive(Clone)]
struct CachedProbes {
    desktop_network: Option<String>,
    #[cfg(not(target_os = "android"))]
    desktop_paths: Vec<ProbePath>,
    measured_at_unix: i64,
    valid_until_unix: i64,
    results: ProbeResults,
    android_route: Option<MeasuredRoute>,
}

/// Ask the kernel which local address it would select for the actual peer.
/// A datagram connect does not send data. The IPv4 default route alone cannot
/// identify an IPv6 path or a transient handoff during the parallel batch.
#[cfg(not(target_os = "android"))]
fn probe_paths_current(paths: &[ProbePath]) -> Option<bool> {
    for path in paths {
        let bind = if path.remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = std::net::UdpSocket::bind(bind).ok()?;
        socket.connect(path.remote).ok()?;
        if socket.local_addr().ok()?.ip() != path.local {
            return Some(false);
        }
    }
    Some(true)
}

impl CachedProbes {
    fn for_start(
        self,
        measurement: Option<&mut StartMeasurement>,
        start: tokio::time::Instant,
        now: i64,
    ) -> ProbeResults {
        if let Some(out) = measurement {
            let age = self
                .android_route
                .as_ref()
                .map_or(0, |route| route.started.elapsed().as_secs() as i64);
            let effective_now = now.max(self.measured_at_unix.saturating_add(age));
            out.valid_until = Some(start_probe_deadline(
                start,
                effective_now,
                self.measured_at_unix,
                self.valid_until_unix,
            ));
            #[cfg(not(target_os = "android"))]
            if self.desktop_network.is_some() {
                out.desktop = Some(self.clone());
            }
            out.route = self.android_route;
        }
        self.results
    }
}

#[derive(Default)]
struct StartMeasurement {
    #[cfg(not(target_os = "android"))]
    desktop: Option<CachedProbes>,
    route: Option<MeasuredRoute>,
    valid_until: Option<tokio::time::Instant>,
}

// Carry the remaining TTL into Core so time spent waiting for admission,
// tokens, or the journal also counts against the first dispatch.
fn start_probe_deadline(
    start: tokio::time::Instant,
    now: i64,
    measured_at: i64,
    candidate_expires: i64,
) -> tokio::time::Instant {
    let end = candidate_expires.min(measured_at.saturating_add(PROBE_REFRESH_SECONDS));
    start + Duration::from_secs(end.saturating_sub(now).clamp(0, PROBE_REFRESH_SECONDS) as u64)
}

enum ProbeRefresh<'a> {
    Normal,
    #[cfg(not(target_os = "android"))]
    Standby,
    Start(StartCancellationEpoch, &'a mut StartMeasurement),
    AndroidWarmup(StartCancellationEpoch, AccessSnapshot),
    AndroidStart {
        epoch: StartCancellationEpoch,
        retry: bool,
        measurement: &'a mut StartMeasurement,
    },
    #[cfg(not(target_os = "android"))]
    Forced(StartCancellationEpoch, Option<&'a mut StartMeasurement>),
}

#[derive(Default)]
struct ProbeCache {
    binding: Option<Arc<PeerBinding>>,
    tic_ipv4: Option<CachedProbes>,
    tic_ipv6: Option<CachedProbes>,
    stray: Option<CachedProbes>,
}

// A definitive rejection from the exact post-401 replay has the same
// cache consequence as the original Start, even with no probe retry left.
fn invalidate_rejected_start_probes(
    cache: &StdMutex<ProbeCache>,
    layer: Layer,
    egress: EgressMode,
    result: &Result<Connection, CoreError>,
) {
    if matches!(result, Err(CoreError::Api(CoreApiError::Rejected { code, .. }))
        if nelomai_client_core::android_start_requires_remeasurement(code))
    {
        if let Ok(mut cache) = cache.lock() {
            cache.set(layer, egress, None);
        }
    }
}

fn requested_binding_matches(request: &BindPeerRequest, binding: &PeerBinding) -> bool {
    binding.preference_revision.is_some()
        && request.expected_binding_id.as_deref() == Some(binding.id.as_str())
        && request.peer_id == binding.peer_id
        && request.preferred_layer == binding.preferred_layer
        && request.tic_connection_mode == binding.tic_connection_mode
        && request.route_mode == binding.route_mode
        && request.egress_mode == binding.egress_mode
}

impl ProbeCache {
    fn get(&self, layer: Layer, egress_mode: EgressMode) -> Option<&CachedProbes> {
        match (layer, egress_mode) {
            (Layer::Tic, EgressMode::Ipv4) => self.tic_ipv4.as_ref(),
            (Layer::Tic, EgressMode::PreferIpv6) => self.tic_ipv6.as_ref(),
            (Layer::Stray, _) => self.stray.as_ref(),
        }
    }

    fn set(&mut self, layer: Layer, egress_mode: EgressMode, value: Option<CachedProbes>) {
        match (layer, egress_mode) {
            (Layer::Tic, EgressMode::Ipv4) => self.tic_ipv4 = value,
            (Layer::Tic, EgressMode::PreferIpv6) => self.tic_ipv6 = value,
            (Layer::Stray, _) => self.stray = value,
        }
    }
}

/// Result of the existing cleanup worker, before any automatic restart.
/// The source and cancellation epoch are captured under the lifecycle gate.
#[derive(Debug)]
pub struct PendingStopCompletion {
    pub cleaned_pair: Option<nelomai_client_tunnel::redundancy::SessionScope>,
    #[cfg(not(target_os = "android"))]
    pub cleaned_singleton: bool,
    #[cfg(not(target_os = "android"))]
    pub cleaned_base: Option<CleanedBaseSession>,
    pub connection: Connection,
    pub cancel_epoch: StartCancellationEpoch,
}

/// A V2 panel session with one native tunnel. An accepted Stop may project a
/// different session on the same lease. Never derive ownership from that view.
#[cfg(not(target_os = "android"))]
#[derive(Debug)]
pub struct CleanedBaseSession {
    pub session_id: String,
    pub lease_id: String,
    pub can_recover: bool,
}

pub struct ClientApplication<A, S, T, L> {
    api: Arc<A>,
    auth: Arc<dyn RuntimeAuthProvider>,
    core: ClientCore<A, S, T, L>,
    logger: Arc<L>,
    start_preflight: Arc<dyn RuntimeStartPreflight>,
    lifecycle_gate: Arc<AsyncMutex<()>>,
    #[cfg(not(target_os = "android"))]
    unbind_lifecycle: watch::Sender<Weak<OwnedMutexGuard<()>>>,
    #[cfg(not(target_os = "android"))]
    unbind_stop_gate: AsyncMutex<()>,
    probe_gate: AsyncMutex<()>,
    pending_stop_wake: Notify,
    probe_cache: StdMutex<ProbeCache>,
}

#[cfg(not(target_os = "android"))]
struct DesktopProbeAdmission<'a> {
    owner: &'a dyn nelomai_client_core::StartAdmission,
    check: Option<Box<dyn Fn() -> StartProbeRefresh<'a> + Send + Sync + 'a>>,
}

#[cfg(not(target_os = "android"))]
impl nelomai_client_core::StartAdmission for DesktopProbeAdmission<'_> {
    fn allows_start(&self) -> bool {
        self.owner.allows_start()
    }

    fn desktop_probe_check(&self) -> Option<StartProbeRefresh<'_>> {
        self.check.as_ref().map(|check| check())
    }

    #[cfg(target_os = "macos")]
    fn macos_wake(&self) -> Option<&nelomai_client_core::MacosStartWake> {
        self.owner.macos_wake()
    }
}

#[cfg(target_os = "macos")]
impl<S, T, L> ClientApplication<ClientApi, S, T, L> {
    pub async fn probe_wake_control_network(&self) -> bool {
        self.api.probe_wake_control_network().await
    }
}

impl<A, S, T, L> ClientApplication<A, S, T, L>
where
    A: ApplicationApi,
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
        Self::with_split_tunnel_store_and_preflight(
            api,
            store,
            split_tunnel_store,
            auth,
            local,
            logger,
            Arc::new(AllowRuntimeStart),
        )
    }

    pub fn with_split_tunnel_store_and_preflight(
        api: Arc<A>,
        store: Arc<S>,
        split_tunnel_store: Arc<dyn SplitTunnelStore>,
        auth: Arc<dyn RuntimeAuthProvider>,
        local: Arc<CoreLocalStop<T>>,
        logger: Arc<L>,
        start_preflight: Arc<dyn RuntimeStartPreflight>,
    ) -> Self {
        let lifecycle_gate = local.runtime_writer_gates().lifecycle();
        let core = ClientCore::with_split_tunnel_store(
            api.clone(),
            store.clone(),
            split_tunnel_store,
            auth.clone(),
            local,
            logger.clone(),
        );
        Self {
            api,
            auth,
            core,
            logger,
            start_preflight,
            lifecycle_gate,
            #[cfg(not(target_os = "android"))]
            unbind_lifecycle: watch::Sender::new(Weak::new()),
            #[cfg(not(target_os = "android"))]
            unbind_stop_gate: AsyncMutex::new(()),
            probe_gate: AsyncMutex::new(()),
            pending_stop_wake: Notify::new(),
            probe_cache: StdMutex::new(ProbeCache::default()),
        }
    }

    pub fn with_start_network_changes(
        mut self,
        network_changes: tokio::sync::watch::Receiver<()>,
    ) -> Self {
        self.core = self.core.with_start_network_changes(network_changes);
        self
    }

    pub fn with_android_start_route(
        mut self,
        network_available: tokio::sync::watch::Receiver<()>,
        route: impl Fn() -> Option<std::num::NonZeroU64> + Send + Sync + 'static,
    ) -> Self {
        self.core = self.core.with_android_start_route(network_available, route);
        self
    }

    pub fn with_android_probe_route(
        mut self,
        route: impl Fn() -> Option<std::num::NonZeroU64> + Send + Sync + 'static,
    ) -> Self {
        self.core = self.core.with_android_probe_route(route);
        self
    }

    pub async fn login(
        &self,
        parameters: LoginParameters,
        now_unix: i64,
    ) -> Result<Bootstrap, ApplicationError> {
        // The owner drains the shared lifecycle/Core writers before issuance.
        // Do not retain this lock while asking the owner to acquire it.
        self.auth.login(parameters).await?;
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.clear_probe_cache()?;
        self.observe_bootstrap_binding(Box::pin(self.core.bootstrap(now_unix)).await?)
    }

    pub async fn peer_options(&self) -> Result<PeerOptions, ApplicationError> {
        let access_token = self.access_token().await?;
        let mut options = match self.api.peer_options(&access_token).await {
            Ok(options) => options,
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api.peer_options(&access_token).await?
            }
            Err(error) => return Err(error.into()),
        };
        options
            .peers
            .sort_by_key(|peer| peer.last_handshake_at.is_some());
        Ok(options)
    }

    pub async fn probe_connection_latency_ms(
        &self,
        probe_url: &str,
    ) -> Result<f64, ProbeFailureCode> {
        self.api.probe_candidate_latency_ms(probe_url).await
    }

    pub async fn probe_fresh_connection_latency_ms(&self, probe_url: &str) -> Option<f64> {
        self.api.probe_fresh_latency_ms(probe_url).await
    }

    pub async fn probe_fresh_connection_latency_ms_resolved(
        &self,
        probe_url: &str,
        resolved_ip: std::net::IpAddr,
    ) -> Option<f64> {
        self.api
            .probe_fresh_latency_ms_resolved(probe_url, resolved_ip)
            .await
    }

    pub fn set_split_tunnel_installed_packages(&self, packages: Vec<SplitTunnelSelectedPackage>) {
        self.core.set_split_tunnel_installed_packages(packages);
    }

    pub fn set_killswitch_preference(&self, enabled: bool) {
        self.core.set_killswitch_preference(enabled);
    }

    pub async fn killswitch_supported_for_enable(&self) -> Result<bool, ApplicationError> {
        self.core
            .killswitch_supported_for_enable()
            .await
            .map_err(Into::into)
    }

    pub async fn killswitch_status(
        &self,
    ) -> Result<Option<nelomai_client_tunnel::KillSwitchState>, ApplicationError> {
        self.core.killswitch_status().await.map_err(Into::into)
    }

    pub async fn killswitch_path_health(&self) -> Result<Option<bool>, ApplicationError> {
        self.core.killswitch_path_health().await.map_err(Into::into)
    }

    pub async fn apply_killswitch_preference(
        &self,
        enabled: bool,
        check_disable: impl FnOnce() -> Result<(), CoreError>,
        commit_disable: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<Option<nelomai_client_tunnel::KillSwitchState>, ApplicationError> {
        let _lifecycle = self.lifecycle_gate.lock().await;
        self.core
            .apply_killswitch_preference(enabled, check_disable, commit_disable)
            .await
            .map_err(Into::into)
    }

    pub async fn release_stopped_killswitch(
        &self,
        check_disable: impl FnOnce() -> Result<(), CoreError>,
        commit_disable: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<(), ApplicationError> {
        let _lifecycle = self.lifecycle_gate.lock().await;
        self.core
            .release_stopped_killswitch(check_disable, commit_disable)
            .await
            .map_err(Into::into)
    }

    pub fn set_dns_servers(&self, servers: Vec<std::net::IpAddr>) {
        self.core.set_dns_servers(servers);
    }

    pub async fn synchronize_split_tunnel(
        &self,
        now_unix: i64,
        force_full: bool,
    ) -> Result<SplitTunnelSyncOutcome, ApplicationError> {
        Box::pin(self.core.synchronize_split_tunnel(now_unix, force_full))
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn synchronize_split_tunnel_guarded(
        &self,
        now_unix: i64,
        retry_revision: bool,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<SplitTunnelSyncOutcome, ApplicationError> {
        if retry_revision {
            return Box::pin(
                self.core
                    .retry_split_tunnel_revision_guarded(now_unix, allowed),
            )
            .await
            .map_err(Into::into);
        }
        Box::pin(
            self.core
                .synchronize_split_tunnel_guarded(now_unix, false, allowed),
        )
        .await
        .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn synchronize_split_tunnel_for_wake(
        &self,
        now_unix: i64,
        retry_revision: bool,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<SplitTunnelSyncOutcome, ApplicationError> {
        let preflight = self.start_preflight.clone();
        Box::pin(self.core.synchronize_split_tunnel_for_wake(
            now_unix,
            retry_revision,
            wake_stamp,
            move || allowed() && preflight.check_start_barrier().is_ok(),
        ))
        .await
        .map_err(Into::into)
    }

    pub async fn save_split_tunnel_settings(
        &self,
        request: &SplitTunnelSettingsUpdate,
        now_unix: i64,
    ) -> Result<SplitTunnelPolicy, ApplicationError> {
        Box::pin(self.core.save_split_tunnel_settings(request, now_unix))
            .await
            .map_err(Into::into)
    }

    pub async fn add_split_tunnel_address_rule(
        &self,
        request: &SplitTunnelAddressRuleUpdate,
        now_unix: i64,
    ) -> Result<SavedSplitTunnelAddressRules, ApplicationError> {
        Box::pin(self.core.add_split_tunnel_address_rule(request, now_unix))
            .await
            .map_err(Into::into)
    }

    pub async fn remove_split_tunnel_address_rule(
        &self,
        rule_id: i64,
        scope: SplitTunnelAddressRuleScope,
        now_unix: i64,
    ) -> Result<SavedSplitTunnelAddressRules, ApplicationError> {
        Box::pin(
            self.core
                .remove_split_tunnel_address_rule(rule_id, scope, now_unix),
        )
        .await
        .map_err(Into::into)
    }

    pub async fn split_tunnel_warning(&self) -> Option<String> {
        self.core.split_tunnel_warning().await
    }

    pub async fn poll_physical_network(
        &self,
        now_unix: i64,
    ) -> Result<PhysicalNetworkPollOutcome, ApplicationError> {
        self.core
            .poll_physical_network(now_unix)
            .await
            .map_err(Into::into)
    }

    pub async fn poll_physical_network_guarded(
        &self,
        now_unix: i64,
        allowed: impl Fn() -> bool + Send + Sync,
    ) -> Result<PhysicalNetworkPollOutcome, ApplicationError> {
        self.core
            .poll_physical_network_guarded(now_unix, allowed)
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn poll_physical_network_for_wake(
        &self,
        now_unix: i64,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<PhysicalNetworkPollOutcome, ApplicationError> {
        let preflight = self.start_preflight.clone();
        self.core
            .poll_physical_network_for_wake(now_unix, wake_stamp, move || {
                allowed() && preflight.check_start_barrier().is_ok()
            })
            .await
            .map_err(Into::into)
    }

    pub fn cached_split_tunnel_policy(
        &self,
    ) -> Result<Option<SplitTunnelPolicy>, ApplicationError> {
        self.core.cached_split_tunnel_policy().map_err(Into::into)
    }

    pub async fn saved_split_tunnel_policy(
        &self,
        platform: TunnelPlatform,
    ) -> Result<Option<SplitTunnelPolicy>, ApplicationError> {
        self.core
            .saved_split_tunnel_policy(platform)
            .await
            .map_err(Into::into)
    }

    pub async fn split_tunnel_capabilities(
        &self,
    ) -> Result<nelomai_client_tunnel::TunnelCapabilities, ApplicationError> {
        self.core
            .split_tunnel_capabilities()
            .await
            .map_err(Into::into)
    }

    pub async fn connection_intent_tunnel_options(
        &self,
        layer: Layer,
        route_mode: RouteMode,
        now_unix: i64,
    ) -> Result<nelomai_client_tunnel::TunnelOptions, ApplicationError> {
        self.core
            .connection_intent_tunnel_options(layer, route_mode, now_unix)
            .await
            .map_err(Into::into)
    }

    pub async fn split_tunnel_settings_require_reconnect(
        &self,
        request: &SplitTunnelSettingsUpdate,
    ) -> Result<bool, ApplicationError> {
        self.core
            .split_tunnel_settings_require_reconnect(request)
            .await
            .map_err(Into::into)
    }

    pub async fn bind_peer(
        &self,
        request: BindPeerRequest,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        self.bind_peer_guarded(request, &|| true).await
    }

    pub async fn bind_peer_guarded(
        &self,
        request: BindPeerRequest,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        self.bind_peer_with_cancellation(request, admission, None, false)
            .await
    }

    pub async fn bind_peer_for_android_legacy_start(
        &self,
        request: BindPeerRequest,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        self.bind_peer_with_cancellation(request, &|| true, None, true)
            .await
    }

    pub async fn bind_peer_for_start(
        &self,
        mut request: BindPeerRequest,
        fresh_binding: Option<&PeerBinding>,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        request.expected_preference_revision = fresh_binding
            .filter(|binding| {
                request.expected_binding_id.as_deref() == Some(binding.id.as_str())
                    && request.peer_id == binding.peer_id
            })
            .and_then(|binding| binding.preference_revision);
        let started = Instant::now();
        let result = self
            .bind_peer_with_cancellation(request, &|| true, Some(cancel_epoch), false)
            .await;
        self.record_start_stage("connection.start_binding", started);
        result
    }

    /// Only pass the authenticated bootstrap of this Start, never a UI snapshot.
    pub fn start_binding_is_current(
        &self,
        request: &BindPeerRequest,
        fresh_binding: Option<&PeerBinding>,
    ) -> Result<bool, ApplicationError> {
        let Some(binding) = fresh_binding else {
            return Ok(false);
        };
        Ok(requested_binding_matches(request, binding)
            && request
                .expected_preference_revision
                .is_none_or(|revision| Some(revision) == binding.preference_revision)
            && self
                .probe_cache
                .lock()
                .map_err(|_| ApplicationError::Storage)?
                .binding
                .as_deref()
                == Some(binding))
    }

    #[cfg(not(target_os = "android"))]
    pub async fn ensure_desktop_start_binding(
        &self,
        request: BindPeerRequest,
        fresh_binding: Option<&PeerBinding>,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<(), ApplicationError> {
        let _lifecycle = self.lifecycle_gate.lock().await;
        if !admission.allows_start() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        self.core.prepare_binding_change_guarded(admission).await?;
        if self.start_binding_is_current(&request, fresh_binding)? {
            return Ok(());
        }
        self.bind_peer_locked(request, admission, None, false)
            .await
            .map(drop)
    }

    async fn bind_peer_with_cancellation(
        &self,
        request: BindPeerRequest,
        admission: &dyn nelomai_client_core::StartAdmission,
        cancel_epoch: Option<StartCancellationEpoch>,
        refresh_legacy_start_transport: bool,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        let allowed = || admission.allows_start();
        let _lifecycle_guard = self
            .core
            .await_with_start_cancellation(cancel_epoch, self.lifecycle_gate.lock())
            .await?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        self.core.prepare_binding_change_guarded(admission).await?;
        self.bind_peer_locked(
            request,
            admission,
            cancel_epoch,
            refresh_legacy_start_transport,
        )
        .await
    }

    async fn bind_peer_locked(
        &self,
        request: BindPeerRequest,
        admission: &dyn nelomai_client_core::StartAdmission,
        cancel_epoch: Option<StartCancellationEpoch>,
        refresh_legacy_start_transport: bool,
    ) -> Result<PeerBindingResponse, ApplicationError> {
        let allowed = || admission.allows_start();
        let mut access_token = self.access_token().await?;
        let _probe_guard = self
            .core
            .await_with_start_cancellation(cancel_epoch, self.probe_gate.lock())
            .await?;
        // A delayed copy may only update the exact binding and preference revision.
        let mut network_changes = cancel_epoch
            .filter(|_| {
                request.expected_binding_id.is_some()
                    && request.expected_preference_revision.is_some()
            })
            .and_then(|_| self.core.start_network_change_observer());
        let mut replayed_after_handoff = false;
        let mut refreshed = false;
        let response = loop {
            if !allowed() {
                return Err(ApplicationError::RecoveryDeferred);
            }
            if refresh_legacy_start_transport {
                // Check after the gates and again after owner refresh. A
                // dispatched legacy bind keeps its existing reply handling.
                self.prepare_android_start_transport(Duration::ZERO)?;
            }
            let observe_retry_after = network_changes.is_some();
            let retry_at = StdMutex::new(None);
            let send = || async {
                if observe_retry_after {
                    self.api
                        .bind_peer_observing_retry_after(&access_token, &request, &retry_at)
                        .await
                } else {
                    self.api.bind_peer(&access_token, &request).await
                }
            };
            let result = if let Some(epoch) = cancel_epoch {
                self.core
                    .await_start_binding(
                        epoch,
                        &mut network_changes,
                        &mut replayed_after_handoff,
                        &retry_at,
                        send,
                    )
                    .await?
            } else {
                send().await
            };
            match result {
                Err(CoreApiError::Unauthorized) if !refreshed && allowed() => {
                    if let Some(epoch) = cancel_epoch {
                        self.core.check_start_cancellation(epoch)?;
                    }
                    access_token = self.core.refresh_access_token(&access_token).await?;
                    refreshed = true;
                }
                result => break result?,
            }
        };
        // The UI reasserts preferences on every Start. Keep measurements
        // only after the panel confirms the same revision and exact binding.
        let unchanged = cancel_epoch.is_some()
            && response.binding.as_ref().is_some_and(|binding| {
                requested_binding_matches(&request, binding)
                    && request.expected_preference_revision == binding.preference_revision
            });
        let observes_network = self.core.start_network_change_observer().is_some();
        if observes_network || cfg!(not(target_os = "android")) {
            // A desktop rebind discards the old results but the next batch
            // already belongs to this response and needs its network check.
            self.observe_probe_binding(response.binding.as_ref(), observes_network && unchanged)?;
        } else {
            self.clear_probe_cache()?;
        }
        Ok(response)
    }

    pub async fn unbind_peer(&self) -> Result<PeerBindingResponse, ApplicationError> {
        self.unbind_peer_with_cleanup(|| {}).await
    }

    pub async fn unbind_peer_with_cleanup(
        &self,
        cleanup: impl FnOnce(),
    ) -> Result<PeerBindingResponse, ApplicationError> {
        #[cfg(target_os = "android")]
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        // Only desktop Stop can join this writer. Its strong reference keeps
        // other writers out even if Unbind is dropped during native close.
        #[cfg(not(target_os = "android"))]
        let _lifecycle_guard = {
            let guard = Arc::new(self.lifecycle_gate.clone().lock_owned().await);
            self.unbind_lifecycle.send_replace(Arc::downgrade(&guard));
            guard
        };
        let _probe_guard = self.probe_gate.lock().await;
        let access_token = self.access_token().await?;
        let response = match self.api.unbind_peer(&access_token).await {
            Ok(response) => response,
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api.unbind_peer(&access_token).await?
            }
            Err(error) => return Err(error.into()),
        };
        // Invalidate the old peer before releasing lifecycle ownership, even
        // if the local half has to be retried after the panel accepts unbind.
        #[cfg(not(target_os = "android"))]
        {
            self.unbind_lifecycle.send_replace(Weak::new());
            self.core.signal_start_cancellation();
            // Drain the Stop already admitted before completing Unbind.
            drop(self.unbind_stop_gate.lock().await);
        }
        // The panel has released the binding. Cleanup must run even on a
        // failed local Stop, while a new binding still cannot overtake us.
        let local = self.core.complete_unbind().await;
        cleanup();
        local?;
        self.clear_probe_cache()?;
        Ok(response)
    }

    pub async fn logout(&self) -> Result<(), ApplicationError> {
        // Enter the protected owner without waiting for lifecycle/probe gates.
        let result = self.core.sign_out().await;
        self.clear_probe_cache()?;
        result.map_err(Into::into)
    }

    pub async fn background_token_for_device(
        &self,
        expected_device_id: &str,
        now_unix: i64,
    ) -> Result<Option<BackgroundTokenResponse>, ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        let bootstrap = self.core.bootstrap(now_unix).await?;
        if bootstrap.device.id != expected_device_id {
            return Ok(None);
        }
        let access_token = self.access_token().await?;
        match ApplicationApi::background_token(self.api.as_ref(), &access_token).await {
            Ok(response) => Ok(Some(response)),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                ApplicationApi::background_token(self.api.as_ref(), &access_token)
                    .await
                    .map(Some)
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn upload_diagnostics(
        &self,
        request: &DiagnosticUploadRequest,
    ) -> Result<DiagnosticUploadResponse, ApplicationError> {
        let access = self.access_token().await?;
        self.send_diagnostics(request, access).await
    }

    pub async fn upload_diagnostics_for_session(
        &self,
        request: &DiagnosticUploadRequest,
        expected: &AccessSnapshot,
    ) -> Result<DiagnosticUploadResponse, ApplicationError> {
        let access = self.access_token().await?;
        if access.family() != expected.family()
            || access.auth_epoch() != expected.auth_epoch()
            || access.identity() != expected.identity()
        {
            return Err(CoreApiError::Unauthorized.into());
        }
        self.send_diagnostics(request, access).await
    }

    async fn send_diagnostics(
        &self,
        request: &DiagnosticUploadRequest,
        access_token: AccessSnapshot,
    ) -> Result<DiagnosticUploadResponse, ApplicationError> {
        match self.api.upload_diagnostics(&access_token, request).await {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                let refreshed = self.core.refresh_access_token(&access_token).await?;
                if refreshed.family() != access_token.family()
                    || refreshed.auth_epoch() != access_token.auth_epoch()
                    || refreshed.identity() != access_token.identity()
                {
                    return Err(CoreApiError::Unauthorized.into());
                }
                self.api
                    .upload_diagnostics(&refreshed, request)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn notifications(
        &self,
        cursor: Option<i64>,
        limit: u32,
    ) -> Result<AppNotificationList, ApplicationError> {
        let access_token = self.access_token().await?;
        match self.api.notifications(&access_token, cursor, limit).await {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .notifications(&access_token, cursor, limit)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn mark_notification_read(
        &self,
        message_id: i64,
    ) -> Result<AppNotificationReadResponse, ApplicationError> {
        let access_token = self.access_token().await?;
        match self
            .api
            .mark_notification_read(&access_token, message_id)
            .await
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .mark_notification_read(&access_token, message_id)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn mark_all_notifications_read(
        &self,
    ) -> Result<AppNotificationReadResponse, ApplicationError> {
        let access_token = self.access_token().await?;
        match self.api.mark_all_notifications_read(&access_token).await {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .mark_all_notifications_read(&access_token)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn register_push_token(&self, token: &str) -> Result<(), ApplicationError> {
        let access_token = self.access_token().await?;
        match self.api.register_push_token(&access_token, token).await {
            Ok(()) => Ok(()),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .register_push_token(&access_token, token)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn unregister_push_token(&self) -> Result<(), ApplicationError> {
        let access_token = self.access_token().await?;
        match self.api.unregister_push_token(&access_token).await {
            Ok(()) => Ok(()),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .unregister_push_token(&access_token)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn state(&self) -> CoreState {
        self.state_with_confirmation().await.0
    }

    pub async fn state_with_confirmation(&self) -> (CoreState, bool) {
        #[cfg(target_os = "linux")]
        let was_connected =
            self.core.begin_foreground_observation().await.phase() == Phase::Connected;
        let result = self.core.state_with_confirmation().await;
        #[cfg(target_os = "linux")]
        if was_connected && result.0.phase == Phase::Stopping {
            // Advisory only: the existing worker revalidates auth, the exact
            // protected owner and native cleanup before contacting the panel.
            self.pending_stop_wake.notify_one();
        }
        result
    }

    pub fn runtime_channel_closed(&self) -> bool {
        self.core.runtime_channel_closed()
    }

    pub async fn begin_foreground_observation(&self) -> nelomai_client_core::ForegroundObservation {
        self.core.begin_foreground_observation().await
    }

    pub async fn foreground_state_guarded(
        &self,
        observation: nelomai_client_core::ForegroundObservation,
        intent: Option<nelomai_client_core::NativeConnectionIntent>,
        allowed: impl Fn() -> bool,
    ) -> CoreState {
        self.foreground_state_with_confirmation(observation, intent, allowed)
            .await
            .0
    }

    pub async fn foreground_state_with_confirmation(
        &self,
        observation: nelomai_client_core::ForegroundObservation,
        intent: Option<nelomai_client_core::NativeConnectionIntent>,
        allowed: impl Fn() -> bool,
    ) -> (CoreState, bool) {
        // Do not acquire lifecycle_gate: bootstrap/restoration may be waiting
        // on the panel while the foreground needs the native owner's state.
        self.core
            .foreground_state_with_confirmation(observation, intent, allowed)
            .await
    }

    pub async fn refresh_update_state(&self) -> Result<UpdateState, ApplicationError> {
        let access_token = self.access_token().await?;
        match self.api.bootstrap(&access_token).await {
            Ok(response) => Ok(response.update),
            Err(CoreApiError::Unauthorized) => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                self.api
                    .bootstrap(&access_token)
                    .await
                    .map(|response| response.update)
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(target_os = "android")]
    pub async fn android_metrics_context(
        &self,
        hash: Option<&str>,
    ) -> Option<ConnectionMetricsContext> {
        self.core.metrics_context_for_lease(hash).await
    }

    #[cfg(target_os = "android")]
    pub async fn refresh_android_probe_member(&self, hash: &str, epoch: StartCancellationEpoch) {
        self.core.refresh_android_probe_member(hash, epoch).await;
    }

    pub async fn connection_metrics_context(&self) -> Option<ConnectionMetricsContext> {
        self.core.connection_metrics_context().await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_redundancy_status(
        &self,
    ) -> Result<Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>, ApplicationError>
    {
        self.core
            .desktop_redundancy_status()
            .await
            .map_err(Into::into)
    }

    /// Freeze an exact stalled helper owner and journal a cold stop. Panel cleanup
    /// remains on the existing worker. An unjournaled freeze failure belongs to
    /// the exact intent retry, not the worker's ordinary Stop path.
    #[cfg(not(target_os = "android"))]
    pub async fn prepare_desktop_recovery(
        &self,
        snapshot: &nelomai_client_tunnel::redundancy::protocol::Snapshot,
    ) -> Result<bool, ApplicationError> {
        self.prepare_desktop_recovery_guarded(snapshot, None, || true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn prepare_desktop_recovery_guarded(
        &self,
        snapshot: &nelomai_client_tunnel::redundancy::protocol::Snapshot,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<bool, ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        let result = self
            .core
            .prepare_desktop_recovery_guarded(snapshot, wake_stamp, allowed)
            .await;
        if matches!(result, Ok(Some(true))) || self.core.has_pending_stop_cleanup().unwrap_or(false)
        {
            self.pending_stop_wake.notify_one();
        }
        result?.ok_or(ApplicationError::RecoveryDeferred)
    }

    /// One coordination step, not a native health loop. Refresh the scoped cache
    /// only when the exact Core/helper owner needs a reserve acquisition.
    #[cfg(not(target_os = "android"))]
    pub async fn desktop_redundancy_tick(
        &self,
        now_unix: i64,
    ) -> Result<Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>, ApplicationError>
    {
        self.desktop_redundancy_tick_guarded(now_unix, None, || true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_redundancy_tick_guarded(
        &self,
        now_unix: i64,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>, ApplicationError>
    {
        if !allowed() {
            return Ok(None);
        }
        let probe_context = self.core.desktop_redundancy_probe_context().await;
        if !allowed() {
            return Ok(None);
        }
        let used = match probe_context? {
            Some((layer, egress_mode)) => {
                let probes = self
                    .refresh_probes_guarded(
                        layer,
                        egress_mode,
                        now_unix,
                        &allowed,
                        ProbeRefresh::Standby,
                    )
                    .await;
                if !allowed() {
                    return Ok(None);
                }
                Some(probes?)
            }
            None => None,
        };
        let result = self
            .core
            .desktop_redundancy_tick_guarded(
                used.as_ref()
                    .map(|used| used.probes.clone())
                    .unwrap_or_default(),
                wake_stamp,
                allowed,
            )
            .await;
        if matches!(&result, Err(CoreError::Api(CoreApiError::Rejected { code, .. })) if code == "standby_unavailable")
        {
            if let Some(used) = used {
                // A delayed rejection must not discard a concurrent refresh.
                if let Ok(mut cache) = self.probe_cache.lock() {
                    if cache
                        .get(used.layer, used.egress_mode)
                        .is_some_and(|cached| cached.results == used)
                    {
                        cache.set(used.layer, used.egress_mode, None);
                    }
                }
            }
        }
        result.map_err(Into::into)
    }

    pub fn record_tunnel_unavailable(&self, kind: &'static str, code: String) {
        self.core.record_tunnel_unavailable(kind, code);
    }

    pub async fn recover_stalled_data_plane(
        &self,
        lease_id: &str,
        recovery: StalledDataPlaneRecovery,
    ) -> Result<StalledDataPlaneRecoveryOutcome, ApplicationError> {
        self.recover_stalled_data_plane_guarded(lease_id, recovery, &|| true)
            .await
    }

    pub async fn recover_stalled_data_plane_guarded(
        &self,
        lease_id: &str,
        recovery: StalledDataPlaneRecovery,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<StalledDataPlaneRecoveryOutcome, ApplicationError> {
        self.core
            .recover_stalled_data_plane_guarded(lease_id, recovery, allowed)
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn recover_stalled_data_plane_guarded_for_wake(
        &self,
        lease_id: &str,
        recovery: StalledDataPlaneRecovery,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<StalledDataPlaneRecoveryOutcome, ApplicationError> {
        let preflight = self.start_preflight.clone();
        self.core
            .recover_stalled_data_plane_guarded_for_wake(
                lease_id,
                recovery,
                wake_stamp,
                move || allowed() && preflight.check_start_barrier().is_ok(),
            )
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn resume_stalled_data_plane_restart_guarded(
        &self,
        lease_id: &str,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<Option<nelomai_client_core::StalledDataPlaneRestartOutcome>, ApplicationError> {
        self.core
            .resume_stalled_data_plane_restart_guarded(lease_id, &|| {
                allowed() && self.start_preflight.check_start_barrier().is_ok()
            })
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "macos")]
    pub async fn resume_stalled_data_plane_restart_guarded_for_wake(
        &self,
        lease_id: &str,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<nelomai_client_core::StalledDataPlaneRestartOutcome>, ApplicationError> {
        let preflight = self.start_preflight.clone();
        self.core
            .resume_stalled_data_plane_restart_guarded_for_wake(lease_id, wake_stamp, move || {
                allowed() && preflight.check_start_barrier().is_ok()
            })
            .await
            .map_err(Into::into)
    }

    pub async fn reconcile_external_tunnel_state(&self) -> CoreState {
        self.core.reconcile_external_tunnel_state().await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn reconcile_pending_operation_for_retry(&self) -> Result<(), ApplicationError> {
        self.reconcile_pending_operation_for_retry_guarded(&|| true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn reconcile_pending_operation_for_retry_guarded(
        &self,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.core
            .reconcile_pending_operation_for_retry_guarded(allowed)
            .await
            .map_err(Into::into)
    }

    // Keep large Core futures off callers' inline state (notably Tauri JNI IPC).
    pub async fn bootstrap(&self, now_unix: i64) -> Result<Bootstrap, ApplicationError> {
        self.bootstrap_guarded(now_unix, &|| true).await
    }

    pub async fn bootstrap_for_android_start(
        &self,
        now_unix: i64,
        epoch: StartCancellationEpoch,
    ) -> Result<Bootstrap, ApplicationError> {
        let started = Instant::now();
        let _lifecycle_guard = self
            .core
            .await_with_start_cancellation(Some(epoch), self.lifecycle_gate.lock())
            .await?;
        let result = Box::pin(self.core.bootstrap_for_android_start(now_unix, epoch)).await;
        self.record_start_stage("connection.start_bootstrap", started);
        self.observe_bootstrap_binding(result?)
    }

    fn record_start_stage(&self, kind: &'static str, started: Instant) {
        self.logger.record_timed(
            CoreLogEvent {
                kind,
                operation_id: None,
                request_id: None,
                code: None,
            },
            started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        );
    }

    /// Run only the read-only measurements in parallel with Common. Allocation
    /// stays behind provisioning, the Start barrier and normal cache validation.
    pub async fn provision_with_android_probes<E>(
        &self,
        options: &ConnectOptions,
        now_unix: i64,
        epoch: StartCancellationEpoch,
        provision: impl std::future::Future<Output = Result<(), E>>,
    ) -> Result<(), E> {
        let options = options.clone().normalized_for_layer();
        let eligible = self.probe_cache.lock().is_ok_and(|cache| {
            cache.binding.as_ref().is_some_and(|binding| {
                binding.preference_revision.is_some()
                    && binding.preferred_layer == options.layer
                    && binding.egress_mode == options.egress_mode
                    && binding.tic_connection_mode == TicConnectionMode::Dynamic
            })
        });
        if !eligible
            || options.tic_connection_mode != TicConnectionMode::Dynamic
            || self.core.check_start_cancellation(epoch).is_err()
            || self.start_preflight.check_start_barrier().is_err()
            || self
                .fresh_probes(options.layer, options.egress_mode, now_unix, false, None)
                .is_some()
            || !self
                .core
                .prepare_probe_route()
                .ok()
                .flatten()
                .is_some_and(|route| self.core.measured_start_route_is_current(&route))
        {
            return provision.await;
        }
        // Dropping an outstanding private IPC closes the owner channel. Finish
        // access before the cancellable HTTP work and never refresh on its 401.
        let Ok(access) = self.access_token().await else {
            return provision.await;
        };
        let warm = async {
            let _ = self
                .refresh_probes_guarded(
                    options.layer,
                    options.egress_mode,
                    now_unix,
                    &|| self.core.check_start_cancellation(epoch).is_ok(),
                    ProbeRefresh::AndroidWarmup(epoch, access),
                )
                .await;
            Ok::<_, E>(())
        };
        // Failure of the mandatory provision drops any in-flight read. A
        // failed read cannot cancel provision or authorize a Start.
        futures_util::future::try_join(provision, warm).await?;
        Ok(())
    }

    pub fn prepare_android_start_transport(
        &self,
        provision_elapsed: Duration,
    ) -> Result<(), ApplicationError> {
        self.core
            .prepare_android_start_transport(provision_elapsed)
            .map_err(Into::into)
    }

    pub async fn bootstrap_guarded(
        &self,
        now_unix: i64,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<Bootstrap, ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.observe_bootstrap_binding(
            Box::pin(self.core.bootstrap_guarded(now_unix, allowed)).await?,
        )
    }

    pub async fn bootstrap_for_foreground(
        &self,
        now_unix: i64,
    ) -> Result<Bootstrap, ApplicationError> {
        let epoch = self.core.start_cancellation_epoch();
        let _lifecycle_guard = self
            .core
            .await_with_start_cancellation(Some(epoch), self.lifecycle_gate.lock())
            .await?;
        self.observe_bootstrap_binding(
            Box::pin(self.core.bootstrap_for_foreground(now_unix)).await?,
        )
    }

    pub async fn bootstrap_without_refresh(
        &self,
        now_unix: i64,
    ) -> Result<Bootstrap, ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.observe_bootstrap_binding(
            Box::pin(self.core.bootstrap_without_refresh(now_unix)).await?,
        )
    }

    fn observe_bootstrap_binding(
        &self,
        bootstrap: Bootstrap,
    ) -> Result<Bootstrap, ApplicationError> {
        if cfg!(not(target_os = "android")) || self.core.start_network_change_observer().is_some() {
            self.observe_probe_binding(bootstrap.binding.as_ref(), true)?;
        }
        Ok(bootstrap)
    }

    fn observe_probe_binding(
        &self,
        binding: Option<&PeerBinding>,
        allow_reuse: bool,
    ) -> Result<(), ApplicationError> {
        let mut cache = self
            .probe_cache
            .lock()
            .map_err(|_| ApplicationError::Storage)?;
        // Legacy desktop panels still identify the binding. Keep their warm
        // measurements between reads, but never skip the explicit bind on Start.
        let binding = binding.filter(|binding| {
            binding.preference_revision.is_some()
                || (cfg!(not(target_os = "android"))
                    && self.core.start_network_change_observer().is_none())
        });
        if !allow_reuse || binding.is_none() || cache.binding.as_deref() != binding {
            *cache = ProbeCache {
                binding: binding.cloned().map(Arc::new),
                ..ProbeCache::default()
            };
        }
        Ok(())
    }

    pub async fn start(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, ApplicationError> {
        let cancel_epoch = self.core.begin_start_attempt();
        let result = self
            .start_with_cancellation_epoch(options, now_unix, cancel_epoch)
            .await;
        self.core.finish_start_attempt();
        result
    }

    pub fn start_cancellation_epoch(&self) -> StartCancellationEpoch {
        self.core.start_cancellation_epoch()
    }

    #[cfg(target_os = "macos")]
    pub fn macos_stall_epoch(&self) -> Option<nelomai_client_core::MacosStallEpoch> {
        self.core.macos_stall_epoch()
    }

    #[cfg(target_os = "macos")]
    pub fn macos_stall_epoch_is_current(
        &self,
        epoch: nelomai_client_core::MacosStallEpoch,
    ) -> bool {
        self.core.macos_stall_epoch_is_current(epoch)
    }

    pub fn check_start_cancellation(
        &self,
        epoch: StartCancellationEpoch,
    ) -> Result<(), ApplicationError> {
        self.core
            .check_start_cancellation(epoch)
            .map_err(Into::into)
    }

    pub fn begin_start_attempt(&self) -> StartCancellationEpoch {
        self.core.begin_start_attempt()
    }

    pub fn finish_start_attempt(&self) {
        self.core.finish_start_attempt();
    }

    pub async fn start_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, ApplicationError> {
        self.start_with_contract(options, now_unix, cancel_epoch, None, &|| true)
            .await
    }

    pub async fn start_recovery_v2(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
    ) -> Result<Connection, ApplicationError> {
        let cancel_epoch = self.core.begin_start_attempt();
        let result = self
            .start_recovery_v2_with_cancellation_epoch(
                options,
                now_unix,
                reserve_enabled,
                cancel_epoch,
            )
            .await;
        self.core.finish_start_attempt();
        result
    }

    pub async fn start_recovery_v2_with_cancellation_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        cancel_epoch: StartCancellationEpoch,
    ) -> Result<Connection, ApplicationError> {
        self.start_with_contract(
            options,
            now_unix,
            cancel_epoch,
            Some(reserve_enabled),
            &|| true,
        )
        .await
    }

    #[cfg(target_os = "android")]
    pub async fn start_android_with_owner_recovery(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve_enabled: bool,
        epoch: StartCancellationEpoch,
        recover: impl std::future::Future<Output = Result<(), ApplicationError>>,
    ) -> Result<Connection, ApplicationError> {
        let started = Instant::now();
        let replay = nelomai_client_core::AndroidAuthReplay::default();
        let first = Box::pin(self.start_with_contract(
            options.clone(),
            now_unix,
            epoch,
            Some(reserve_enabled),
            &replay,
        ))
        .await;
        if !matches!(
            &first,
            Err(ApplicationError::Core(
                CoreError::AuthRecoveryRequired | CoreError::Api(CoreApiError::Retryable)
            ))
        ) || !replay.interrupted()
        {
            return first;
        }
        // Owner recovery takes the same lifecycle writers. The first call
        // has returned and released them. Never cancel an admitted owner RPC.
        self.check_start_cancellation(epoch)?;
        recover.await?;
        self.check_start_cancellation(epoch)?;
        self.start_preflight.before_tunnel_start().await?;
        let _lifecycle = self
            .core
            .await_with_start_cancellation(Some(epoch), self.lifecycle_gate.lock())
            .await?;
        self.start_preflight.check_start_barrier()?;
        // Do not call prepare_explicit_start or remeasure. They could retire
        // the old request. Core rechecks its exact journal under the writers.
        let options = options.normalized_for_layer();
        let (layer, egress, mode) = (
            options.layer,
            options.egress_mode,
            options.tic_connection_mode,
        );
        let result = Box::pin(self.core.start_recovery_v2_with_probe_retry_guarded(
            options,
            now_unix.saturating_add(started.elapsed().as_secs() as i64),
            reserve_enabled,
            epoch,
            None,
            &replay,
        ))
        .await;
        if mode == TicConnectionMode::Dynamic {
            invalidate_rejected_start_probes(&self.probe_cache, layer, egress, &result);
        }
        result.map_err(Into::into)
    }

    #[cfg(not(target_os = "android"))]
    fn desktop_probe_admission<'a>(
        &'a self,
        owner: &'a dyn nelomai_client_core::StartAdmission,
        measurement: StartMeasurement,
        now_unix: i64,
        started: Instant,
        epoch: StartCancellationEpoch,
    ) -> DesktopProbeAdmission<'a> {
        let mut admission = DesktopProbeAdmission { owner, check: None };
        let Some(cached) = measurement.desktop else {
            return admission;
        };
        let (layer, egress) = (cached.results.layer, cached.results.egress_mode);
        admission.check = Some(Box::new(move || {
            let cached = cached.clone();
            Box::pin(async move {
                let network = self.core.desktop_probe_network().await;
                let now = now_unix.saturating_add(started.elapsed().as_secs() as i64);
                if network == cached.desktop_network
                    && probe_paths_current(&cached.desktop_paths) == Some(true)
                    && now < cached.valid_until_unix
                    && now.saturating_sub(cached.measured_at_unix) < PROBE_REFRESH_SECONDS
                {
                    return Ok((cached.results.probes, None));
                }
                let results = self
                    .refresh_probes_guarded(
                        layer,
                        egress,
                        now,
                        &|| owner.allows_start(),
                        ProbeRefresh::Forced(epoch, None),
                    )
                    .await;
                match results {
                    Ok(fresh) => Ok((fresh.probes, None)),
                    Err(ApplicationError::Core(error)) => Err(error),
                    Err(ApplicationError::Api(error)) => Err(error.into()),
                    Err(ApplicationError::RecoveryDeferred) => Err(CoreError::RecoveryDeferred),
                    Err(ApplicationError::Storage) => Err(CoreError::Storage),
                    Err(ApplicationError::Clock) => Err(CoreApiError::Retryable.into()),
                }
            })
        }));
        admission
    }

    async fn start_with_contract(
        &self,
        mut options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        reserve_enabled: Option<bool>,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<Connection, ApplicationError> {
        let started = Instant::now();
        let allowed = || admission.allows_start();
        self.start_preflight.before_tunnel_start().await?;
        let _lifecycle_guard = self
            .core
            .await_with_start_cancellation(
                reserve_enabled.map(|_| cancel_epoch),
                self.lifecycle_gate.lock(),
            )
            .await?;
        self.start_preflight.check_start_barrier()?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        options = options.normalized_for_layer();
        self.core
            .prepare_explicit_start_guarded(&options, cancel_epoch, &allowed)
            .await?;
        let android_v2 =
            reserve_enabled.is_some() && options.tic_connection_mode == TicConnectionMode::Dynamic;
        if android_v2 {
            self.record_start_stage("connection.start_preflight", started);
        }
        let mut measurement = StartMeasurement::default();
        options.probes = if options.layer == Layer::Tic
            && options.tic_connection_mode == TicConnectionMode::Personal
        {
            Vec::new()
        } else {
            match self
                .refresh_probes_guarded(
                    options.layer,
                    options.egress_mode,
                    if android_v2 {
                        now_unix.saturating_add(started.elapsed().as_secs() as i64)
                    } else {
                        now_unix
                    },
                    &allowed,
                    if android_v2 {
                        ProbeRefresh::AndroidStart {
                            epoch: cancel_epoch,
                            retry: false,
                            measurement: &mut measurement,
                        }
                    } else {
                        ProbeRefresh::Start(cancel_epoch, &mut measurement)
                    },
                )
                .await
            {
                Ok(results) => results.probes,
                // A failed refresh must not bypass the route or expiry checks.
                Err(_) if android_v2 || self.core.start_network_change_observer().is_some() => {
                    Vec::new()
                }
                Err(_) => self
                    .cached_probes(options.layer, options.egress_mode, now_unix)
                    .map(|results| results.probes)
                    .unwrap_or_default(),
            }
        };
        match reserve_enabled {
            Some(reserve) => {
                let layer = options.layer;
                let egress = options.egress_mode;
                let refresh = if android_v2 {
                    let measure = move || -> StartProbeRefresh<'_> {
                        Box::pin(async move {
                            self.start_preflight.check_start_barrier()?;
                            let now = now_unix.saturating_add(started.elapsed().as_secs() as i64);
                            let mut retry_measurement = StartMeasurement::default();
                            let probes = self
                                .refresh_probes_guarded(
                                    layer,
                                    egress,
                                    now,
                                    &|| true,
                                    ProbeRefresh::AndroidStart {
                                        epoch: cancel_epoch,
                                        retry: true,
                                        measurement: &mut retry_measurement,
                                    },
                                )
                                .await;
                            self.start_preflight.check_start_barrier()?;
                            match probes {
                                Ok(results) => Ok((results.probes, retry_measurement.valid_until)),
                                Err(ApplicationError::Core(error)) => Err(error),
                                Err(ApplicationError::Api(error)) => Err(error.into()),
                                Err(ApplicationError::Storage) => Err(CoreError::Storage),
                                Err(ApplicationError::RecoveryDeferred) => {
                                    Err(CoreError::RecoveryDeferred)
                                }
                                Err(ApplicationError::Clock) => Ok((Vec::new(), None)),
                            }
                        })
                    };
                    Some(StartProbeRetries {
                        measured_route: measurement.route,
                        valid_until: measurement.valid_until,
                        before_dispatch: Box::new(measure),
                        after_rejection: measure(),
                    })
                } else {
                    None
                };
                let result = self
                    .core
                    .start_recovery_v2_with_probe_retry_guarded(
                        options,
                        now_unix,
                        reserve,
                        cancel_epoch,
                        refresh,
                        admission,
                    )
                    .await;
                if android_v2 {
                    invalidate_rejected_start_probes(&self.probe_cache, layer, egress, &result);
                }
                result
            }
            None => {
                #[cfg(not(target_os = "android"))]
                let admission = &self.desktop_probe_admission(
                    admission,
                    measurement,
                    now_unix,
                    started,
                    cancel_epoch,
                );
                self.core
                    .start_with_cancellation_epoch_guarded(
                        options,
                        now_unix,
                        cancel_epoch,
                        admission,
                    )
                    .await
            }
        }
        .map_err(Into::into)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn start_legacy_intent_guarded(
        &self,
        mut options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        skip_probe_refresh: bool,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<Connection, ApplicationError> {
        self.core.begin_start_attempt();
        let result = async {
            if !skip_probe_refresh {
                return self
                    .start_with_contract(options, now_unix, cancel_epoch, None, admission)
                    .await;
            }
            self.start_preflight.before_tunnel_start().await?;
            let _lifecycle_guard = self.lifecycle_gate.lock().await;
            self.start_preflight.check_start_barrier()?;
            options.probes.clear();
            self.core
                .start_with_cancellation_epoch_guarded(options, now_unix, cancel_epoch, admission)
                .await
                .map_err(Into::into)
        }
        .await;
        self.core.finish_start_attempt();
        result
    }

    pub async fn start_without_probe_refresh(
        &self,
        mut options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, ApplicationError> {
        self.start_preflight.before_tunnel_start().await?;
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.start_preflight.check_start_barrier()?;
        let cancel_epoch = self.core.begin_start_attempt();
        options = options.normalized_for_layer();
        options.probes.clear();
        let result = self
            .core
            .start_with_cancellation_epoch(options, now_unix, cancel_epoch)
            .await;
        self.core.finish_start_attempt();
        result.map_err(Into::into)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn connection_intent_attempt(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, ApplicationError> {
        self.connection_intent_attempt_guarded(options, now_unix, || true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn connection_intent_attempt_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        allowed: impl Fn() -> bool + Send + Sync,
    ) -> Result<Connection, ApplicationError> {
        self.desktop_connection_intent_attempt_guarded(options, now_unix, false, allowed)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve: bool,
        allowed: impl Fn() -> bool + Send + Sync,
    ) -> Result<Connection, ApplicationError> {
        let cancel_epoch = self.core.start_cancellation_epoch();
        self.desktop_connection_intent_attempt_at_epoch(
            options,
            now_unix,
            reserve,
            cancel_epoch,
            &allowed,
        )
        .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_at_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        reserve: bool,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<Connection, ApplicationError> {
        self.desktop_connection_intent_attempt_at_epoch_with_compensation(
            options,
            now_unix,
            reserve,
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn desktop_connection_intent_attempt_at_epoch_with_compensation(
        &self,
        mut options: ConnectOptions,
        now_unix: i64,
        reserve: bool,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<nelomai_client_core::ConnectionIntentAttemptResult, ApplicationError> {
        let started = Instant::now();
        let allowed = || admission.allows_start();
        self.core.check_start_cancellation(cancel_epoch)?;
        self.start_preflight.before_tunnel_start().await?;
        self.core.check_start_cancellation(cancel_epoch)?;
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.core.check_start_cancellation(cancel_epoch)?;
        self.start_preflight.check_start_barrier()?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        options = options.normalized_for_layer();
        let rejected = self.core.pending_start_rejected_probes(&options)?;
        // A terminal reconciliation also removes the forced-refresh flag. Evict
        // only the measurements actually sent, including any preflight replacement.
        if let Some(sent) = &rejected {
            let mut cache = self
                .probe_cache
                .lock()
                .map_err(|_| ApplicationError::Storage)?;
            if cache
                .get(options.layer, options.egress_mode)
                .is_some_and(|cached| &cached.results.probes == sent)
            {
                cache.set(options.layer, options.egress_mode, None);
            }
        }
        self.core.check_start_cancellation(cancel_epoch)?;
        self.core.begin_start_attempt();
        let mut measurement = StartMeasurement::default();
        let refresh_pending_probes = rejected.is_some();
        options.probes = if options.layer == Layer::Tic
            && options.tic_connection_mode == TicConnectionMode::Personal
        {
            Vec::new()
        } else {
            match self
                .refresh_probes_guarded(
                    options.layer,
                    options.egress_mode,
                    now_unix,
                    &allowed,
                    if refresh_pending_probes {
                        ProbeRefresh::Forced(cancel_epoch, Some(&mut measurement))
                    } else {
                        ProbeRefresh::Start(cancel_epoch, &mut measurement)
                    },
                )
                .await
            {
                Ok(results) => results.probes,
                Err(error)
                    if refresh_pending_probes
                        || matches!(error, ApplicationError::Core(CoreError::StartCancelled)) =>
                {
                    self.core.finish_start_attempt();
                    return Err(error);
                }
                Err(_) => self
                    .cached_probes(options.layer, options.egress_mode, now_unix)
                    .map(|results| results.probes)
                    .unwrap_or_default(),
            }
        };
        let result = if allowed() {
            let admission = &self.desktop_probe_admission(
                admission,
                measurement,
                now_unix,
                started,
                cancel_epoch,
            );
            self.core
                .desktop_connection_intent_attempt_guarded_with_compensation(
                    options.clone(),
                    now_unix,
                    reserve && options.tic_connection_mode == TicConnectionMode::Dynamic,
                    cancel_epoch,
                    admission,
                )
                .await
                .map_err(Into::into)
        } else {
            Err(ApplicationError::RecoveryDeferred)
        };
        self.core.finish_start_attempt();
        result
    }

    #[cfg(not(target_os = "android"))]
    pub async fn compensate_stale_connection_intent_result(
        &self,
        scope: &mut nelomai_client_core::StaleStartCompensation,
    ) -> Result<(), ApplicationError> {
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.core
            .compensate_stale_connection_intent_result(scope)
            .await
            .map_err(Into::into)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection(
        &self,
        options: ConnectOptions,
        now_unix: i64,
    ) -> Result<Connection, ApplicationError> {
        self.replace_stalled_connection_guarded(options, now_unix, || true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_guarded(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        allowed: impl Fn() -> bool + Send + Sync,
    ) -> Result<Connection, ApplicationError> {
        let epoch = self.core.start_cancellation_epoch();
        self.replace_stalled_connection_at_epoch(options, now_unix, epoch, &allowed)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_at_epoch(
        &self,
        options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<Connection, ApplicationError> {
        self.replace_stalled_connection_at_epoch_with_compensation(
            options,
            now_unix,
            cancel_epoch,
            admission,
        )
        .await
        .map(|attempt| attempt.connection)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn replace_stalled_connection_at_epoch_with_compensation(
        &self,
        mut options: ConnectOptions,
        now_unix: i64,
        cancel_epoch: StartCancellationEpoch,
        admission: &dyn nelomai_client_core::StartAdmission,
    ) -> Result<nelomai_client_core::ConnectionIntentAttemptResult, ApplicationError> {
        let started = Instant::now();
        let allowed = || admission.allows_start();
        self.core.check_start_cancellation(cancel_epoch)?;
        self.start_preflight.before_tunnel_start().await?;
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.core.check_start_cancellation(cancel_epoch)?;
        self.start_preflight.check_start_barrier()?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        self.core.begin_start_attempt();
        let result = async {
            let mut measurement = StartMeasurement::default();
            options = options.normalized_for_layer();
            options.probes = if options.layer == Layer::Tic
                && options.tic_connection_mode == TicConnectionMode::Personal
            {
                Vec::new()
            } else {
                let probes = self
                    .refresh_probes_guarded(
                        options.layer,
                        options.egress_mode,
                        now_unix,
                        &allowed,
                        ProbeRefresh::Start(cancel_epoch, &mut measurement),
                    )
                    .await;
                if !allowed() {
                    return Err(ApplicationError::RecoveryDeferred);
                }
                probes?.probes
            };
            if !allowed() {
                return Err(ApplicationError::RecoveryDeferred);
            }
            let admission = &self.desktop_probe_admission(
                admission,
                measurement,
                now_unix,
                started,
                cancel_epoch,
            );
            self.core
                .replace_stalled_connection_guarded_with_compensation(
                    options,
                    now_unix,
                    cancel_epoch,
                    admission,
                )
                .await
                .map_err(Into::into)
        }
        .await;
        self.core.finish_start_attempt();
        result
    }

    pub async fn active_recovery_options(&self) -> Option<ConnectOptions> {
        self.core.active_recovery_options().await
    }

    pub fn connection_recovery_transport(
        &self,
        lease_id: &str,
    ) -> Result<nelomai_client_core::RecoveryTransport, ApplicationError> {
        self.core
            .connection_recovery_transport(lease_id)
            .map_err(Into::into)
    }

    pub async fn refresh_probes(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
        now_unix: i64,
    ) -> Result<ProbeResults, ApplicationError> {
        self.refresh_probes_guarded(layer, egress_mode, now_unix, &|| true, ProbeRefresh::Normal)
            .await
    }

    async fn refresh_probes_guarded(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
        now_unix: i64,
        allowed: &(impl Fn() -> bool + Sync),
        refresh: ProbeRefresh<'_>,
    ) -> Result<ProbeResults, ApplicationError> {
        #[cfg(not(target_os = "android"))]
        let standby = matches!(refresh, ProbeRefresh::Standby);
        let mut warm_access = None;
        let android_start = matches!(
            &refresh,
            ProbeRefresh::AndroidWarmup(..) | ProbeRefresh::AndroidStart { .. }
        );
        let measurement_start = tokio::time::Instant::now();
        let (cancel_epoch, use_cache, mut measurement) = match refresh {
            ProbeRefresh::Normal => (None, true, None),
            #[cfg(not(target_os = "android"))]
            ProbeRefresh::Standby => (None, true, None),
            ProbeRefresh::AndroidWarmup(epoch, access) => {
                warm_access = Some(access);
                (Some(epoch), true, None)
            }
            ProbeRefresh::Start(epoch, measurement) => (Some(epoch), true, Some(measurement)),
            ProbeRefresh::AndroidStart {
                epoch,
                retry,
                measurement,
            } => (Some(epoch), !retry, Some(measurement)),
            #[cfg(not(target_os = "android"))]
            ProbeRefresh::Forced(epoch, measurement) => (Some(epoch), false, measurement),
        };
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        if use_cache {
            if let Some(cached) =
                self.fresh_probes(layer, egress_mode, now_unix, android_start, None)
            {
                return Ok(cached.for_start(measurement, measurement_start, now_unix));
            }
        }

        let started = Instant::now();
        let _guard = self
            .core
            .await_with_start_cancellation(cancel_epoch, self.probe_gate.lock())
            .await?;
        if android_start {
            self.record_start_stage("connection.start_probe_gate", started);
        }
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        let binding = self
            .probe_cache
            .lock()
            .map_err(|_| ApplicationError::Storage)?
            .binding
            .clone();
        // A tray Start can use the current binding without an explicit bind,
        // including on legacy panels. Validate either kind under the probe gate.
        #[cfg(not(target_os = "android"))]
        let check_network =
            binding.is_some() && self.core.start_network_change_observer().is_none();
        #[cfg(not(target_os = "android"))]
        let desktop_network = if check_network {
            self.core.desktop_probe_network().await
        } else {
            None
        };
        #[cfg(target_os = "android")]
        let desktop_network: Option<String> = None;
        if use_cache {
            if let Some(cached) = self.fresh_probes(
                layer,
                egress_mode,
                now_unix,
                android_start,
                desktop_network.as_deref(),
            ) {
                return Ok(cached.for_start(measurement, measurement_start, now_unix));
            }
        } else if android_start {
            // A failed refresh must not resurrect the rejected cache on the next tap.
            self.probe_cache
                .lock()
                .map_err(|_| ApplicationError::Storage)?
                .set(layer, egress_mode, None);
        }

        let cacheable_binding = binding.as_ref().is_some_and(|binding| {
            binding.preferred_layer == layer && binding.egress_mode == egress_mode
        });
        let route = if cacheable_binding || android_start {
            self.core.prepare_probe_route()?
        } else {
            // A background read also holds probe_gate ahead of a possible Start.
            self.core.measured_start_route()
        };
        // Keep the original cursor even when the candidate GET fails, so a
        // handoff cannot turn a failed read into an empty first POST.
        if let Some(out) = measurement.as_deref_mut() {
            out.route = route.clone();
        }
        let started = Instant::now();
        let candidates = self
            .load_server_candidates(
                layer,
                egress_mode,
                allowed,
                cancel_epoch,
                route.as_ref(),
                warm_access,
            )
            .await;
        if android_start {
            self.record_start_stage("connection.start_candidates", started);
        }
        let candidates = candidates?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        let measured_at = timestamp(now_unix)?;
        let candidates = candidates
            .candidates
            .into_iter()
            .filter_map(|candidate| {
                if candidate.layer != layer {
                    return None;
                }
                let expires_at = OffsetDateTime::parse(&candidate.expires_at, &Rfc3339)
                    .ok()?
                    .unix_timestamp();
                if expires_at <= now_unix {
                    return None;
                }
                Some((candidate, expires_at))
            })
            .collect::<Vec<_>>();
        let api = self.api.clone();
        #[cfg(not(target_os = "android"))]
        let api = if standby && !candidates.is_empty() {
            api.standby_probe_batch()?
        } else {
            api
        };
        let measurements = stream::iter(candidates.into_iter().map(|(candidate, expires_at)| {
            let api = api.clone();
            let measured_at = measured_at.clone();
            async move {
                if !allowed() {
                    return None;
                }
                let outcome = api.probe_candidate_sample(&candidate.probe_url).await;
                let (latency_ms, failure_code, path) = match outcome {
                    Ok((latency_ms, path))
                        if latency_ms.is_finite() && latency_ms > 0.0 && latency_ms <= 10_000.0 =>
                    {
                        (Some(latency_ms), None, path)
                    }
                    Ok(_) => (None, Some(ProbeFailureCode::Unknown), None),
                    Err(code) => (None, Some(code), None),
                };
                Some((
                    ProbeResult {
                        candidate_id: candidate.candidate_id,
                        latency_ms,
                        failure_code,
                        measured_at,
                    },
                    expires_at,
                    path,
                ))
            }
        }))
        // Start every permitted endpoint before waiting for a slow probe to expire.
        .buffer_unordered(nelomai_contracts::MAX_CANDIDATES_OR_PROBES)
        .filter_map(std::future::ready)
        .collect::<Vec<_>>();
        let started = Instant::now();
        let measured = self
            .core
            .await_probe_read(cancel_epoch, route.as_ref(), measurements)
            .await;
        if android_start {
            self.record_start_stage(
                if use_cache {
                    "connection.start_probes"
                } else {
                    "connection.start_probes_retry"
                },
                started,
            );
        }
        let measured = measured?;
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        let valid_until_unix = measured
            .iter()
            .map(|(_, expires_at, _)| *expires_at)
            .min()
            .unwrap_or_else(|| now_unix.saturating_add(PROBE_REFRESH_SECONDS));
        if let Some(out) = measurement.as_deref_mut() {
            out.valid_until = Some(start_probe_deadline(
                measurement_start,
                now_unix,
                now_unix,
                valid_until_unix,
            ));
        }
        #[cfg(not(target_os = "android"))]
        let paths = measured
            .iter()
            .filter(|(result, _, _)| result.latency_ms.is_some())
            .map(|(_, _, path)| *path)
            .collect::<Option<Vec<_>>>();
        let probes = measured
            .into_iter()
            .map(|(result, _, _)| result)
            .collect::<Vec<_>>();
        let results = ProbeResults {
            layer,
            egress_mode,
            probes,
        };
        let android_route = route
            .filter(|route| cacheable_binding && self.core.measured_start_route_is_current(route));
        #[cfg(not(target_os = "android"))]
        let desktop_paths = if check_network {
            if desktop_network.is_none() {
                return Ok(results);
            }
            let observed = self.core.desktop_probe_network().await;
            let changed = observed.is_some() && observed != desktop_network;
            let same_source = paths.as_deref().and_then(probe_paths_current);
            if changed || same_source == Some(false) {
                // Remeasure once on a handoff. Neither a rejected forced
                // refresh nor continued network churn can recurse again.
                if let Some(epoch) = cancel_epoch.filter(|_| use_cache) {
                    self.core.check_start_cancellation(epoch)?;
                    drop(_guard);
                    return Box::pin(self.refresh_probes_guarded(
                        layer,
                        egress_mode,
                        now_unix.saturating_add(measurement_start.elapsed().as_secs() as i64),
                        allowed,
                        ProbeRefresh::Forced(epoch, measurement),
                    ))
                    .await;
                }
                if changed {
                    return Err(ApplicationError::Core(CoreError::Api(
                        CoreApiError::Retryable,
                    )));
                }
            }
            // Policy routing may legitimately differ between TCP and UDP.
            // Keep the new measurement usable but do not cache it in that case.
            if observed.is_none() || same_source != Some(true) {
                return Ok(results);
            }
            paths.unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut cache = self
            .probe_cache
            .lock()
            .map_err(|_| ApplicationError::Storage)?;
        // Login, Logout or a newer bootstrap can invalidate this in-flight read.
        let same_binding = match (&binding, &cache.binding) {
            (Some(before), Some(after)) => Arc::ptr_eq(before, after),
            (None, None) => true,
            _ => false,
        };
        let entry = CachedProbes {
            desktop_network,
            #[cfg(not(target_os = "android"))]
            desktop_paths,
            measured_at_unix: now_unix,
            valid_until_unix,
            results: results.clone(),
            android_route,
        };
        #[cfg(not(target_os = "android"))]
        if let Some(out) = measurement.filter(|_| entry.desktop_network.is_some()) {
            out.desktop = Some(entry.clone());
        }
        if same_binding {
            cache.set(layer, egress_mode, Some(entry));
        }
        Ok(results)
    }

    #[cfg(target_os = "android")]
    pub async fn stop_local_protection_for_user(
        &self,
        local: &nelomai_client_core::CoreLocalStop<T>,
    ) -> Result<(), ApplicationError>
    where
        T: 'static,
    {
        if self.core.stop_local_protection_for_user(local).await? {
            self.pending_stop_wake.notify_one();
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn begin_foreground_stop(&self) -> (bool, impl Drop + '_) {
        self.core.begin_foreground_stop()
    }

    pub async fn stop(&self) -> Result<Connection, ApplicationError> {
        self.core.signal_start_cancellation();
        #[cfg(not(target_os = "android"))]
        {
            use futures_util::future::Either;
            let waiting = Instant::now();
            // Subscribe before checking the writer: Unbind may itself be
            // queued ahead of Stop when we first wait for lifecycle.
            let mut unbind = self.unbind_lifecycle.subscribe();
            let join_unbind = async {
                loop {
                    let stop = self.unbind_stop_gate.lock().await;
                    if let Some(writer) = unbind.borrow_and_update().upgrade() {
                        return (writer, stop);
                    }
                    drop(stop);
                    unbind.changed().await.expect("application owns sender");
                }
            };
            let _lifecycle = tokio::select! {
                writer = self.lifecycle_gate.lock() => Either::Left(writer),
                joined = join_unbind => Either::Right(joined),
            };
            self.record_start_stage("connection.stop_wait_for_lifecycle", waiting);
            let local = Instant::now();
            let result = Box::pin(self.core.stop_locally()).await;
            self.record_start_stage("connection.stop_local", local);
            if result.is_ok() || self.core.has_pending_stop_cleanup().unwrap_or(false) {
                // Retain one permit if the scheduler is busy or has not started yet.
                self.pending_stop_wake.notify_one();
            }
            result.map_err(Into::into)
        }
        #[cfg(target_os = "android")]
        {
            let _lifecycle_guard = self.lifecycle_gate.lock().await;
            Box::pin(self.core.stop()).await.map_err(Into::into)
        }
    }

    pub async fn local_stop_pending_cleanup(&self) -> bool {
        self.core.local_stop_pending_cleanup().await
    }

    pub fn has_pending_stop_cleanup(&self) -> Result<bool, ApplicationError> {
        self.core.has_pending_stop_cleanup().map_err(Into::into)
    }

    pub fn signal_start_cancellation(&self) -> bool {
        self.core.signal_start_cancellation()
    }

    pub async fn wait_for_pending_stop(&self) {
        self.pending_stop_wake.notified().await;
    }

    pub async fn retry_pending_stop(
        &self,
    ) -> Result<Option<PendingStopCompletion>, ApplicationError> {
        let epoch = self.core.start_cancellation_epoch();
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.retry_pending_stop_locked(epoch, true, None, || true)
            .await
    }

    /// Take the desktop intent snapshot under the same gate as native cleanup.
    /// An unpublished Start only defers inferred cleanup, not a journaled Stop.
    #[cfg(not(target_os = "android"))]
    pub async fn retry_pending_stop_observed<Context>(
        &self,
        observe: impl std::future::Future<Output = Option<Context>>,
    ) -> Result<Option<(Context, PendingStopCompletion)>, ApplicationError> {
        self.retry_pending_stop_observed_guarded(observe, None, || true)
            .await
    }

    #[cfg(not(target_os = "android"))]
    pub async fn retry_pending_stop_observed_guarded<Context>(
        &self,
        observe: impl std::future::Future<Output = Option<Context>>,
        wake_stamp: Option<i64>,
        inferred_stop_allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<(Context, PendingStopCompletion)>, ApplicationError> {
        let epoch = self.core.start_cancellation_epoch();
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        let context = observe.await;
        let completion = self
            .retry_pending_stop_locked(epoch, context.is_some(), wake_stamp, inferred_stop_allowed)
            .await?;
        Ok(context.zip(completion))
    }

    async fn retry_pending_stop_locked(
        &self,
        cancel_epoch: StartCancellationEpoch,
        infer_stop: bool,
        wake_stamp: Option<i64>,
        inferred_stop_allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<PendingStopCompletion>, ApplicationError> {
        // A tick queued behind another writer must not claim the service
        // again if Logout completed while it waited for lifecycle.
        if self.core.check_start_cancellation(cancel_epoch).is_err()
            || self.core.logout_recovery_pending()
        {
            return Ok(None);
        }
        let pending_cleanup = self.core.has_pending_stop_cleanup()?;
        if !pending_cleanup && !infer_stop {
            return Ok(None);
        }
        let previous = if pending_cleanup && cfg!(target_os = "android") {
            None
        } else {
            Some(self.core.state_for_pending_stop(cancel_epoch).await)
        };
        if !pending_cleanup {
            let Some(state) = previous
                .as_ref()
                .filter(|state| state.phase == Phase::Stopping)
            else {
                return Ok(None);
            };
            // Logout publishes Stopping without a connection before it takes its
            // native Stop gate. Do not query that retiring service under lifecycle:
            // a lost reply would also block the owner's cleanup admission. Preserve
            // reconciliation of an unresolved Start even without a cancel marker.
            let android = cfg!(target_os = "android");
            let unknown_start =
                android && state.connection.is_none() && self.core.has_pending_start()?;
            if !pending_stop_requires_core_stop(unknown_start, state, android) {
                return Ok(None);
            }
        }
        // Defer even a journaled attempt while local Stop owns the native
        // service. The pending record remains available on the next tick.
        if self.core.check_start_cancellation(cancel_epoch).is_err() {
            return Ok(None);
        }
        let pair = self.core.desktop_cleanup_scope();
        #[cfg(not(target_os = "android"))]
        let base = if pending_cleanup && matches!(pair, Ok(None)) {
            self.core.desktop_base_stop_scope()
        } else {
            Ok(None)
        };
        let Some(connection) = self
            .core
            .retry_pending_stop_cleanup_at_epoch(cancel_epoch, wake_stamp, inferred_stop_allowed)
            .await?
        else {
            return Ok(None);
        };
        // Both a terminal Stop and an explicit accepted background-cleanup
        // receipt can release local ownership. Core validates the native ACK
        // and panel response before removing this exact protected pair.
        let cleanup_confirmed = cfg!(not(target_os = "android"))
            && self.core.check_start_cancellation(cancel_epoch).is_ok()
            && matches!(self.core.desktop_cleanup_scope(), Ok(None))
            && matches!(self.core.has_pending_stop_cleanup(), Ok(false));
        // A legacy singleton is identified by its lease. V2 additionally
        // requires the session the worker retired, even if the ACK now
        // projects the same lease in a successor or no longer has a session.
        #[cfg(not(target_os = "android"))]
        let (cleaned_singleton, cleaned_base) = if cleanup_confirmed && matches!(&pair, Ok(None)) {
            let previous = previous.and_then(|state| state.connection);
            let current = self.core.state_for_pending_stop(cancel_epoch).await;
            let ready = current.phase == Phase::Ready
                && self.core.check_start_cancellation(cancel_epoch).is_ok();
            let source = if pending_cleanup {
                base
            } else {
                // Inferred engine loss creates the journal inside Core. Only
                // the observed connection can identify that new operation.
                Ok(previous
                    .as_ref()
                    .and_then(|active| Some((active.session_id.clone()?, active.lease_id.clone()))))
            };
            match source {
                Ok(Some((session_id, lease_id)))
                    if ready
                        && connection.lease_id == lease_id
                        && connection
                            .session_id
                            .as_ref()
                            .is_none_or(|id| id == &session_id)
                        && matches!(self.core.has_pending_start(), Ok(false)) =>
                {
                    // A replay after restart can refresh the UI without owning
                    // a running intent. Only the exact previously observed
                    // session may recover, and never over a newer projection.
                    let can_recover = previous.is_some_and(|active| {
                        active.session_id.as_ref() == Some(&session_id)
                            && active.lease_id == lease_id
                    }) && current.connection.is_none_or(|stopped| {
                        stopped.session_id.is_none()
                            && stopped.lease_id == lease_id
                            && matches!(
                                stopped.status,
                                nelomai_contracts::LeaseStatus::Released
                                    | nelomai_contracts::LeaseStatus::Failed
                                    | nelomai_contracts::LeaseStatus::Warm
                            )
                    });
                    (
                        false,
                        Some(CleanedBaseSession {
                            session_id,
                            lease_id,
                            can_recover,
                        }),
                    )
                }
                Ok(None) if ready && connection.session_id.is_none() => (
                    previous.is_some_and(|active| {
                        active.session_id.is_none() && active.lease_id == connection.lease_id
                    }),
                    None,
                ),
                _ => (false, None),
            }
        } else {
            (false, None)
        };
        Ok(Some(PendingStopCompletion {
            cleaned_pair: pair.ok().flatten().filter(|_| cleanup_confirmed),
            #[cfg(not(target_os = "android"))]
            cleaned_singleton,
            #[cfg(not(target_os = "android"))]
            cleaned_base,
            connection,
            cancel_epoch,
        }))
    }

    pub async fn stop_for_shutdown(&self) -> Result<Option<Connection>, ApplicationError> {
        #[cfg(target_os = "android")]
        let cancelled_pending_start = self.core.signal_start_cancellation();
        #[cfg(not(target_os = "android"))]
        self.core.signal_start_cancellation();
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        #[cfg(not(target_os = "android"))]
        if self.core.killswitch_requested()
            && !matches!(self.core.killswitch_status().await, Ok(None))
        {
            let result = Box::pin(self.core.stop_locally()).await;
            if self.core.has_pending_stop_cleanup().unwrap_or(false) {
                self.pending_stop_wake.notify_one();
            }
            if matches!(result, Err(CoreError::SavedConnectionUnavailable))
                && matches!(
                    self.core.killswitch_status().await,
                    Ok(Some(nelomai_client_tunnel::KillSwitchState::Off))
                )
            {
                return Ok(None);
            }
            return result.map(Some).map_err(Into::into);
        }
        let state = self.core.state().await;
        let pending = self.core.has_pending_stop_cleanup();
        #[cfg(not(target_os = "android"))]
        if matches!(pending, Err(CoreError::AuthRecoveryRequired))
            && state.connection.is_none()
            && !shutdown_requires_core_stop(state.phase, false)
            && self.core.has_empty_startup_fence()?
        {
            return Ok(None);
        }
        #[cfg(not(target_os = "android"))]
        if state.connection.is_none() && matches!(pending, Ok(true)) {
            // Canonical cleanup of an already retired lease has no connection to return.
            return Box::pin(self.core.retry_pending_stop_cleanup())
                .await
                .map_err(Into::into);
        }
        #[cfg(target_os = "android")]
        let needs_stop =
            shutdown_requires_core_stop(state.phase, cancelled_pending_start) || pending?;
        // Another operation can settle cleanup while shutdown waits for the
        // lifecycle writer. Recheck the durable Start before stopping a quiet
        // projection, even when the early signal observed pending work.
        #[cfg(not(target_os = "android"))]
        let (needs_stop, cancelling_without_connection) =
            if shutdown_requires_core_stop(state.phase, false) || pending? {
                (true, false)
            } else {
                let pending_start = self.core.has_pending_start()?;
                (pending_start, pending_start && state.connection.is_none())
            };
        if needs_stop {
            let result = Box::pin(self.core.stop()).await;
            #[cfg(not(target_os = "android"))]
            if cancelling_without_connection
                && matches!(result, Err(CoreError::SavedConnectionUnavailable))
                && !self.core.has_pending_start()?
                && !self.core.has_pending_stop_cleanup()?
            {
                // Reconciliation retired the original Start without a lease.
                return Ok(None);
            }
            return result.map(Some).map_err(Into::into);
        }
        Ok(None)
    }

    pub fn reset_transport(&self) -> Result<(), ApplicationError> {
        self.api.reset_transport().map_err(Into::into)
    }

    pub async fn saved_stray(
        &self,
        device_id: &str,
    ) -> Result<Option<Connection>, ApplicationError> {
        self.core.saved_stray(device_id).await.map_err(Into::into)
    }

    pub async fn pin_stray(&self) -> Result<Connection, ApplicationError> {
        self.core.pin_stray().await.map_err(Into::into)
    }

    pub async fn unpin_stray(
        &self,
        lease_id: &str,
        now_unix: i64,
    ) -> Result<Connection, ApplicationError> {
        self.core
            .unpin_stray(lease_id, now_unix)
            .await
            .map_err(Into::into)
    }

    pub async fn start_saved_stray_offline(
        &self,
        now_unix: i64,
    ) -> Result<String, ApplicationError> {
        self.start_preflight.before_tunnel_start().await?;
        let _lifecycle_guard = self.lifecycle_gate.lock().await;
        self.start_preflight.check_start_barrier()?;
        self.core
            .start_saved_stray_offline(now_unix)
            .await
            .map_err(Into::into)
    }

    pub async fn current_access_token(&self) -> Result<AccessSnapshot, ApplicationError> {
        self.core.access_snapshot().await.map_err(Into::into)
    }

    async fn access_token(&self) -> Result<AccessSnapshot, ApplicationError> {
        self.current_access_token().await
    }

    async fn load_server_candidates(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
        allowed: &(impl Fn() -> bool + Sync),
        cancel_epoch: Option<StartCancellationEpoch>,
        route: Option<&MeasuredRoute>,
        warm_access: Option<AccessSnapshot>,
    ) -> Result<ServerCandidatesResponse, ApplicationError> {
        let allow_refresh = warm_access.is_none();
        let access_token = match warm_access {
            Some(access) => access,
            None => self.access_token().await?,
        };
        if !allowed() {
            return Err(ApplicationError::RecoveryDeferred);
        }
        let request = self
            .api
            .server_candidates(&access_token, layer, egress_mode);
        match self
            .core
            .await_probe_read(cancel_epoch, route, request)
            .await?
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) if allow_refresh && allowed() => {
                let access_token = self.core.refresh_access_token(&access_token).await?;
                if !allowed() {
                    return Err(ApplicationError::RecoveryDeferred);
                }
                let request = self
                    .api
                    .server_candidates(&access_token, layer, egress_mode);
                self.core
                    .await_probe_read(cancel_epoch, route, request)
                    .await?
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn fresh_probes(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
        now_unix: i64,
        android_start: bool,
        desktop_network: Option<&str>,
    ) -> Option<CachedProbes> {
        let mut cached = self
            .probe_cache
            .lock()
            .ok()?
            .get(layer, egress_mode)
            .filter(|cached| {
                cached.desktop_network.as_deref() == desktop_network
                    && now_unix >= cached.measured_at_unix
                    && now_unix.saturating_sub(cached.measured_at_unix) < PROBE_REFRESH_SECONDS
                    && now_unix < cached.valid_until_unix
                    && cached
                        .results
                        .probes
                        .iter()
                        .any(|probe| probe.latency_ms.is_some())
            })
            .cloned()?;
        #[cfg(not(target_os = "android"))]
        if probe_paths_current(&cached.desktop_paths) != Some(true) {
            return None;
        }
        if self.core.start_network_change_observer().is_some() {
            let route = cached.android_route.as_mut()?;
            // The pool may have consumed the handoff signal in bootstrap.
            // The measurement's own cursor also rejects A -> B -> A.
            let age = route.started.elapsed().as_secs() as i64;
            let now = now_unix.max(cached.measured_at_unix.saturating_add(age));
            if age >= PROBE_REFRESH_SECONDS
                || now.saturating_add(START_PROBE_EXPIRY_MARGIN_SECONDS) >= cached.valid_until_unix
                || !self.core.reuse_measured_route(route)
            {
                return None;
            }
            if android_start {
                self.record_start_stage("connection.start_probe_cache_age", route.started);
            }
        }
        Some(cached)
    }

    fn cached_probes(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
        now_unix: i64,
    ) -> Option<ProbeResults> {
        self.probe_cache
            .lock()
            .ok()?
            .get(layer, egress_mode)
            .filter(|cached| {
                // This error fallback has no fresh physical route observation.
                cached.desktop_network.is_none()
                    && now_unix < cached.valid_until_unix
                    && cached
                        .results
                        .probes
                        .iter()
                        .any(|probe| probe.latency_ms.is_some())
            })
            .map(|cached| cached.results.clone())
    }

    fn clear_probe_cache(&self) -> Result<(), ApplicationError> {
        *self
            .probe_cache
            .lock()
            .map_err(|_| ApplicationError::Storage)? = ProbeCache::default();
        Ok(())
    }
}

fn timestamp(now_unix: i64) -> Result<String, ApplicationError> {
    OffsetDateTime::from_unix_timestamp(now_unix)
        .map_err(|_| ApplicationError::Clock)?
        .format(&Rfc3339)
        .map_err(|_| ApplicationError::Clock)
}

fn pending_stop_requires_core_stop(pending: bool, state: &CoreState, android: bool) -> bool {
    let legacy = state
        .connection
        .as_ref()
        .is_some_and(|connection| connection.session_id.is_none());
    pending || (state.phase == Phase::Stopping && (!android || legacy))
}

fn shutdown_requires_core_stop(phase: Phase, cancelled_pending_start: bool) -> bool {
    cancelled_pending_start
        || matches!(
            phase,
            Phase::Connected | Phase::Connecting | Phase::Stopping
        )
}

#[cfg(test)]
mod tests {
    use super::{pending_stop_requires_core_stop, shutdown_requires_core_stop};
    use nelomai_client_core::Phase;

    #[test]
    fn rejected_start_invalidates_only_the_normalized_measurement_slot() {
        use super::{
            CachedProbes, CoreApiError, CoreError, EgressMode, Layer, ProbeCache, ProbeResults,
            StdMutex,
        };
        let cache = StdMutex::new(ProbeCache::default());
        let target = EgressMode::PreferIpv6;
        for code in [
            "transport_error",
            "candidate_unavailable",
            "probe_results_required",
            "candidate_expired",
            "connection_no_longer_active",
            "probe_targets_unreachable",
        ] {
            for mode in [EgressMode::Ipv4, target] {
                cache.lock().unwrap().set(
                    Layer::Tic,
                    mode,
                    Some(CachedProbes {
                        desktop_network: None,
                        #[cfg(not(target_os = "android"))]
                        desktop_paths: Vec::new(),
                        measured_at_unix: 10,
                        valid_until_unix: 300,
                        results: ProbeResults {
                            layer: Layer::Tic,
                            egress_mode: mode,
                            probes: vec![super::ProbeResult {
                                candidate_id: "old".into(),
                                latency_ms: Some(12.0),
                                failure_code: None,
                                measured_at: "2026-01-01T00:00:00Z".into(),
                            }],
                        },
                        android_route: None,
                    }),
                );
            }
            let error = if code == "transport_error" {
                CoreApiError::Retryable
            } else {
                CoreApiError::Rejected {
                    code: code.into(),
                    message: String::new(),
                    retry_after_seconds: None,
                }
            };
            super::invalidate_rejected_start_probes(
                &cache,
                Layer::Tic,
                target,
                &Err(CoreError::Api(error)),
            );
            let cache = cache.lock().unwrap();
            assert!(cache.get(Layer::Tic, EgressMode::Ipv4).is_some());
            assert_eq!(
                cache.get(Layer::Tic, target).is_some(),
                code == "transport_error",
                "{code}"
            );
        }
    }

    #[test]
    fn start_probe_deadline_uses_the_earlier_token_or_measurement_limit() {
        let start = tokio::time::Instant::now();
        for (now, measured, expires, ttl) in [
            (1000, 1000, 1600, 300),
            (1000, 1000, 1031, 31),
            (1299, 1000, 1600, 1),
            (1300, 1000, 1600, 0),
            (1000, 1000, 999, 0),
        ] {
            assert_eq!(
                super::start_probe_deadline(start, now, measured, expires),
                start + std::time::Duration::from_secs(ttl)
            );
        }
    }

    fn stopping_connection(session_id: Option<&str>) -> nelomai_client_core::CoreState {
        nelomai_client_core::CoreState {
            phase: Phase::Stopping,
            connection: Some(
                serde_json::from_value(serde_json::json!({
                    "lease_id": "lease", "session_id": session_id,
                    "layer": "stray", "tic_connection_mode": "dynamic",
                    "route_mode": "standalone", "status": "connected", "pinned": false
                }))
                .unwrap(),
            ),
        }
    }

    #[test]
    fn android_legacy_unexpected_stop_still_requires_core_cleanup() {
        let legacy = stopping_connection(None);
        assert!(pending_stop_requires_core_stop(false, &legacy, true));
        assert!(pending_stop_requires_core_stop(false, &legacy, false));
    }

    #[test]
    fn stopping_without_a_lease_needs_a_recorded_operation_on_android() {
        let state = nelomai_client_core::CoreState {
            phase: Phase::Stopping,
            connection: None,
        };
        assert!(!pending_stop_requires_core_stop(false, &state, true));
        assert!(pending_stop_requires_core_stop(true, &state, true));
        assert!(pending_stop_requires_core_stop(false, &state, false));
    }

    #[test]
    fn detached_android_session_projection_cannot_create_another_stop() {
        // The server session remains in CoreState after native ownership ends;
        // no live-owner query is needed to reject this stale Stop projection.
        let retired = stopping_connection(Some("retired-session"));
        assert!(!pending_stop_requires_core_stop(false, &retired, true));
        assert!(pending_stop_requires_core_stop(false, &retired, false));
    }

    #[test]
    fn durable_core_stop_is_retried_independently_of_native_projection() {
        for session_id in [None, Some("retired-session")] {
            for android in [false, true] {
                for phase in [
                    Phase::Ready,
                    Phase::Connected,
                    Phase::Stopping,
                    Phase::Connecting,
                ] {
                    let mut state = stopping_connection(session_id);
                    state.phase = phase;
                    assert!(pending_stop_requires_core_stop(true, &state, android));
                    if phase != Phase::Stopping {
                        assert!(!pending_stop_requires_core_stop(false, &state, android));
                    }
                }
            }
        }
    }

    #[test]
    fn shutdown_stops_unresolved_start_even_when_the_visible_phase_is_not_connecting() {
        assert!(shutdown_requires_core_stop(Phase::Ready, true));
        assert!(shutdown_requires_core_stop(Phase::ServerUnavailable, true));
        assert!(!shutdown_requires_core_stop(Phase::Ready, false));
    }

    #[tokio::test]
    async fn desktop_state_bypasses_lifecycle_and_wakes_linux_cleanup_once_per_crash() {
        use super::*;
        use nelomai_client_api::RuntimeAuthState;
        use nelomai_client_storage::{RuntimePaths, RuntimeStateV1, StorageError};
        use nelomai_client_tunnel::{TunnelError, TunnelStartRequest, TunnelStatus};
        use nelomai_contracts::RuntimeSlot;
        use std::sync::atomic::{AtomicU8, Ordering};

        struct RuntimeStore(RuntimePaths);
        impl RuntimeStateStore for RuntimeStore {
            fn paths(&self) -> &RuntimePaths {
                &self.0
            }
            fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
                Ok(Some(RuntimeStateV1::empty(&self.0, false)))
            }
            fn save(&self, _: &RuntimeStateV1) -> Result<(), StorageError> {
                panic!("foreground reads cannot write runtime state")
            }
        }
        struct ActiveAuth;
        #[async_trait]
        impl RuntimeAuthProvider for ActiveAuth {
            async fn state(&self) -> Result<RuntimeAuthState, CoreError> {
                Ok(RuntimeAuthState::Active)
            }
            async fn access(
                &self,
                _: Option<&AccessSnapshot>,
            ) -> Result<AccessSnapshot, CoreError> {
                panic!("foreground reads cannot refresh auth or obtain network access")
            }
            async fn login(&self, _: RuntimeLogin) -> Result<AccessSnapshot, CoreError> {
                panic!("no login")
            }
            async fn logout(&self) -> Result<(), CoreError> {
                panic!("no logout")
            }
        }
        struct NativeTunnel(AtomicU8);
        #[async_trait]
        impl TunnelController for NativeTunnel {
            async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
                panic!("no start")
            }
            async fn stop(&self) -> Result<(), TunnelError> {
                self.0.store(0, Ordering::SeqCst);
                Ok(())
            }
            async fn status(&self) -> Result<TunnelStatus, TunnelError> {
                Ok(match self.0.load(Ordering::SeqCst) {
                    1 => TunnelStatus::Running,
                    2 => TunnelStatus::Failed,
                    _ => TunnelStatus::Stopped,
                })
            }
        }
        let tunnel = Arc::new(NativeTunnel(AtomicU8::new(0)));
        let local = CoreLocalStop::new(tunnel.clone());
        local.stop_local_for_transition().await.unwrap();
        let application = ClientApplication::new(
            Arc::new(ClientApi::new("http://127.0.0.1:9").unwrap()),
            Arc::new(RuntimeStore(
                RuntimePaths::new(
                    "/synthetic-no-filesystem-access",
                    RuntimeSlot::Stable,
                    "0.2.16",
                )
                .unwrap(),
            )),
            Arc::new(ActiveAuth),
            local.clone(),
            Arc::new(nelomai_client_core::NoopLogger),
        );
        let _stalled_bootstrap = application.lifecycle_gate.lock().await;
        tunnel.0.store(1, Ordering::SeqCst);
        let observation = application.begin_foreground_observation().await;
        let state = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            application.foreground_state_guarded(
                observation,
                Some(nelomai_client_core::NativeConnectionIntent {
                    generation: 1,
                    desired_active: true,
                }),
                || true,
            ),
        )
        .await
        .expect("foreground must bypass stalled bootstrap");
        assert_eq!(state.phase, Phase::Connected);
        assert!(state.connection.is_none());
        for status in [0, 2] {
            tunnel.0.store(1, Ordering::SeqCst);
            let observation = application.begin_foreground_observation().await;
            assert_eq!(
                application
                    .foreground_state_guarded(observation, None, || true)
                    .await
                    .phase,
                Phase::Connected
            );
            tunnel.0.store(status, Ordering::SeqCst);
            let stale = application.begin_foreground_observation().await;
            let current = application.begin_foreground_observation().await;
            assert_eq!(
                application
                    .foreground_state_guarded(stale, None, || true)
                    .await
                    .phase,
                Phase::Connected
            );
            assert!(tokio::time::timeout(
                std::time::Duration::from_millis(10),
                application.wait_for_pending_stop()
            )
            .await
            .is_err());
            let state =
                tokio::time::timeout(std::time::Duration::from_millis(100), application.state())
                    .await
                    .expect("desktop state must bypass stalled bootstrap");
            assert_eq!(state.phase, Phase::Stopping);
            let wake = tokio::time::timeout(
                std::time::Duration::from_millis(10),
                application.wait_for_pending_stop(),
            )
            .await;
            assert_eq!(
                wake.is_ok(),
                cfg!(target_os = "linux"),
                "desktop state observing stopped/failed native must wake Linux cleanup once"
            );
            // This captured Connected observation is now stale. The guarded
            // wrapper must not send a second cleanup hint for its late reply.
            assert_eq!(
                application
                    .foreground_state_guarded(current, None, || true)
                    .await
                    .phase,
                Phase::Stopping
            );
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(10),
                    application.wait_for_pending_stop()
                )
                .await
                .is_err(),
                "late guarded observations must not duplicate the desktop state wake"
            );
            assert_eq!(application.state().await.phase, Phase::Stopping);
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(10),
                    application.wait_for_pending_stop()
                )
                .await
                .is_err(),
                "Stopping polls must not wake cleanup again"
            );
        }
        tunnel.0.store(1, Ordering::SeqCst);
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            local.stop_local_for_user(),
        )
        .await
        .expect("local Stop must not wait for bootstrap or panel access")
        .unwrap();
        assert_eq!(tunnel.0.load(Ordering::SeqCst), 0);
    }
}
