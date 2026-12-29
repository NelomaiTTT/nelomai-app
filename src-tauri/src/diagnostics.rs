#[cfg(desktop)]
use crate::automatic_diagnostics::{
    AutomaticObservation, DesktopAutomaticDiagnostics, PendingSeal, StopCapture, UploadCandidate,
};
#[cfg(desktop)]
use crate::network_incidents::{NetworkIncidentObservation, NetworkIncidentRecorder};
use crate::resource_usage::ResourceSnapshot;
use nelomai_client_api::{DiagnosticRuntimeIdentity, DiagnosticUploadRequest};
use nelomai_client_core::{CoreLogEvent, CoreLogger};
use nelomai_client_tunnel::TunnelMetrics;
use nelomai_contracts::ProbeFailureCode;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(desktop)]
use uuid::Uuid;

const CURRENT_LOG: &str = "application.jsonl";
const WRITE_GAP: &str = "application.write-gap";
const PREVIOUS_LOG: &str = "application.previous.jsonl";
const ROTATE_AT_BYTES: u64 = 256 * 1024;
const MAX_APPLICATION_REPORT_BYTES: usize = 320 * 1024;

pub(crate) fn coherent_diagnostic_identity(
    before: Option<&nelomai_contracts::RuntimeIdentity>,
    after: Option<&nelomai_contracts::RuntimeIdentity>,
) -> DiagnosticRuntimeIdentity {
    let container_version = before
        .or(after)
        .map(|value| value.container_version.clone());
    let Some(identity) = before.filter(|value| Some(*value) == after && value.validate().is_ok())
    else {
        return DiagnosticRuntimeIdentity {
            container_version,
            ..Default::default()
        };
    };
    DiagnosticRuntimeIdentity {
        container_version,
        runtime_version: Some(identity.runtime_version.clone()),
        runtime_slot: Some(identity.slot),
        runtime_contract_version: Some(identity.runtime_contract_version),
    }
}

/// Read the existing owner projection only at report creation; never refresh auth.
pub(crate) async fn diagnostic_runtime_snapshot(
    app: &tauri::AppHandle,
) -> Option<nelomai_contracts::RuntimeIdentity> {
    use tauri::Manager;
    let controls = app.try_state::<std::sync::Arc<crate::runtime_control::RuntimeControls>>()?;
    #[cfg(target_os = "android")]
    return diagnostic_identity_from_status(controls.status().await.ok()?);
    #[cfg(not(target_os = "android"))]
    controls.diagnostic_snapshot()
}
#[cfg(any(target_os = "android", test))]
fn diagnostic_identity_from_status(
    status: nelomai_client_container::RuntimeSwitchStatusV1,
) -> Option<nelomai_contracts::RuntimeIdentity> {
    if !status.manifest_verified {
        return None;
    }
    let runtime_version = match status.active_slot {
        nelomai_contracts::RuntimeSlot::Latest => status.latest_version,
        nelomai_contracts::RuntimeSlot::Stable => status.stable_version?,
    };
    let identity = nelomai_contracts::RuntimeIdentity {
        container_version: status.container_version,
        runtime_version,
        slot: status.active_slot,
        runtime_contract_version: status.runtime_contract_version,
        // The pinned owner status ABI does not expose a generation.
        session_generation: None,
    };
    identity.validate().ok()?;
    Some(identity)
}
#[cfg(target_os = "android")]
const ANDROID_STARTUP_LOG: &str = "android-startup.jsonl";
#[cfg(target_os = "android")]
const MAX_ANDROID_STARTUP_REPORT_BYTES: usize = 16 * 1024;
#[cfg(any(target_os = "android", test))]
const ANDROID_FRONTEND_READY_MARKER: &str = "android-frontend-ready";
const MAX_HELPER_REPORT_BYTES: usize = 64 * 1024;
#[cfg(any(target_os = "android", test))]
const MAX_ANDROID_PREVIOUS_REPORT_BYTES: usize = 16 * 1024;
#[cfg(any(target_os = "android", test))]
const MAX_ANDROID_CURRENT_REPORT_BYTES: usize = 24 * 1024;
#[cfg(any(target_os = "android", test))]
const MAX_ANDROID_LOGCAT_REPORT_BYTES: usize = 20 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TunnelMetricsObservation {
    Unchanged,
    Detected,
    Recovered,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ConnectionIntentDiagnosticActions {
    pub queue_report: bool,
    pub notify_user: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ConnectionIntentDiagnosticsEpisode {
    report_queued: bool,
    notification_sent: bool,
    auth_wait_since: Option<std::time::Instant>,
}

impl ConnectionIntentDiagnosticsEpisode {
    pub(crate) fn observe_retry(
        &mut self,
        delay_seconds: u64,
    ) -> ConnectionIntentDiagnosticActions {
        self.auth_wait_since = None;
        if delay_seconds < 300 {
            return ConnectionIntentDiagnosticActions::default();
        }
        self.observe_slow_recovery()
    }

    pub(crate) fn observe_auth_retry(
        &mut self,
        now: std::time::Instant,
    ) -> ConnectionIntentDiagnosticActions {
        let since = *self.auth_wait_since.get_or_insert(now);
        // Short local checks should still report a persistent auth outage.
        if now.saturating_duration_since(since) < Duration::from_secs(120) {
            return ConnectionIntentDiagnosticActions::default();
        }
        self.observe_slow_recovery()
    }

    fn observe_slow_recovery(&mut self) -> ConnectionIntentDiagnosticActions {
        let actions = ConnectionIntentDiagnosticActions {
            queue_report: !self.report_queued,
            notify_user: !self.notification_sent,
        };
        self.report_queued = true;
        self.notification_sent = true;
        actions
    }

    pub(crate) fn observe_terminal(&mut self) -> ConnectionIntentDiagnosticActions {
        let actions = ConnectionIntentDiagnosticActions {
            queue_report: !self.report_queued,
            notify_user: false,
        };
        self.report_queued = true;
        actions
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn report_queue_failed(&mut self) {
        self.report_queued = false;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionIntentReasonClass {
    Network,
    Panel,
    LocalService,
    Tunnel,
    Profile,
    Authorization,
    Compatibility,
    LocalState,
    Invariant,
    Other,
}

impl ConnectionIntentReasonClass {
    pub(crate) fn from_code(code: &str) -> Self {
        match code {
            "transport_error"
            | "probe_targets_unreachable"
            | "android_service_dispatch_unavailable"
            | "endpoint_route_lost"
            | "endpoint_route_unavailable"
            | "physical_network_monitor_unavailable"
            | "physical_egress_unavailable"
            | "local_networks_unavailable" => Self::Network,
            "connection_unavailable"
            | "candidate_unavailable"
            | "configuration_fetch_failed"
            | "connection_no_longer_active"
            | "connection_already_active"
            | "connection_release_failed"
            | "probe_results_required"
            | "saved_connection_unavailable"
            | "connection_stall_verification_unavailable"
            | "connection_stall_recycle_rate_limited" => Self::Panel,
            "service_timeout"
            | "tunnel_service_timeout"
            | "service_stopping"
            | "service_unavailable"
            | "udp_rebind_failed"
            | "udp_rebind_timeout" => Self::LocalService,
            "tunnel_start_timeout"
            | "tunnel_handshake_timeout"
            | "tunnel_data_plane_stalled"
            | "tunnel_adapter_lost" => Self::Tunnel,
            "amneziawg_profile_mismatch"
            | "awg3_profile_apply_failed"
            | "awg3_profile_transform_mismatch" => Self::Profile,
            "signed_out"
            | "auth_refresh_pending"
            | "access_expired"
            | "background_credential_unavailable"
            | "invalid_background_token"
            | "missing_background_token" => Self::Authorization,
            "update_required"
            | "service_outdated"
            | "unsupported_protocol"
            | "missing_service_version"
            | "recovery_contract_unavailable" => Self::Compatibility,
            "storage_unavailable" | "clock_unavailable" | "quick_state_persist_failed" => {
                Self::LocalState
            }
            "operation_id_conflict"
            | "request_fingerprint_mismatch"
            | "invalid_background_response"
            | "connection_intent_invalid" => Self::Invariant,
            _ => Self::Other,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Panel => "panel",
            Self::LocalService => "local_service",
            Self::Tunnel => "tunnel",
            Self::Profile => "profile",
            Self::Authorization => "authorization",
            Self::Compatibility => "compatibility",
            Self::LocalState => "local_state",
            Self::Invariant => "invariant",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionIntentDiagnosticEvent {
    Started,
    RetryScheduled {
        attempt: u32,
        reason_class: ConnectionIntentReasonClass,
        delay_seconds: u64,
    },
    NetworkWakeup,
    #[cfg(target_os = "macos")]
    LeaseReplacementStarted,
    Recovered,
    Cancelled,
    TerminalFailure {
        reason_class: ConnectionIntentReasonClass,
    },
    SlowRecoveryNotified {
        reason_class: ConnectionIntentReasonClass,
    },
}

impl ConnectionIntentDiagnosticEvent {
    const fn kind(self) -> &'static str {
        match self {
            Self::Started => "connection.intent.started",
            Self::RetryScheduled { .. } => "connection.intent.retry_scheduled",
            Self::NetworkWakeup => "connection.intent.network_wakeup",
            #[cfg(target_os = "macos")]
            Self::LeaseReplacementStarted => "connection.intent.lease_replacement_started",
            Self::Recovered => "connection.intent.recovered",
            Self::Cancelled => "connection.intent.cancelled",
            Self::TerminalFailure { .. } => "connection.intent.terminal_failure",
            Self::SlowRecoveryNotified { .. } => "connection.intent.slow_recovery_notified",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionIntentReportTrigger {
    SlowRecovery,
    TerminalFailure,
}

impl ConnectionIntentReportTrigger {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SlowRecovery => "connection_intent_slow_recovery",
            Self::TerminalFailure => "connection_intent_terminal_failure",
        }
    }
}
#[cfg(any(target_os = "android", test))]
const MAX_ANDROID_NETWORK_INCIDENT_REPORT_BYTES: usize = 48 * 1024;

pub struct AppDiagnostics {
    directory: PathBuf,
    #[cfg(desktop)]
    update_log_directory: Option<PathBuf>,
    write_gate: Mutex<Option<i64>>,
    resource_baseline: ResourceSnapshot,
    #[cfg(desktop)]
    automatic: DesktopAutomaticDiagnostics,
    #[cfg(desktop)]
    pub(crate) stop_report_ready: tokio::sync::Notify,
    #[cfg(desktop)]
    pub(crate) upload_gate: tokio::sync::Mutex<()>,
    #[cfg(desktop)]
    logout_count: tokio::sync::watch::Sender<usize>,
    #[cfg(desktop)]
    automatic_resource_baseline: Mutex<Vec<AutomaticResourceBaseline>>,
    #[cfg(desktop)]
    automatic_writer: Mutex<()>,
    #[cfg(desktop)]
    accepted_sessions: Mutex<std::collections::VecDeque<(String, i64)>>,
    #[cfg(desktop)]
    network_incidents: NetworkIncidentRecorder,
}

#[cfg(desktop)]
struct AutomaticResourceBaseline {
    session_id: String,
    interval_started_at: i64,
    snapshot: ResourceSnapshot,
}

#[derive(Serialize)]
struct LogRecord<'a> {
    timestamp_unix: i64,
    kind: &'a str,
    operation_id: Option<&'a str>,
    request_id: Option<&'a str>,
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
}

#[derive(Serialize)]
struct TunnelMetricsLogRecord<'a> {
    timestamp_unix: i64,
    kind: &'static str,
    operation_id: &'a str,
    received_bytes: u64,
    sent_bytes: u64,
    received_delta_bytes: u64,
    sent_delta_bytes: u64,
    latest_handshake_epoch_millis: Option<u64>,
    handshake_age_seconds: Option<u64>,
    probe_succeeded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_path: Option<&'static str>,
    latency_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_failure_code: Option<&'a ProbeFailureCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
}

#[derive(Serialize)]
struct ConnectionIntentLogRecord {
    timestamp_unix: i64,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason_class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delay_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeActionSource {
    Status,
    Selection,
    Restart,
}

impl RuntimeActionSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "ui_status",
            Self::Selection => "ui_select",
            Self::Restart => "ui_restart",
        }
    }
}

#[derive(Serialize)]
struct RuntimeStatusLogRecord<'a> {
    timestamp_unix: i64,
    kind: &'static str,
    container_version: &'a str,
    selected_slot: nelomai_contracts::RuntimeSlot,
    active_slot: nelomai_contracts::RuntimeSlot,
    pending_slot: Option<nelomai_contracts::RuntimeSlot>,
    latest_version: &'a str,
    stable_version: Option<&'a str>,
    runtime_contract_version: u32,
    manifest_verification: &'static str,
    switch_id: Option<&'a str>,
    switch_phase: Option<nelomai_client_container::SwitchPhase>,
    action_source: &'static str,
    engine_role: nelomai_client_container::CleanupEngineRoleV1,
}

#[cfg(desktop)]
pub(crate) struct LogoutUploads<'a>(&'a tokio::sync::watch::Sender<usize>);

#[cfg(desktop)]
impl Drop for LogoutUploads<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

impl AppDiagnostics {
    pub fn new(directory: PathBuf, resource_baseline: ResourceSnapshot) -> io::Result<Self> {
        fs::create_dir_all(&directory)?;
        restrict_directory_permissions(&directory)?;
        #[cfg(windows)]
        let first_journal = !directory.join("automatic").try_exists().unwrap_or(true)
            && !directory.join(CURRENT_LOG).try_exists().unwrap_or(true)
            && !directory.join(PREVIOUS_LOG).try_exists().unwrap_or(true);
        #[cfg(desktop)]
        let automatic = DesktopAutomaticDiagnostics::new(directory.join("automatic"))?;
        #[cfg(desktop)]
        let network_incidents = NetworkIncidentRecorder::new(&directory)?;
        #[cfg(desktop)]
        let automatic_startup_warning = automatic.startup_warning().map(str::to_string);
        #[cfg(desktop)]
        let network_incident_startup_warning =
            network_incidents.startup_warning().map(str::to_string);
        // Preserve the onset of a failed append across a process restart.
        // An unreadable marker cannot prove when the loss began.
        let gap = if cfg!(windows) {
            match fs::read_to_string(directory.join(WRITE_GAP)) {
                Ok(value) => Some(value.parse::<i64>().unwrap_or_default()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(_) => Some(0),
            }
        } else {
            None
        };
        let diagnostics = Self {
            #[cfg(desktop)]
            automatic,
            #[cfg(desktop)]
            stop_report_ready: tokio::sync::Notify::new(),
            #[cfg(desktop)]
            upload_gate: tokio::sync::Mutex::new(()),
            #[cfg(desktop)]
            logout_count: tokio::sync::watch::Sender::new(0),
            #[cfg(desktop)]
            automatic_resource_baseline: Mutex::new(Vec::new()),
            #[cfg(desktop)]
            automatic_writer: Mutex::new(()),
            #[cfg(desktop)]
            accepted_sessions: Mutex::new(std::collections::VecDeque::new()),
            #[cfg(desktop)]
            network_incidents,
            directory,
            #[cfg(desktop)]
            update_log_directory: None,
            write_gate: Mutex::new(gap),
            resource_baseline,
        };
        #[cfg(windows)]
        let initial = first_journal.then_some("initial_journal");
        #[cfg(not(windows))]
        let initial = None;
        diagnostics.record_named("application.started", None, None, initial);
        #[cfg(desktop)]
        if let Some(warning) = automatic_startup_warning {
            diagnostics.record_named("diagnostics.sent_prune_failed", None, None, Some(&warning));
        }
        #[cfg(desktop)]
        if let Some(warning) = network_incident_startup_warning {
            diagnostics.record_named(
                "diagnostics.network_incident_archive_quarantined",
                None,
                None,
                Some(&warning),
            );
        }
        Ok(diagnostics)
    }

    #[cfg(desktop)]
    pub(crate) fn with_update_log_directory(mut self, directory: PathBuf) -> Self {
        self.update_log_directory = Some(directory);
        self
    }

    #[cfg(desktop)]
    fn include_update_log(&self, application: String) -> String {
        use crate::support_diagnostics::{checked_open, safe_event};

        let Some(directory) = &self.update_log_directory else {
            return application;
        };
        const BUDGET: usize = 8 * 1024;
        let read = |name, maximum| {
            checked_open(directory, Path::new(name), false)
                .and_then(|file| read_file_tail(file, maximum))
                .unwrap_or_default()
        };
        let previous = read("update-diagnostics.previous.jsonl", BUDGET / 2);
        let current = read("update-diagnostics.jsonl", BUDGET);
        let raw = tail_string(&format!("{previous}{current}"), BUDGET);
        let mut update = String::new();
        for line in raw.lines() {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if value["kind"] == "update.operation.failed" {
                if let Some(event) = safe_event(value) {
                    update.push_str(&serde_json::Value::Object(event).to_string());
                    update.push('\n');
                }
            }
        }
        let application = tail_string(&application, MAX_APPLICATION_REPORT_BYTES - update.len());
        format!("{application}{update}")
    }

    #[cfg(desktop)]
    pub(crate) fn record_automatic_queue_result(
        &self,
        seal: &PendingSeal,
        error: Option<&io::Error>,
    ) {
        // Materialization may resume after a restart. The diagnostic window
        // belongs to the original seal even if the journal write is later.
        self.append_serialized(&serde_json::json!({
            "kind": if error.is_some() { "diagnostics.automatic_report_queue_failed" }
                    else { "diagnostics.automatic_report_queued" },
            "timestamp_unix": now_unix(),
            "sealed_at_unix": seal.ended_at,
            "operation_id": seal.session_id,
            "request_id": seal.report_id,
            "code": error.map(|e| e.kind().to_string()).unwrap_or_else(|| seal.trigger.clone()),
        }));
    }

    pub fn record_named(
        &self,
        kind: &str,
        operation_id: Option<&str>,
        request_id: Option<&str>,
        code: Option<&str>,
    ) {
        self.record_with_duration(kind, operation_id, request_id, code, None);
    }

    pub(crate) fn record_connection_intent(&self, event: ConnectionIntentDiagnosticEvent) {
        let (reason_class, attempt, delay_seconds) = match event {
            ConnectionIntentDiagnosticEvent::RetryScheduled {
                attempt,
                reason_class,
                delay_seconds,
            } => (
                Some(reason_class.as_str()),
                Some(attempt),
                Some(delay_seconds),
            ),
            ConnectionIntentDiagnosticEvent::TerminalFailure { reason_class }
            | ConnectionIntentDiagnosticEvent::SlowRecoveryNotified { reason_class } => {
                (Some(reason_class.as_str()), None, None)
            }
            _ => (None, None, None),
        };
        self.append_serialized(&ConnectionIntentLogRecord {
            timestamp_unix: now_unix(),
            kind: event.kind(),
            reason_class,
            attempt,
            delay_seconds,
        });
    }

    pub(crate) fn record_runtime_status(
        &self,
        status: &nelomai_client_container::RuntimeSwitchStatusV1,
        source: RuntimeActionSource,
    ) {
        self.append_serialized(&RuntimeStatusLogRecord {
            timestamp_unix: now_unix(),
            kind: "runtime.status",
            container_version: &status.container_version,
            selected_slot: status.selected_slot,
            active_slot: status.active_slot,
            pending_slot: status.pending_slot,
            latest_version: &status.latest_version,
            stable_version: status.stable_version.as_deref(),
            runtime_contract_version: status.runtime_contract_version,
            manifest_verification: if status.manifest_verified {
                "verified"
            } else {
                "rejected"
            },
            switch_id: status.switch_id.as_deref(),
            switch_phase: status.phase,
            action_source: source.as_str(),
            engine_role: status.engine_role,
        });
    }

    pub fn record_timed_named(
        &self,
        kind: &str,
        operation_id: Option<&str>,
        request_id: Option<&str>,
        code: Option<&str>,
        duration: Duration,
    ) {
        self.record_with_duration(
            kind,
            operation_id,
            request_id,
            code,
            Some(duration.as_millis().min(u64::MAX as u128) as u64),
        );
    }

    pub fn mark_frontend_ready(&self) {
        #[cfg(any(target_os = "android", test))]
        {
            let marker = self.directory.join(ANDROID_FRONTEND_READY_MARKER);
            // Kotlin compares the payload to its launch epoch milliseconds;
            // Android's File.lastModified() may discard the subsecond part.
            if let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) {
                let _ = fs::write(marker, elapsed.as_millis().to_string());
            }
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) fn record_android_probe_without_counters(
        &self,
        operation_id: &str,
        result: &Result<u32, ProbeFailureCode>,
    ) {
        self.append_serialized(&serde_json::json!({
            "timestamp_unix": now_unix(),
            "kind": "tunnel.probe_without_counters",
            "operation_id": operation_id,
            "probe_path": "direct_node_https",
            "probe_succeeded": result.is_ok(),
            "latency_ms": result.as_ref().ok(),
            "probe_failure_code": result.as_ref().err(),
        }));
    }

    pub fn record_tunnel_metrics(
        &self,
        operation_id: &str,
        sample: &TunnelMetrics,
        previous: Option<&TunnelMetrics>,
        probe_result: Option<&Result<u32, ProbeFailureCode>>,
        request_id: Option<&str>,
    ) {
        let timestamp_unix = now_unix();
        let now_millis = timestamp_unix.max(0) as u64 * 1_000;
        let record = TunnelMetricsLogRecord {
            timestamp_unix,
            kind: "tunnel.data_plane_snapshot",
            operation_id,
            received_bytes: sample.received_bytes,
            sent_bytes: sample.sent_bytes,
            received_delta_bytes: counter_delta(
                previous.map(|value| value.received_bytes),
                sample.received_bytes,
            ),
            sent_delta_bytes: counter_delta(
                previous.map(|value| value.sent_bytes),
                sample.sent_bytes,
            ),
            latest_handshake_epoch_millis: sample.latest_handshake_epoch_millis,
            handshake_age_seconds: sample
                .latest_handshake_epoch_millis
                .map(|handshake| now_millis.saturating_sub(handshake) / 1_000),
            probe_succeeded: probe_result.map(Result::is_ok),
            probe_path: probe_result.map(|_| {
                if cfg!(target_os = "android") {
                    "direct_node_https"
                } else {
                    "panel_https"
                }
            }),
            latency_ms: probe_result.and_then(|result| result.as_ref().ok().copied()),
            probe_failure_code: probe_result.and_then(|result| result.as_ref().err()),
            request_id,
        };
        self.append_serialized(&record);
    }

    pub fn observe_tunnel_metrics(
        &self,
        connection_id: &str,
        sample: &TunnelMetrics,
        previous: Option<&TunnelMetrics>,
        ip_packet_deltas: Option<(u64, u64)>,
    ) -> Option<TunnelMetricsObservation> {
        #[cfg(desktop)]
        {
            match self.network_incidents.observe_with_ip_activity(
                connection_id,
                sample,
                previous,
                now_unix(),
                ip_packet_deltas,
            ) {
                Ok(result) => {
                    if let Some(error_kind) = result.persistence_error_kind {
                        self.record_named(
                            "diagnostics.network_incident_write_failed",
                            Some(connection_id),
                            None,
                            Some(&error_kind.to_string()),
                        );
                    }
                    Some(match result.observation {
                        NetworkIncidentObservation::Unchanged => {
                            TunnelMetricsObservation::Unchanged
                        }
                        NetworkIncidentObservation::Detected => TunnelMetricsObservation::Detected,
                        NetworkIncidentObservation::Recovered => {
                            TunnelMetricsObservation::Recovered
                        }
                    })
                }
                Err(error) => {
                    self.record_named(
                        "diagnostics.network_incident_write_failed",
                        Some(connection_id),
                        None,
                        Some(&error.kind().to_string()),
                    );
                    None
                }
            }
        }
        #[cfg(not(desktop))]
        {
            let _ = (connection_id, sample, previous, ip_packet_deltas);
            None
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn restart_tunnel_ip_observation(&self, connection_id: &str) {
        if let Err(error) = self.network_incidents.restart_ip_observation(connection_id) {
            self.record_named(
                "diagnostics.network_incident_reset_failed",
                Some(connection_id),
                None,
                Some(&error.kind().to_string()),
            );
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn confirm_tunnel_ip_recovery(&self, connection_id: &str, observed_at: i64) {
        let error = match self
            .network_incidents
            .confirm_ip_recovery(connection_id, observed_at)
        {
            Ok(result) => result.persistence_error_kind,
            Err(error) => Some(error.kind()),
        };
        if let Some(error) = error {
            self.record_named(
                "diagnostics.network_incident_write_failed",
                Some(connection_id),
                None,
                Some(&error.to_string()),
            );
        }
    }

    #[cfg(desktop)]
    pub fn reset_network_incident_detector(&self) {
        if let Err(error) = self.network_incidents.reset_detector() {
            self.record_named(
                "diagnostics.network_incident_reset_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
    }

    fn record_with_duration(
        &self,
        kind: &str,
        operation_id: Option<&str>,
        request_id: Option<&str>,
        code: Option<&str>,
        duration_ms: Option<u64>,
    ) {
        let record = LogRecord {
            timestamp_unix: now_unix(),
            kind,
            operation_id,
            request_id,
            code,
            duration_ms,
        };
        self.append_serialized(&record);
    }

    fn append_serialized(&self, record: &impl Serialize) {
        let Ok(mut encoded) = serde_json::to_vec(record) else {
            return;
        };
        encoded.push(b'\n');
        let Ok(mut lost_write) = self.write_gate.lock() else {
            return;
        };
        let current = self.directory.join(CURRENT_LOG);
        let previous = self.directory.join(PREVIOUS_LOG);
        let length = current.metadata().map(|m| m.len()).unwrap_or_default();
        let mut rotated = false;
        if length.saturating_add(encoded.len() as u64) > ROTATE_AT_BYTES {
            let _ = fs::remove_file(&previous);
            rotated = fs::rename(&current, &previous).is_ok();
        }
        let result = open_private_append(&current).and_then(|mut file| {
            if cfg!(windows) {
                // A missing file recreated by append must not look like a
                // rotation. Keep the link to the previous file in the new one.
                if rotated {
                    writeln!(file, "{}", serde_json::json!({
                        "timestamp_unix": now_unix(), "kind": "diagnostics.journal_rotated",
                        "previous_bytes": length,
                    }))?;
                }
                if let Some(since) = *lost_write {
                    writeln!(file, "{}", serde_json::json!({
                        "timestamp_unix": now_unix(), "kind": "diagnostics.journal_write_failed",
                        "since_unix": since,
                    }))?;
                }
            }
            file.write_all(&encoded)
        });
        if cfg!(windows) {
            if result.is_err() {
                let since = *lost_write.get_or_insert_with(now_unix);
                // No diagnostic failure may block user actions or propagate
                // into the tunnel operation. Retry if the volume was full.
                if let Ok(mut marker) = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(self.directory.join(WRITE_GAP))
                {
                    let _ = write!(marker, "{since}");
                }
            } else if lost_write.take().is_some() {
                let _ = fs::remove_file(self.directory.join(WRITE_GAP));
            }
        }
    }

    // Serialize the two rotating tails with the writer. Platform probes, logcat
    // and the other independent report sources must not hold up Start logging.
    fn application_log_snapshot(&self) -> io::Result<String> {
        let _guard = self
            .write_gate
            .lock()
            .map_err(|_| io::Error::other("diagnostics lock poisoned"))?;
        let previous = read_tail(
            &self.directory.join(PREVIOUS_LOG),
            MAX_APPLICATION_REPORT_BYTES / 2,
        )?;
        let current = read_tail(
            &self.directory.join(CURRENT_LOG),
            MAX_APPLICATION_REPORT_BYTES,
        )?;
        Ok(if previous.is_empty() {
            current
        } else {
            format!("{previous}{current}")
        })
    }

    #[cfg(test)]
    pub fn build_report(
        &self,
        resource_snapshot: ResourceSnapshot,
    ) -> io::Result<DiagnosticUploadRequest> {
        self.build_report_with_helper(resource_snapshot, None, None)
    }

    #[cfg(test)]
    pub fn build_report_with_helper(
        &self,
        resource_snapshot: ResourceSnapshot,
        helper_override: Option<String>,
        connection_lease_id: Option<&str>,
    ) -> io::Result<DiagnosticUploadRequest> {
        self.build_report_with_identity(
            resource_snapshot,
            helper_override,
            connection_lease_id,
            DiagnosticRuntimeIdentity::default(),
        )
    }

    pub(crate) fn build_report_with_identity(
        &self,
        resource_snapshot: ResourceSnapshot,
        helper_override: Option<String>,
        connection_lease_id: Option<&str>,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<DiagnosticUploadRequest> {
        let mut application_log = self.application_log_snapshot()?;
        application_log = include_android_startup_log(&self.directory, application_log);
        application_log = include_refresh_log(&self.directory, application_log);
        #[cfg(desktop)]
        let application_log = self.include_update_log(application_log);
        #[cfg(desktop)]
        let network_incident_device_id = self.network_incidents.current_device_id()?;
        #[cfg(desktop)]
        let network_incidents = self
            .network_incidents
            .snapshot(
                connection_lease_id,
                network_incident_device_id.as_deref(),
                None,
                None,
            )?
            .map(|snapshot| snapshot.payload);
        #[cfg(target_os = "android")]
        let network_incidents = android_network_incidents(&self.directory, connection_lease_id);
        #[cfg(all(not(desktop), not(target_os = "android")))]
        let network_incidents = None;
        Ok(DiagnosticUploadRequest {
            runtime_identity: identity.clone(),
            report_id: None,
            trigger: "manual".to_string(),
            tunnel_session_id: None,
            sequence: None,
            interval_started_at_unix: None,
            interval_ended_at_unix: None,
            tunnel_running: None,
            connection_lease_id: connection_lease_id.map(str::to_string),
            generated_at_unix: now_unix(),
            app_version: identity
                .container_version
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            platform_version: platform_version(),
            architecture: std::env::consts::ARCH.to_string(),
            application_log,
            helper_log: bounded_helper_log(helper_override.or_else(|| helper_log(&self.directory))),
            #[cfg(target_os = "android")]
            logcat_log: crate::android_runtime::logcat_snapshot(),
            #[cfg(not(target_os = "android"))]
            logcat_log: None,
            network_incidents,
            resource_usage: Some(self.resource_baseline.report(resource_snapshot)),
        })
    }

    #[cfg(desktop)]
    pub fn set_automatic_device(&self, device_id: &str) {
        if let Err(error) = self.automatic.set_current_device(device_id) {
            self.record_named(
                "diagnostics.automatic_device_write_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
        if let Err(error) = self.network_incidents.set_current_device(device_id) {
            self.record_named(
                "diagnostics.network_incident_device_write_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
    }

    #[cfg(desktop)]
    pub fn clear_automatic_device(&self) {
        if let Err(error) = self.automatic.clear_current_device() {
            self.record_named(
                "diagnostics.automatic_device_clear_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
        if let Err(error) = self.network_incidents.clear_current_device() {
            self.record_named(
                "diagnostics.network_incident_device_clear_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
        }
    }

    // Called with the connection coordinator locked. Never take the queue
    // writer or touch the filesystem here. Stop can claim the observation if
    // it runs between publication and the background flush.
    #[cfg(desktop)]
    pub(crate) fn accept_desktop_session(&self, lease: &str, now: i64) {
        if let Ok(mut pending) = self.accepted_sessions.lock() {
            if pending.back().is_none_or(|(last, _)| last != lease) {
                pending.push_back((lease.to_owned(), now));
            }
        }
    }

    #[cfg(desktop)]
    pub(crate) fn flush_desktop_sessions(&self) {
        let Ok(_writer) = self.automatic_writer.lock() else {
            return;
        };
        self.drain_desktop_sessions();
    }

    #[cfg(desktop)]
    fn drain_desktop_sessions(&self) {
        let Ok(mut pending) = self.accepted_sessions.lock() else {
            return;
        };
        let accepted = std::mem::take(&mut *pending);
        drop(pending);
        for (lease, now) in accepted {
            self.begin_desktop_session(&lease, now, ResourceSnapshot::capture_process_snapshot);
        }
    }

    #[cfg(desktop)]
    pub(crate) fn begin_desktop_session(
        &self,
        lease: &str,
        now: i64,
        snapshot: impl FnOnce() -> ResourceSnapshot,
    ) {
        match self.automatic.begin_session(lease, now) {
            Ok(observation) if observation.interval_started.is_some() => {
                self.begin_automatic_resource_interval(&observation, snapshot());
            }
            Ok(_) => {}
            Err(error) => self.record_named(
                "diagnostics.automatic_observation_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            ),
        }
    }

    #[cfg(desktop)]
    pub(crate) fn automatic_observation_revision(&self) -> io::Result<u64> {
        self.automatic.observation_revision()
    }

    #[cfg(desktop)]
    pub(crate) fn observe_automatic_poll(
        &self,
        revision: u64,
        id: Option<&str>,
        running: bool,
        now: i64,
    ) -> io::Result<AutomaticObservation> {
        self.automatic.observe_poll(revision, id, running, now)
    }

    #[cfg(desktop)]
    pub fn observe_automatic_tunnel(
        &self,
        session_id: Option<&str>,
        tunnel_may_be_running: bool,
        now: i64,
    ) -> io::Result<AutomaticObservation> {
        if session_id.is_none() && !tunnel_may_be_running {
            let _writer = self
                .automatic_writer
                .lock()
                .map_err(|_| io::Error::other("automatic report writer poisoned"))?;
            self.drain_desktop_sessions();
            return self.automatic.observe(None, false, now);
        }
        self.automatic
            .observe(session_id, tunnel_may_be_running, now)
    }

    #[cfg(desktop)]
    pub fn begin_automatic_resource_interval(
        &self,
        observation: &AutomaticObservation,
        snapshot: ResourceSnapshot,
    ) {
        let Some(interval) = &observation.interval_started else {
            return;
        };
        let Ok(mut baseline) = self.automatic_resource_baseline.lock() else {
            return;
        };
        // A warm lease may belong to a different diagnostic session. Never
        // carry the previous detector across this boundary or reset it on a
        // late completion. Retain the old sample until its own seal is written.
        self.reset_network_incident_detector();
        baseline.retain(|b| b.session_id != interval.session_id);
        baseline.push(AutomaticResourceBaseline {
            session_id: interval.session_id.clone(),
            interval_started_at: interval.started_at,
            snapshot,
        });
    }

    #[cfg(desktop)]
    pub fn pending_automatic_seal(&self) -> io::Result<Option<PendingSeal>> {
        self.automatic.pending_seal()
    }

    // Hand the last Stop to the owner without waiting for a stalled HTTP
    // request. An in-flight request may have reached the panel already, so
    // the owner reuses the same sealed file and idempotent report ID.
    #[cfg(desktop)]
    pub(crate) fn suspend_uploads_for_logout(&self) -> LogoutUploads<'_> {
        self.logout_count.send_modify(|count| *count += 1);
        LogoutUploads(&self.logout_count)
    }

    #[cfg(desktop)]
    pub(crate) async fn upload_until_logout(
        &self,
        upload: impl std::future::Future<Output = bool>,
    ) {
        let mut logout = self.logout_count.subscribe();
        if *logout.borrow() == 0 {
            tokio::select! {
                biased;
                _ = logout.changed() => {},
                _ = upload => {},
            }
        }
    }

    #[cfg(desktop)]
    pub(crate) fn pending_stop_reports(&self, logout: bool) -> io::Result<Vec<PendingSeal>> {
        if logout {
            self.automatic.pending_at_logout()
        } else {
            Ok(self.pending_automatic_seal()?.into_iter().collect())
        }
    }

    // Capture only the current head; checkpoints and a pre-existing backlog
    // are handled synchronously to preserve the resource baseline ordering.
    #[cfg(target_os = "macos")]
    pub(crate) fn defer_macos_stop(
        &self,
        seal: &PendingSeal,
        helper: Option<String>,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<bool> {
        if seal.tunnel_running {
            return Ok(false);
        }
        let _writer = self
            .automatic_writer
            .lock()
            .map_err(|_| io::Error::other("automatic report writer poisoned"))?;
        let Some(end) = self.automatic.interval_end(&seal.report_id)? else {
            return Ok(false);
        };
        let (data, _) = self.capture_report_inputs(seal, &end, helper, identity)?;
        if !self.automatic.stage_stop_capture(&data)? {
            return Ok(false);
        }
        self.stop_report_ready.notify_one();
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    pub(crate) async fn flush_deferred_stop(self: &std::sync::Arc<Self>) {
        let writer = self.clone();
        if !matches!(
            tokio::task::spawn_blocking(move || writer.materialize_deferred_stop()).await,
            Ok(Ok(_))
        ) {
            self.record_named("diagnostics.stop_capture_retry", None, None, None);
        }
    }

    #[cfg(target_os = "macos")]
    fn materialize_deferred_stop(&self) -> io::Result<bool> {
        let _writer = self
            .automatic_writer
            .lock()
            .map_err(|_| io::Error::other("automatic report writer poisoned"))?;
        let Some(seal) = self.pending_automatic_seal()? else {
            return Ok(false);
        };
        let Some(capture) = self.automatic.read_stop_capture(&seal)? else {
            return Ok(false);
        };
        let result = self.finish_deferred_stop(&seal, capture);
        match &result {
            Ok(true) => self.record_automatic_queue_result(&seal, None),
            Err(error) => self.record_automatic_queue_result(&seal, Some(error)),
            Ok(false) => {}
        }
        result
    }

    #[cfg(target_os = "macos")]
    fn finish_deferred_stop(&self, seal: &PendingSeal, mut data: StopCapture) -> io::Result<bool> {
        // A reboot clears the in-memory identity capability and resource
        // samples. Never replace frozen logs or identity with the new session.
        data.seal = seal.clone();
        let end = self
            .automatic
            .interval_end(&seal.report_id)?
            .unwrap_or_else(ResourceSnapshot::capture_process_snapshot);
        // Prune only an unchanged source. A later incident on a warm lease
        // belongs to the new interval and must not enter this report.
        let incidents = data.network_incidents.as_ref().and_then(|payload| {
            self.network_incidents
                .snapshot(
                    seal.connection_id.as_deref(),
                    None,
                    Some(seal.started_at),
                    Some(seal.ended_at),
                )
                .ok()
                .flatten()
                .filter(|current| &current.payload == payload)
        });
        self.commit_automatic_report(data, end, incidents)
    }

    #[cfg(desktop)]
    pub(crate) fn materialize_stop_reports(
        &self,
        seals: Vec<PendingSeal>,
        snapshot: ResourceSnapshot,
        helper_log: Option<String>,
        identity: DiagnosticRuntimeIdentity,
    ) {
        // A checkpoint can precede this Stop. Process the captured FIFO in
        // order without waiting for the next scheduler tick or extra RPCs.
        for seal in seals {
            match self.materialize_automatic_report_with_identity(
                &seal,
                snapshot.clone(),
                helper_log.clone(),
                identity.clone(),
            ) {
                Ok(true) => {
                    self.record_automatic_queue_result(&seal, None);
                    self.stop_report_ready.notify_one();
                }
                Ok(false) => continue, // A concurrent writer already advanced it.
                Err(error) => {
                    self.record_automatic_queue_result(&seal, Some(&error));
                    break;
                }
            }
        }
    }

    #[cfg(all(desktop, test))]
    pub(crate) fn queue_connection_intent_report(
        &self,
        trigger: ConnectionIntentReportTrigger,
        generated_at: i64,
    ) -> io::Result<()> {
        self.queue_connection_intent_report_with_identity(
            trigger,
            generated_at,
            DiagnosticRuntimeIdentity::default(),
        )
    }

    #[cfg(desktop)]
    pub(crate) fn queue_connection_intent_report_with_identity(
        &self,
        trigger: ConnectionIntentReportTrigger,
        generated_at: i64,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<()> {
        let application_log = include_refresh_log(
            &self.directory,
            safe_connection_intent_log(&self.application_log_snapshot()?),
        );
        let report = DiagnosticUploadRequest {
            runtime_identity: identity.clone(),
            report_id: Some(Uuid::new_v4().to_string()),
            trigger: trigger.as_str().to_string(),
            tunnel_session_id: None,
            sequence: None,
            interval_started_at_unix: None,
            interval_ended_at_unix: None,
            tunnel_running: None,
            connection_lease_id: None,
            generated_at_unix: generated_at,
            app_version: identity
                .container_version
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            platform_version: platform_version(),
            architecture: std::env::consts::ARCH.to_string(),
            application_log,
            helper_log: None,
            logcat_log: None,
            network_incidents: None,
            resource_usage: None,
        };
        self.automatic
            .queue_connection_intent_report(&report, generated_at)
    }

    #[cfg(all(desktop, test))]
    pub fn materialize_automatic_report(
        &self,
        seal: &PendingSeal,
        resource_snapshot: ResourceSnapshot,
        helper_override: Option<String>,
    ) -> io::Result<bool> {
        self.materialize_automatic_report_with_identity(
            seal,
            resource_snapshot,
            helper_override,
            DiagnosticRuntimeIdentity::default(),
        )
    }

    #[cfg(desktop)]
    pub(crate) fn materialize_automatic_report_with_identity(
        &self,
        seal: &PendingSeal,
        resource_snapshot: ResourceSnapshot,
        helper_override: Option<String>,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<bool> {
        // The next writer must see the completed checkpoint baseline. No
        // network request or asynchronous helper capture holds this lock.
        let _writer = self
            .automatic_writer
            .lock()
            .map_err(|_| io::Error::other("automatic report writer poisoned"))?;
        #[cfg(target_os = "macos")]
        if let Some(data) = self.automatic.read_stop_capture(seal)? {
            return self.finish_deferred_stop(seal, data);
        }
        let Some(frozen_seal) = self.automatic.freeze_identity(seal, identity)? else {
            return Ok(false);
        };
        let end = self
            .automatic
            .interval_end(&seal.report_id)?
            .unwrap_or(resource_snapshot);
        let (data, incidents) = self.capture_report_inputs(
            &frozen_seal,
            &end,
            helper_override,
            frozen_seal.runtime_identity.clone(),
        )?;
        self.commit_automatic_report(data, end, incidents)
    }

    #[cfg(desktop)]
    fn capture_report_inputs(
        &self,
        seal: &PendingSeal,
        resource_snapshot: &ResourceSnapshot,
        helper_override: Option<String>,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<(
        StopCapture,
        Option<crate::network_incidents::NetworkIncidentSnapshot>,
    )> {
        let application_log =
            include_refresh_log(&self.directory, self.application_log_snapshot()?);
        let application_log = self.include_update_log(application_log);
        let resource_usage = self
            .automatic_resource_baseline
            .lock()
            .map_err(|_| io::Error::other("automatic resource baseline lock poisoned"))?
            .iter()
            .find(|baseline| {
                baseline.session_id == seal.session_id
                    && baseline.interval_started_at == seal.started_at
            })
            .map(|baseline| baseline.snapshot.report(resource_snapshot.clone()));
        let network_incident_snapshot = self.network_incidents.snapshot(
            seal.connection_id.as_deref(),
            None,
            Some(seal.started_at),
            Some(seal.ended_at),
        )?;
        let data = StopCapture {
            seal: seal.clone(),
            app_version: identity
                .container_version
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            architecture: std::env::consts::ARCH.to_string(),
            identity,
            application_log,
            helper_log: bounded_helper_log(helper_override.or_else(|| helper_log(&self.directory))),
            network_incidents: network_incident_snapshot
                .as_ref()
                .map(|snapshot| snapshot.payload.clone()),
            resource_usage,
        };
        Ok((data, network_incident_snapshot))
    }

    #[cfg(desktop)]
    fn commit_automatic_report(
        &self,
        data: StopCapture,
        resource_snapshot: ResourceSnapshot,
        network_incident_snapshot: Option<crate::network_incidents::NetworkIncidentSnapshot>,
    ) -> io::Result<bool> {
        let seal = &data.seal;
        let report = DiagnosticUploadRequest {
            runtime_identity: data.identity,
            report_id: Some(seal.report_id.clone()),
            trigger: seal.trigger.clone(),
            tunnel_session_id: Some(seal.session_id.clone()),
            sequence: Some(seal.sequence),
            interval_started_at_unix: Some(seal.started_at),
            interval_ended_at_unix: Some(seal.ended_at),
            tunnel_running: Some(seal.tunnel_running),
            connection_lease_id: seal.connection_id.clone(),
            generated_at_unix: seal.ended_at,
            app_version: data.app_version,
            platform_version: platform_version(),
            architecture: data.architecture,
            application_log: data.application_log,
            helper_log: data.helper_log,
            network_incidents: data.network_incidents,
            logcat_log: None,
            resource_usage: data.resource_usage,
        };
        if !self.automatic.materialize(seal, &report)? {
            return Ok(false);
        }
        if let (Some(connection_id), Some(snapshot)) = (
            seal.connection_id.as_deref(),
            network_incident_snapshot.as_ref(),
        ) {
            if let Err(error) =
                self.network_incidents
                    .prune_snapshot(connection_id, snapshot, seal.tunnel_running)
            {
                self.record_named(
                    "diagnostics.network_incident_prune_failed",
                    Some(&seal.session_id),
                    Some(&seal.report_id),
                    Some(&error.kind().to_string()),
                );
            }
        }
        self.finish_automatic_resource_interval(seal, resource_snapshot)?;
        Ok(true)
    }

    #[cfg(desktop)]
    fn finish_automatic_resource_interval(
        &self,
        seal: &PendingSeal,
        resource_snapshot: ResourceSnapshot,
    ) -> io::Result<()> {
        let mut baseline = self
            .automatic_resource_baseline
            .lock()
            .map_err(|_| io::Error::other("automatic resource baseline lock poisoned"))?;
        if let Some(index) = baseline
            .iter()
            .position(|b| b.session_id == seal.session_id)
        {
            if baseline[index].interval_started_at != seal.started_at {
                return Ok(());
            }
            if seal.tunnel_running {
                baseline[index].interval_started_at = seal.ended_at;
                baseline[index].snapshot = resource_snapshot;
            } else {
                baseline.remove(index);
            }
        } else if seal.tunnel_running && baseline.is_empty() {
            baseline.push(AutomaticResourceBaseline {
                session_id: seal.session_id.clone(),
                interval_started_at: seal.ended_at,
                snapshot: resource_snapshot,
            });
        }
        Ok(())
    }

    #[cfg(desktop)]
    pub(crate) fn automatic_success_cooldown(&self, now: i64) -> bool {
        self.automatic.success_cooldown(now)
    }

    #[cfg(desktop)]
    pub(crate) fn automatic_upload_delay(&self, now: i64) -> Option<std::time::Duration> {
        self.automatic.upload_delay(now)
    }

    #[cfg(desktop)]
    pub fn automatic_upload_candidate(&self, now: i64) -> io::Result<Option<UploadCandidate>> {
        self.automatic.upload_candidate(now)
    }

    #[cfg(desktop)]
    pub fn automatic_latest_upload_candidate(
        &self,
        now: i64,
    ) -> io::Result<Option<UploadCandidate>> {
        self.automatic.upload_latest_candidate(now)
    }

    #[cfg(desktop)]
    pub fn automatic_upload_succeeded(
        &self,
        candidate: &UploadCandidate,
        now: i64,
    ) -> io::Result<()> {
        self.automatic.upload_succeeded(candidate, now)
    }

    #[cfg(desktop)]
    pub fn retain_automatic_kill_switch_log(
        &self,
        candidate: &mut UploadCandidate,
        section: &str,
    ) -> io::Result<()> {
        let Some(combined) = append_kill_switch_log(&candidate.report, section) else {
            return Ok(());
        };
        self.automatic.retain_helper_log(candidate, Some(combined))
    }

    #[cfg(desktop)]
    pub(crate) fn automatic_registration(&self) -> io::Result<u64> {
        self.automatic.registration()
    }

    #[cfg(desktop)]
    pub(crate) fn automatic_upload_failed_for(
        &self,
        registration: u64,
        now: i64,
    ) -> io::Result<i64> {
        self.automatic.upload_failed_for(registration, now)
    }

    #[cfg(test)]
    #[cfg(desktop)]
    pub fn automatic_upload_failed(&self, now: i64) -> io::Result<i64> {
        self.automatic.upload_failed(now)
    }
}

#[cfg(desktop)]
pub(crate) fn append_kill_switch_log(
    report: &DiagnosticUploadRequest,
    section: &str,
) -> Option<String> {
    // A long userspace log must not crowd out the entire frozen section.
    let mut room = MAX_HELPER_REPORT_BYTES
        .checked_sub(section.len())?
        .saturating_sub(1);
    let previous = report.helper_log.as_deref();
    // Bound the escaped wire payload as well as the raw helper log. Even a
    // nearly full, already sealed Stop must remain deliverable.
    let base = serde_json::to_vec(report)
        .ok()?
        .len()
        .checked_sub(serde_json::to_vec(&previous).ok()?.len())?;
    let limit = crate::automatic_diagnostics::MAX_REPORT_BYTES.saturating_sub(base);
    if serde_json::to_vec(section).ok()?.len() > limit {
        let marker = "[nelomai.kill_switch]\n{\"result\":\"truncated\",\"value\":[]}";
        return (serde_json::to_vec(marker).ok()?.len() <= limit).then(|| marker.to_owned());
    }
    loop {
        let prior = bounded_helper_log_to(report.helper_log.clone(), room);
        let combined = match prior {
            Some(log) if !log.is_empty() => format!("{log}\n{section}"),
            _ => return Some(section.to_owned()),
        };
        let size = serde_json::to_vec(&combined).ok()?.len();
        if size <= limit {
            return Some(combined);
        }
        room = (room / 2).min(room.saturating_sub(size - limit));
    }
}

fn bounded_helper_log(value: Option<String>) -> Option<String> {
    bounded_helper_log_to(value, MAX_HELPER_REPORT_BYTES)
}

fn bounded_helper_log_to(value: Option<String>, maximum: usize) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(|value| {
        if value.len() > maximum {
            let userspace_header = if value.starts_with("[windows.defender]\n") {
                "[amneziawg.ringlogger]\n"
            } else if value.starts_with("[nelomai.unix_helper.snapshot]\n") {
                "[nelomai.userspace_tunnel.log]\n"
            } else {
                return tail_string(&value, maximum);
            };
            if let Some((service, userspace)) = value.split_once(userspace_header) {
                let Some(available) = maximum.checked_sub(userspace_header.len()) else {
                    return tail_string(&value, maximum);
                };
                // Preserve service diagnostic records before the noisier userspace output.
                let service = tail_string(service, available);
                let userspace = tail_string(userspace, available - service.len());
                return format!("{service}{userspace_header}{userspace}");
            }
        }
        tail_string(&value, maximum)
    })
}

fn counter_delta(previous: Option<u64>, current: u64) -> u64 {
    previous.map_or(current, |previous| {
        if current >= previous {
            current - previous
        } else {
            current
        }
    })
}

fn include_refresh_log(directory: &Path, application_log: String) -> String {
    // The common owner writes this separate journal, including while bootstrap
    // is blocked. Reading it never triggers authentication or stops the tunnel.
    const BUDGET: usize = 32 * 1024;
    let previous =
        read_tail(&directory.join("auth-refresh.previous.jsonl"), BUDGET / 2).unwrap_or_default();
    let current = read_tail(&directory.join("auth-refresh.jsonl"), BUDGET).unwrap_or_default();
    let refresh = tail_string(&format!("{previous}{current}"), BUDGET * 3 / 4);
    let login_previous =
        read_tail(&directory.join("auth-login.previous.jsonl"), BUDGET / 8).unwrap_or_default();
    let login_current =
        read_tail(&directory.join("auth-login.jsonl"), BUDGET / 4).unwrap_or_default();
    let login = tail_string(&format!("{login_previous}{login_current}"), BUDGET / 4);
    let application = tail_string(
        &application_log,
        MAX_APPLICATION_REPORT_BYTES - refresh.len() - login.len(),
    );
    format!("{application}{refresh}{login}")
}

#[cfg(target_os = "android")]
fn include_android_startup_log(directory: &Path, application_log: String) -> String {
    let native = read_tail(
        &directory.join(ANDROID_STARTUP_LOG),
        MAX_ANDROID_STARTUP_REPORT_BYTES,
    )
    .unwrap_or_default();
    combine_application_and_startup_logs(application_log, native)
}

#[cfg(not(target_os = "android"))]
fn include_android_startup_log(_directory: &Path, application_log: String) -> String {
    application_log
}

#[cfg(target_os = "android")]
fn android_network_incidents(
    directory: &Path,
    connection_lease_id: Option<&str>,
) -> Option<String> {
    let previous = read_tail(
        &directory.join("android-network-incidents.previous.jsonl"),
        MAX_ANDROID_NETWORK_INCIDENT_REPORT_BYTES / 2,
    )
    .unwrap_or_default();
    let current = read_tail(
        &directory.join("android-network-incidents.jsonl"),
        MAX_ANDROID_NETWORK_INCIDENT_REPORT_BYTES,
    )
    .unwrap_or_default();
    combine_android_incident_logs(&previous, &current, connection_lease_id)
}

#[cfg(any(target_os = "android", test))]
fn combine_android_incident_logs(
    previous: &str,
    current: &str,
    connection_lease_id: Option<&str>,
) -> Option<String> {
    let combined = if previous.is_empty() {
        current.to_string()
    } else {
        format!("{previous}{current}")
    };
    let filtered = combined
        .lines()
        .filter(|line| {
            let Some(connection_lease_id) = connection_lease_id else {
                return true;
            };
            serde_json::from_str::<serde_json::Value>(line)
                .ok()
                .and_then(|record| {
                    record["details"]["connection_lease_id"]
                        .as_str()
                        .map(|value| value == connection_lease_id)
                })
                .unwrap_or(false)
        })
        .collect::<Vec<_>>()
        .join("\n");
    (!filtered.is_empty()).then(|| {
        let filtered = format!("{filtered}\n");
        tail_string(&filtered, MAX_ANDROID_NETWORK_INCIDENT_REPORT_BYTES)
    })
}

#[cfg(any(target_os = "android", test))]
fn combine_application_and_startup_logs(application_log: String, native_log: String) -> String {
    if native_log.is_empty() {
        application_log
    } else if application_log.is_empty() {
        native_log
    } else {
        format!("{application_log}{native_log}")
    }
}

impl CoreLogger for AppDiagnostics {
    fn record(&self, event: CoreLogEvent) {
        self.record_named(
            event.kind,
            event.operation_id.as_deref(),
            event.request_id.as_deref(),
            event.code.as_deref(),
        );
    }

    fn record_timed(&self, event: CoreLogEvent, duration_ms: u64) {
        self.record_with_duration(
            event.kind,
            event.operation_id.as_deref(),
            event.request_id.as_deref(),
            event.code.as_deref(),
            Some(duration_ms),
        );
    }
}

fn read_tail(path: &Path, maximum: usize) -> io::Result<String> {
    match File::open(path) {
        Ok(file) => read_file_tail(file, maximum),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error),
    }
}

fn read_file_tail(mut file: File, maximum: usize) -> io::Result<String> {
    let length = file.metadata()?.len();
    let read_length = length.min(maximum as u64) as usize;
    file.seek(SeekFrom::Start(length.saturating_sub(read_length as u64)))?;
    let mut bytes = vec![0; read_length];
    file.read_exact(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(unix)]
fn restrict_directory_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_directory_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn open_private_append(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_private_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn tail_string(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_string();
    }
    let mut start = value.len() - maximum;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    value[start..].to_string()
}

#[cfg(windows)]
fn helper_log_path() -> Option<PathBuf> {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .map(|root| {
            root.join("Nelomai")
                .join("Tunnel")
                .join("service-diagnostics.log")
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn helper_log_path() -> Option<PathBuf> {
    Some(PathBuf::from("/var/log/nelomai-tunnel.log"))
}

#[cfg(target_os = "android")]
fn helper_log(directory: &Path) -> Option<String> {
    use std::process::Command;

    let previous = read_tail(
        &directory.join("android-tunnel.previous.jsonl"),
        MAX_ANDROID_PREVIOUS_REPORT_BYTES,
    )
    .unwrap_or_default();
    let current = read_tail(
        &directory.join("android-tunnel.jsonl"),
        MAX_ANDROID_CURRENT_REPORT_BYTES,
    )
    .unwrap_or_default();
    let logcat = Command::new("/system/bin/logcat")
        .args([
            "-d",
            "-v",
            "threadtime",
            "-t",
            "500",
            "NelomaiTunnel:V",
            "AndroidRuntime:E",
            "libc:F",
            "*:S",
        ])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).replace('\0', ""))
        .unwrap_or_default();
    Some(combine_android_logs(&previous, &current, &logcat))
}

#[cfg(any(target_os = "android", test))]
fn combine_android_logs(previous: &str, current: &str, logcat: &str) -> String {
    let previous = tail_string(previous, MAX_ANDROID_PREVIOUS_REPORT_BYTES);
    let current = tail_string(current, MAX_ANDROID_CURRENT_REPORT_BYTES);
    let prefix =
        format!("[persistent.previous]\n{previous}\n[persistent.current]\n{current}\n[logcat]\n");
    let logcat_budget =
        MAX_ANDROID_LOGCAT_REPORT_BYTES.min(MAX_HELPER_REPORT_BYTES.saturating_sub(prefix.len()));
    let logcat = tail_string(logcat, logcat_budget);
    format!("{prefix}{logcat}")
}

#[cfg(not(target_os = "android"))]
fn helper_log(_directory: &Path) -> Option<String> {
    helper_log_path().and_then(|path| read_tail(&path, MAX_HELPER_REPORT_BYTES).ok())
}

#[cfg(target_os = "android")]
fn platform_version() -> Option<String> {
    use std::process::Command;

    let output = Command::new("/system/bin/getprop")
        .arg("ro.build.version.release")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[cfg(not(target_os = "android"))]
fn platform_version() -> Option<String> {
    None
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or_default()
}

#[cfg(desktop)]
fn safe_connection_intent_log(value: &str) -> String {
    const SAFE_EVENTS: [&str; 8] = [
        "connection.intent.started",
        "connection.intent.retry_scheduled",
        "connection.intent.network_wakeup",
        "connection.intent.lease_replacement_started",
        "connection.intent.recovered",
        "connection.intent.cancelled",
        "connection.intent.terminal_failure",
        "connection.intent.slow_recovery_notified",
    ];
    let mut result = String::new();
    for line in value.lines() {
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(kind) = payload.get("kind").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !SAFE_EVENTS.contains(&kind) {
            if kind.starts_with("kill_switch.") {
                if let Some(event) = crate::support_diagnostics::safe_event(payload) {
                    result.push_str(&serde_json::Value::Object(event).to_string());
                    result.push('\n');
                }
            }
            continue;
        }
        let mut safe = serde_json::Map::new();
        if let Some(timestamp) = payload
            .get("timestamp_unix")
            .and_then(serde_json::Value::as_i64)
        {
            safe.insert("timestamp_unix".to_string(), timestamp.into());
        }
        safe.insert("kind".to_string(), kind.into());
        if let Some(reason_class) = payload
            .get("reason_class")
            .and_then(serde_json::Value::as_str)
        {
            safe.insert("reason_class".to_string(), reason_class.into());
        }
        if let Some(attempt) = payload.get("attempt").and_then(serde_json::Value::as_u64) {
            safe.insert("attempt".to_string(), attempt.into());
        }
        if let Some(delay_seconds) = payload
            .get("delay_seconds")
            .and_then(serde_json::Value::as_u64)
        {
            safe.insert("delay_seconds".to_string(), delay_seconds.into());
        }
        if let Ok(line) = serde_json::to_string(&safe) {
            result.push_str(&line);
            result.push('\n');
        }
    }
    tail_string(&result, MAX_APPLICATION_REPORT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(desktop)]
    #[test]
    fn large_stop_keeps_a_frozen_section_inside_the_wire_limit() {
        let mut report: DiagnosticUploadRequest = serde_json::from_value(serde_json::json!({
            "trigger":"tunnel_stopped", "generated_at_unix":20, "architecture":"test",
            "app_version":"test", "application_log":"", "helper_log":"x".repeat(1024)
        }))
        .unwrap();
        let limit = crate::automatic_diagnostics::MAX_REPORT_BYTES;
        report.application_log = "x".repeat(limit - serde_json::to_vec(&report).unwrap().len());
        assert_eq!(serde_json::to_vec(&report).unwrap().len(), limit);
        let section = "[nelomai.kill_switch]\n{}";
        report.helper_log = append_kill_switch_log(&report, section);
        assert!(report.helper_log.as_ref().unwrap().ends_with(section));
        assert!(serde_json::to_vec(&report).unwrap().len() <= limit);
    }

    #[test]
    fn linux_helper_limit_keeps_the_native_failure_before_userspace_output() {
        let native = concat!(
            "[nelomai.unix_helper.snapshot]\nsource=live\n[nelomai.unix_helper.events]\n",
            "timestamp_epoch_millis=1000 event=kill_switch_failure nelomai_pair_failure: ",
            "stage=kill_switch_arm; origin=firewall_ownership; cause=linux_nft_owner_conflict; native_status=None; timestamp_unix=1\n",
        );
        let helper = "ordinary service message\n".repeat(1600);
        let marker = "[nelomai.userspace_tunnel.log]\n";
        let input = format!("{native}{helper}{marker}{}LATEST\n", "x".repeat(32 * 1024));
        let report = bounded_helper_log(Some(input)).unwrap();
        assert!(report.len() <= MAX_HELPER_REPORT_BYTES);
        assert!(report.starts_with(native));
        assert!(report.contains(marker));
        assert!(report.ends_with("LATEST\n"));
    }

    #[test]
    fn windows_helper_limit_keeps_service_and_defender_before_ringlogger_tail() {
        let prefix = concat!(
            "[windows.defender]\nstate=ok\n[windows.antivirus]\nstatus=ok\n",
            "[nelomai.service]\n123 killswitch: engine-failure\n",
        );
        let manager = "124 killswitch: manager-event\n".repeat(128);
        let marker = "[amneziawg.ringlogger]\n";
        let input = format!(
            "{prefix}{manager}{marker}{}LATEST\n",
            "x".repeat(MAX_HELPER_REPORT_BYTES)
        );
        let report = bounded_helper_log(Some(input)).unwrap();
        assert!(report.len() <= MAX_HELPER_REPORT_BYTES);
        assert!(report.starts_with(prefix));
        assert!(report.contains(&manager));
        assert!(report.contains(marker));
        assert!(report.ends_with("LATEST\n"));
    }
    #[test]
    fn frontend_ready_marker_records_milliseconds_for_android_launch_comparison() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        diagnostics.mark_frontend_ready();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let value =
            fs::read_to_string(directory.path().join(ANDROID_FRONTEND_READY_MARKER)).unwrap();
        let timestamp = value.parse::<u128>().unwrap();
        assert!(
            timestamp >= before && timestamp <= after,
            "marker must use epoch milliseconds: {timestamp}"
        );
    }

    #[cfg(desktop)]
    #[test]
    fn update_diagnostics_project_only_safe_failure_fields() {
        let directory = tempfile::tempdir().unwrap();
        let common = directory.path().join("common");
        fs::create_dir(&common).unwrap();
        fs::write(
            common.join("update-diagnostics.jsonl"),
            concat!(
                "{\"timestamp_unix\":123,\"kind\":\"update.operation.failed\",",
                "\"stage\":\"download\",\"code\":\"update_download_interrupted\",",
                "\"downloaded_bytes\":512,\"expected_bytes\":1024,",
                "\"raw\":\"private request details\"}\n",
                "{\"kind\":\"auth.login.failed\",\"code\":\"retryable\"}\n",
                "not a diagnostic event\n"
            ),
        )
        .unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().join("runtime-diagnostics"),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap()
        .with_update_log_directory(common);
        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let log = report.application_log;
        assert!(log.contains("update_download_interrupted"));
        assert!(log.contains("\"downloaded_bytes\":512"));
        assert!(log.contains("\"expected_bytes\":1024"));
        assert!(!log.contains("private request details"));
        assert!(!log.contains("auth.login.failed"));
        assert!(!log.contains("not a diagnostic event"));
    }

    #[test]
    fn manual_report_includes_owner_login_failure_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let event = "{\"timestamp_unix\":123,\"kind\":\"auth.login.failed\",\"operation_id\":\"11111111-1111-4111-8111-111111111111\",\"code\":\"connect_timeout\"}\n";
        fs::write(directory.path().join("auth-login.jsonl"), event).unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        assert!(diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap()
            .application_log
            .contains(event));
    }

    #[test]
    fn manual_report_includes_refresh_after_startup_and_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let event = "{\"timestamp_unix\":123,\"kind\":\"auth.refresh.complete\",\"operation_id\":\"11111111-1111-4111-8111-111111111111\",\"code\":\"saved\"}\n";
        fs::write(directory.path().join("auth-refresh.jsonl"), event).unwrap();
        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        assert!(
            report.application_log.contains(event),
            "report omitted owner refresh journal"
        );
        drop(diagnostics);
        let reopened = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        assert!(reopened
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap()
            .application_log
            .contains(event));
    }

    #[test]
    fn refresh_journal_is_bounded_and_unreadable_journal_does_not_break_reports() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        fs::write(
            directory.path().join("auth-refresh.previous.jsonl"),
            "old\n".repeat(20_000),
        )
        .unwrap();
        fs::write(
            directory.path().join("auth-refresh.jsonl"),
            format!("{}latest-refresh\n", "fresh\n".repeat(20_000)),
        )
        .unwrap();
        let combined = include_refresh_log(
            directory.path(),
            format!(
                "{}latest-application\n",
                "я".repeat(MAX_APPLICATION_REPORT_BYTES)
            ),
        );
        assert!(combined.len() <= MAX_APPLICATION_REPORT_BYTES);
        assert!(combined.contains("latest-application\n"));
        assert!(combined.ends_with("latest-refresh\n"));
        fs::remove_file(directory.path().join("auth-refresh.jsonl")).unwrap();
        fs::create_dir(directory.path().join("auth-refresh.jsonl")).unwrap();
        assert!(diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .is_ok());
    }

    #[cfg(desktop)]
    #[test]
    fn automatic_reports_include_owner_refresh_without_startup_collection() {
        for intent in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let diagnostics = AppDiagnostics::new(
                directory.path().into(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            diagnostics.set_automatic_device("device-1");
            let event = "{\"timestamp_unix\":12,\"kind\":\"auth.refresh.pending\",\"operation_id\":\"11111111-1111-4111-8111-111111111111\",\"code\":\"retryable\"}\n";
            fs::write(directory.path().join("auth-refresh.jsonl"), event).unwrap();
            if intent {
                diagnostics
                    .queue_connection_intent_report(ConnectionIntentReportTrigger::SlowRecovery, 20)
                    .unwrap();
            } else {
                diagnostics
                    .observe_automatic_tunnel(Some("connection-1"), true, 10)
                    .unwrap();
                diagnostics
                    .observe_automatic_tunnel(None, false, 20)
                    .unwrap();
                let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();
                assert!(diagnostics
                    .materialize_automatic_report(&seal, ResourceSnapshot::capture_for_test(), None)
                    .unwrap());
            }
            let candidate = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();
            assert!(candidate.report.application_log.contains(event));
        }
    }

    #[test]
    fn runtime_action_sources_keep_the_diagnostic_wire_strings() {
        assert_eq!(RuntimeActionSource::Status.as_str(), "ui_status");
        assert_eq!(RuntimeActionSource::Selection.as_str(), "ui_select");
        assert_eq!(RuntimeActionSource::Restart.as_str(), "ui_restart");
    }

    fn admitted_identity() -> nelomai_contracts::RuntimeIdentity {
        nelomai_contracts::RuntimeIdentity {
            container_version: "0.3.3".into(),
            runtime_version: "0.2.20".into(),
            slot: nelomai_contracts::RuntimeSlot::Stable,
            runtime_contract_version: 1,
            session_generation: None,
        }
    }

    #[test]
    fn diagnostic_identity_requires_coherent_snapshots() {
        let before = admitted_identity();
        let known = coherent_diagnostic_identity(Some(&before), Some(&before));
        assert_eq!(
            serde_json::to_value(known).unwrap(),
            serde_json::json!({
                "container_version":"0.3.3", "runtime_version":"0.2.20",
                "runtime_slot":"stable", "runtime_contract_version":1
            })
        );
        let mut after = before.clone();
        after.runtime_version = "0.3.3".into();
        after.slot = nelomai_contracts::RuntimeSlot::Latest;
        for after in [Some(&after), None] {
            let value =
                serde_json::to_value(coherent_diagnostic_identity(Some(&before), after)).unwrap();
            assert!(value.get("runtime_version").is_none());
            assert!(value.get("runtime_slot").is_none());
            assert!(value.get("runtime_contract_version").is_none());
            assert!(value.get("session_generation").is_none());
        }
    }

    #[test]
    fn diagnostic_status_uses_admitted_slot_and_keeps_partial_startup_unknown() {
        let mut status: nelomai_client_container::RuntimeSwitchStatusV1 =
            serde_json::from_value(serde_json::json!({
                "containerVersion":"0.3.3", "selectedSlot":"latest", "activeSlot":"stable",
                "pendingSlot":"latest", "latestVersion":"0.3.3", "stableVersion":"0.2.20",
                "runtimeContractVersion":1, "manifestVerified":true, "stableAvailable":true,
                "switchId":null, "phase":null, "engineRole":"primary"
            }))
            .unwrap();
        let identity = diagnostic_identity_from_status(status.clone()).unwrap();
        assert_eq!(identity.runtime_version, "0.2.20");
        assert_eq!(identity.slot, nelomai_contracts::RuntimeSlot::Stable);
        assert_eq!(identity.session_generation, None); // The live pinned ABI supplies none.
        status.manifest_verified = false;
        assert!(diagnostic_identity_from_status(status.clone()).is_none());
        status.manifest_verified = true;
        status.stable_version = None;
        assert!(diagnostic_identity_from_status(status.clone()).is_none());
        status.active_slot = nelomai_contracts::RuntimeSlot::Latest;
        status.latest_version.clear();
        assert!(diagnostic_identity_from_status(status).is_none());
        let unknown = coherent_diagnostic_identity(None, None);
        assert_eq!(
            serde_json::to_value(unknown).unwrap(),
            serde_json::json!({})
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_journal_links_rotation_and_marks_a_failed_append() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let path = directory.path().join(CURRENT_LOG);
        let first = fs::read_to_string(&path).unwrap();
        let marker: serde_json::Value =
            serde_json::from_str(first.lines().next().unwrap()).unwrap();
        assert_eq!(marker["code"], "initial_journal");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        diagnostics.record_named("test.failure", None, None, None);
        let gap = directory.path().join(WRITE_GAP);
        let since: i64 = fs::read_to_string(&gap).unwrap().parse().unwrap();
        drop(diagnostics);
        fs::remove_dir(&path).unwrap();
        fs::write(&path, vec![b'x'; ROTATE_AT_BYTES as usize]).unwrap();
        let _reopened = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        assert!(!gap.exists());
        let rows: Vec<serde_json::Value> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows[0]["kind"], "diagnostics.journal_rotated");
        assert_eq!(rows[0]["previous_bytes"], ROTATE_AT_BYTES);
        assert_eq!(rows[1]["kind"], "diagnostics.journal_write_failed");
        assert_eq!(rows[1]["since_unix"], since);
        assert_eq!(rows[2]["kind"], "application.started");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_deferred_stop_retains_only_the_ended_interval_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let open = || {
            AppDiagnostics::new(
                directory.path().into(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap()
        };
        let d = open();
        d.set_automatic_device("device");
        d.accept_desktop_session("lease", 10);
        d.record_named("old.session", None, None, None);
        d.observe_automatic_tunnel(None, false, 20).unwrap();
        let seal = d.pending_automatic_seal().unwrap().unwrap();
        let identity =
            coherent_diagnostic_identity(Some(&admitted_identity()), Some(&admitted_identity()));
        assert!(d
            .defer_macos_stop(&seal, Some("helper-old".into()), identity.clone())
            .unwrap());
        assert!(d.automatic_upload_candidate(20).unwrap().is_none());
        d.begin_desktop_session("lease", 21, ResourceSnapshot::capture_for_test);
        d.record_named("new.session", None, None, None);
        drop(d);
        let d = open();
        d.set_automatic_device("device");
        d.materialize_stop_reports(
            d.pending_stop_reports(true).unwrap(),
            ResourceSnapshot::capture_for_test(),
            Some("helper-new".into()),
            Default::default(),
        );
        let candidate = d.automatic_upload_candidate(22).unwrap().unwrap();
        let r = &candidate.report;
        assert_eq!(r.report_id.as_deref(), Some(seal.report_id.as_str()));
        assert_eq!(
            r.tunnel_session_id.as_deref(),
            Some(seal.session_id.as_str())
        );
        assert_eq!(
            (r.interval_started_at_unix, r.interval_ended_at_unix),
            (Some(10), Some(20))
        );
        assert_eq!(r.runtime_identity, identity);
        assert!(r.application_log.contains("old.session"));
        assert!(!r.application_log.contains("new.session"));
        assert_eq!(r.helper_log.as_deref(), Some("helper-old"));
        assert!(r.resource_usage.is_some());
        assert!(!d
            .materialize_automatic_report(&seal, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        d.observe_automatic_tunnel(None, false, 23).unwrap();
        let next = d.pending_automatic_seal().unwrap().unwrap();
        assert_ne!(next.session_id, seal.session_id);
        assert_eq!(next.started_at, 21);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_runtime_handoff_queues_stop_while_the_uploader_is_busy() {
        let directory = tempfile::tempdir().unwrap();
        let d = std::sync::Arc::new(
            AppDiagnostics::new(
                directory.path().into(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap(),
        );
        d.set_automatic_device("device");
        let _upload = d.upload_gate.lock().await;
        d.begin_desktop_session("lease", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 20).unwrap();
        let seal = d.pending_automatic_seal().unwrap().unwrap();
        assert!(d
            .defer_macos_stop(&seal, Some("helper".into()), Default::default())
            .unwrap());
        assert!(d.automatic_upload_candidate(21).unwrap().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(3), d.flush_deferred_stop())
            .await
            .unwrap();
        let pending = d.automatic_upload_candidate(21).unwrap().unwrap();
        assert_eq!(
            pending.report.report_id.as_deref(),
            Some(seal.report_id.as_str())
        );
        assert_eq!(pending.report.helper_log.as_deref(), Some("helper"));
        assert!(!directory.path().join("automatic/stop.capture").exists());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_deferred_stop_wakes_worker_and_is_idempotent_at_logout() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let d = std::sync::Arc::new(d);
        d.set_automatic_device("device");
        d.begin_desktop_session("lease", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 20).unwrap();
        let seal = d.pending_automatic_seal().unwrap().unwrap();
        assert!(d
            .defer_macos_stop(&seal, Some("old".into()), Default::default())
            .unwrap());
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            d.stop_report_ready.notified(),
        )
        .await
        .unwrap();
        assert!(d
            .defer_macos_stop(&seal, Some("new".into()), Default::default())
            .unwrap());
        let logout = d.pending_stop_reports(true).unwrap();
        // Scheduler and immediate shutdown both use the same writer.
        tokio::join!(d.flush_deferred_stop(), d.flush_deferred_stop());
        assert!(!d.materialize_deferred_stop().unwrap());
        d.materialize_stop_reports(
            logout,
            ResourceSnapshot::capture_for_test(),
            None,
            Default::default(),
        );
        d.clear_automatic_device();
        assert!(d.automatic_upload_candidate(21).unwrap().is_none());
        d.set_automatic_device("other");
        assert!(d.automatic_upload_candidate(21).unwrap().is_none());
        d.set_automatic_device("device");
        let candidate = d.automatic_upload_candidate(21).unwrap().unwrap();
        assert_eq!(candidate.report.helper_log.as_deref(), Some("old"));
        assert_eq!(
            candidate.report.report_id.as_deref(),
            Some(seal.report_id.as_str())
        );
        assert_eq!(
            fs::read_dir(directory.path().join("automatic/pending"))
                .unwrap()
                .count(),
            1
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_deferred_stop_failed_write_retries_the_same_inputs() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.begin_desktop_session("first", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 20).unwrap();
        let seal = d.pending_automatic_seal().unwrap().unwrap();
        assert!(d
            .defer_macos_stop(&seal, Some("helper-old".into()), Default::default())
            .unwrap());
        let root = directory.path().join("automatic");
        let captured = root.join("stop.capture");
        assert_eq!(
            fs::metadata(&captured).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let pending = root.join("pending");
        fs::remove_dir(&pending).unwrap();
        fs::write(&pending, []).unwrap();
        assert!(d.materialize_deferred_stop().is_err());
        assert_eq!(d.pending_automatic_seal().unwrap().as_ref(), Some(&seal));
        assert!(captured.is_file());
        fs::remove_file(&pending).unwrap();
        fs::create_dir(&pending).unwrap();
        d.accept_desktop_session("second", 21);
        d.observe_automatic_tunnel(None, false, 22).unwrap();
        let seals = d.pending_stop_reports(true).unwrap();
        assert_eq!(seals.len(), 2);
        // Logout must finish the old capture first, even after an interrupted write.
        d.materialize_stop_reports(
            seals,
            ResourceSnapshot::capture_for_test(),
            Some("helper-new".into()),
            Default::default(),
        );
        assert!(!captured.exists());
        let first = d.automatic_upload_candidate(24).unwrap().unwrap();
        assert_eq!(first.report.helper_log.as_deref(), Some("helper-old"));
        assert_eq!(
            first.report.report_id.as_deref(),
            Some(seal.report_id.as_str())
        );
        drop(first);
        let second = d.automatic_latest_upload_candidate(25).unwrap().unwrap();
        assert_eq!(second.report.connection_lease_id.as_deref(), Some("second"));
        assert_eq!(second.report.helper_log.as_deref(), Some("helper-new"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_deferred_stop_retries_queue_commit_and_prunes_orphan_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.begin_desktop_session("lease", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 20).unwrap();
        let seal = d.pending_automatic_seal().unwrap().unwrap();
        assert!(d
            .defer_macos_stop(&seal, Some("helper-old".into()), Default::default())
            .unwrap());
        let root = directory.path().join("automatic");
        let captured = root.join("stop.capture");
        let frozen = fs::read(&captured).unwrap();
        // Fail after creating the report but before persisting the FIFO advance.
        let state = root.join("state.json");
        fs::remove_file(&state).unwrap();
        fs::create_dir(&state).unwrap();
        assert!(d.materialize_deferred_stop().is_err());
        assert_eq!(d.pending_automatic_seal().unwrap().as_ref(), Some(&seal));
        fs::remove_dir(&state).unwrap();
        assert!(d.automatic_upload_candidate(21).unwrap().is_none());
        assert!(d.materialize_deferred_stop().unwrap());
        drop(d);
        // Simulate process exit between advancing the FIFO and removing the slot.
        fs::write(&captured, frozen).unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        assert!(!captured.exists());
        d.set_automatic_device("device");
        assert!(!d.materialize_deferred_stop().unwrap());
        assert_eq!(
            d.automatic_upload_candidate(22)
                .unwrap()
                .unwrap()
                .report
                .helper_log
                .as_deref(),
            Some("helper-old")
        );
    }

    #[cfg(desktop)]
    #[test]
    fn diagnostic_identity_survives_failed_materialization_and_restart() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        diagnostics
            .observe_automatic_tunnel(Some("lease-1"), true, 10)
            .unwrap();
        diagnostics
            .observe_automatic_tunnel(None, false, 20)
            .unwrap();
        let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();
        let identity =
            coherent_diagnostic_identity(Some(&admitted_identity()), Some(&admitted_identity()));
        fs::remove_file(directory.path().join(CURRENT_LOG)).unwrap();
        fs::create_dir(directory.path().join(CURRENT_LOG)).unwrap();
        assert!(diagnostics
            .materialize_automatic_report_with_identity(
                &seal,
                ResourceSnapshot::capture_for_test(),
                None,
                identity.clone()
            )
            .is_err());
        fs::remove_dir(directory.path().join(CURRENT_LOG)).unwrap();
        drop(diagnostics);
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();
        diagnostics
            .materialize_automatic_report_with_identity(
                &seal,
                ResourceSnapshot::capture_for_test(),
                None,
                DiagnosticRuntimeIdentity::default(),
            )
            .unwrap();
        let candidate = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();
        assert_eq!(candidate.report.runtime_identity, identity);
    }

    #[cfg(desktop)]
    #[test]
    fn diagnostic_recovered_seals_and_intervals_never_acquire_current_identity() {
        for pending_seal in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let diagnostics = AppDiagnostics::new(
                directory.path().into(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            diagnostics.set_automatic_device("device-1");
            diagnostics
                .observe_automatic_tunnel(Some("lease-1"), true, 10)
                .unwrap();
            if pending_seal {
                diagnostics
                    .observe_automatic_tunnel(None, false, 20)
                    .unwrap();
            }
            drop(diagnostics);
            // Emulate a pre-NLM-060 pending marker with no identity member at all.
            if pending_seal {
                let path = directory.path().join("automatic/state.json");
                let mut state: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                state["pending_seal"]
                    .as_object_mut()
                    .unwrap()
                    .remove("runtime_identity");
                fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
            }
            let diagnostics = AppDiagnostics::new(
                directory.path().into(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            diagnostics
                .observe_automatic_tunnel(None, false, 30)
                .unwrap();
            let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();
            let current = coherent_diagnostic_identity(
                Some(&admitted_identity()),
                Some(&admitted_identity()),
            );
            diagnostics
                .materialize_automatic_report_with_identity(
                    &seal,
                    ResourceSnapshot::capture_for_test(),
                    None,
                    current,
                )
                .unwrap();
            let candidate = diagnostics.automatic_upload_candidate(30).unwrap().unwrap();
            let payload = serde_json::to_value(&candidate.report).unwrap();
            assert!(payload.get("runtime_version").is_none());
            assert!(payload.get("runtime_slot").is_none());
        }
    }

    #[cfg(desktop)]
    #[test]
    fn diagnostic_builders_freeze_identity_for_manual_and_automatic_reports() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        let identity: DiagnosticRuntimeIdentity = serde_json::from_value(serde_json::json!({
            "container_version":"0.3.4", "runtime_version":"0.2.20",
            "runtime_slot":"stable", "runtime_contract_version":1
        }))
        .unwrap();
        let manual = diagnostics
            .build_report_with_identity(
                ResourceSnapshot::capture_for_test(),
                None,
                None,
                identity.clone(),
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(&manual).unwrap()["runtime_version"],
            "0.2.20"
        );
        assert_eq!(manual.app_version, "0.3.4");
        diagnostics
            .observe_automatic_tunnel(Some("lease-1"), true, 10)
            .unwrap();
        diagnostics
            .observe_automatic_tunnel(None, false, 20)
            .unwrap();
        let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();
        diagnostics
            .materialize_automatic_report_with_identity(
                &seal,
                ResourceSnapshot::capture_for_test(),
                None,
                identity.clone(),
            )
            .unwrap();
        let first = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();
        assert_eq!(first.report.runtime_identity, identity);
        let original = serde_json::to_value(&first.report).unwrap();
        diagnostics.automatic_upload_failed(20).unwrap();
        drop(first);
        let retry = diagnostics
            .automatic_upload_candidate(320)
            .unwrap()
            .unwrap();
        assert_eq!(serde_json::to_value(&retry.report).unwrap(), original);
        diagnostics.automatic_upload_succeeded(&retry, 320).unwrap();
        drop(retry);
        diagnostics
            .queue_connection_intent_report_with_identity(
                ConnectionIntentReportTrigger::SlowRecovery,
                400,
                identity.clone(),
            )
            .unwrap();
        let intent = diagnostics
            .automatic_upload_candidate(400)
            .unwrap()
            .unwrap();
        assert_eq!(intent.report.runtime_identity, identity);
        let unknown = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let value = serde_json::to_value(unknown).unwrap();
        assert!(value.get("runtime_version").is_none());
        assert!(value.get("session_generation").is_none());
    }

    #[test]
    fn automatic_report_keeps_kill_switch_details_in_the_retry_and_archive() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        diagnostics
            .queue_connection_intent_report(ConnectionIntentReportTrigger::TerminalFailure, 20)
            .unwrap();
        let mut candidate = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();
        let section = "[nelomai.kill_switch]\n{\"value\":[{\"cause\":\"macos_pf_command_failed\",\"native_status\":23}]}";
        assert!(candidate.report.helper_log.is_none());
        diagnostics
            .retain_automatic_kill_switch_log(&mut candidate, section)
            .unwrap();
        let id = candidate.report.report_id.clone();
        assert_eq!(candidate.report.helper_log.as_deref(), Some(section));
        diagnostics.automatic_upload_failed(20).unwrap();
        drop(candidate);
        let retry = diagnostics
            .automatic_upload_candidate(320)
            .unwrap()
            .unwrap();
        assert_eq!(retry.report.report_id, id);
        assert_eq!(retry.report.helper_log.as_deref(), Some(section));
        diagnostics.automatic_upload_succeeded(&retry, 320).unwrap();
        let archived = std::fs::read(
            directory
                .path()
                .join("automatic")
                .join("sent")
                .join(&retry.name),
        )
        .unwrap();
        let report: DiagnosticUploadRequest = serde_json::from_slice(&archived).unwrap();
        assert_eq!(report.helper_log.as_deref(), Some(section));
    }

    #[test]
    fn runtime_diagnostics_are_allowlisted_and_exclude_secret_or_tunnel_configuration() {
        use nelomai_client_container::{CleanupEngineRoleV1, RuntimeSwitchStatusV1, SwitchPhase};
        use nelomai_contracts::RuntimeSlot;

        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let status = RuntimeSwitchStatusV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Stable,
            active_slot: RuntimeSlot::Latest,
            pending_slot: Some(RuntimeSlot::Stable),
            latest_version: "0.2.16".into(),
            stable_version: Some("0.2.15".into()),
            runtime_contract_version: 1,
            manifest_verified: true,
            stable_available: true,
            switch_id: Some("11111111-1111-4111-8111-111111111111".into()),
            phase: Some(SwitchPhase::ServerReconciling),
            engine_role: CleanupEngineRoleV1::Primary,
        };

        diagnostics.record_runtime_status(&status, RuntimeActionSource::Selection);

        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let record = report
            .application_log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| record["kind"] == "runtime.status")
            .unwrap();
        assert_eq!(record["container_version"], "0.2.16");
        assert_eq!(record["active_slot"], "latest");
        assert_eq!(record["pending_slot"], "stable");
        assert_eq!(record["latest_version"], "0.2.16");
        assert_eq!(record["stable_version"], "0.2.15");
        assert_eq!(record["runtime_contract_version"], 1);
        assert_eq!(record["manifest_verification"], "verified");
        assert_eq!(record["switch_id"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(record["switch_phase"], "server_reconciling");
        assert_eq!(record["action_source"], "ui_select");
        assert_eq!(record["engine_role"], "primary");
        let encoded = serde_json::to_string(&record).unwrap();
        for forbidden in [
            "install_secret",
            "access_token",
            "refresh_token",
            "password",
            "private_key",
            "configuration",
            "tunnel_config",
            "wireguard_config",
        ] {
            assert!(!encoded.contains(forbidden), "leaked {forbidden}");
        }
    }

    #[test]
    fn connection_intent_diagnostics_reports_and_notifies_once_per_episode() {
        let mut episode = ConnectionIntentDiagnosticsEpisode::default();

        assert_eq!(
            episode.observe_retry(299),
            ConnectionIntentDiagnosticActions::default(),
        );
        assert_eq!(
            episode.observe_retry(300),
            ConnectionIntentDiagnosticActions {
                queue_report: true,
                notify_user: true,
            },
        );
        assert_eq!(
            episode.observe_retry(300),
            ConnectionIntentDiagnosticActions::default(),
        );
        assert_eq!(
            episode.observe_terminal(),
            ConnectionIntentDiagnosticActions::default(),
        );

        episode.report_queue_failed();
        assert!(episode.observe_terminal().queue_report);

        episode.reset();
        assert_eq!(
            episode.observe_terminal(),
            ConnectionIntentDiagnosticActions {
                queue_report: true,
                notify_user: false,
            },
        );

        episode.reset();
        assert_eq!(
            episode.observe_retry(300),
            ConnectionIntentDiagnosticActions {
                queue_report: true,
                notify_user: true,
            },
        );
    }

    #[test]
    fn short_auth_rechecks_still_report_a_prolonged_wait_once() {
        let mut episode = ConnectionIntentDiagnosticsEpisode::default();
        let start = std::time::Instant::now();
        for second in [0, 2, 119] {
            assert_eq!(
                episode.observe_auth_retry(start + Duration::from_secs(second)),
                ConnectionIntentDiagnosticActions::default()
            );
        }
        assert_eq!(
            episode.observe_auth_retry(start + Duration::from_secs(120)),
            ConnectionIntentDiagnosticActions {
                queue_report: true,
                notify_user: true,
            }
        );
        assert_eq!(
            episode.observe_auth_retry(start + Duration::from_secs(122)),
            ConnectionIntentDiagnosticActions::default()
        );
    }

    #[cfg(desktop)]
    #[test]
    fn connection_intent_diagnostics_payload_contains_only_safe_structured_fields() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");

        diagnostics.record_connection_intent(ConnectionIntentDiagnosticEvent::RetryScheduled {
            attempt: 7,
            reason_class: ConnectionIntentReasonClass::Network,
            delay_seconds: 300,
        });
        diagnostics.record_named(
            "kill_switch.arm",
            None,
            None,
            Some("desktop_killswitch_unconfirmed"),
        );
        diagnostics.record_named(
            "kill_switch.release",
            None,
            None,
            Some("full_error_message https://private.example"),
        );
        diagnostics
            .queue_connection_intent_report(ConnectionIntentReportTrigger::SlowRecovery, 1_000)
            .unwrap();

        let candidate = diagnostics
            .automatic_upload_candidate(1_000)
            .unwrap()
            .unwrap();
        let encoded = serde_json::to_string(&candidate.report).unwrap();
        assert_eq!(candidate.report.trigger, "connection_intent_slow_recovery");
        assert!(candidate.report.application_log.contains("network"));
        assert!(candidate.report.application_log.contains("\"attempt\":7"));
        assert!(candidate
            .report
            .application_log
            .contains("\"delay_seconds\":300"));
        assert!(candidate
            .report
            .application_log
            .contains("\"kind\":\"kill_switch.arm\""));
        assert!(candidate
            .report
            .application_log
            .contains("desktop_killswitch_unconfirmed"));
        for forbidden in [
            "private_key",
            "session_token",
            "wireguard_config",
            "full_error_message",
            "https://private.example",
        ] {
            assert!(!encoded.contains(forbidden), "leaked {forbidden}");
        }
        assert!(candidate.report.helper_log.is_none());
        assert!(candidate.report.network_incidents.is_none());
        // Inspect persisted builder output too: queue repair must not mask a bad builder.
        let pending = directory.path().join("automatic/pending");
        let stored = fs::read_dir(&pending)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_file())
            .unwrap();
        let stored: DiagnosticUploadRequest =
            serde_json::from_slice(&fs::read(stored).unwrap()).unwrap();
        for report in [&candidate.report, &stored] {
            assert!(report.tunnel_session_id.is_none());
            assert!(report.sequence.is_none());
            assert!(report.interval_started_at_unix.is_none());
            assert!(report.interval_ended_at_unix.is_none());
            assert!(report.tunnel_running.is_none());
            assert!(report.connection_lease_id.is_none());
        }
        assert!(candidate.report.tunnel_session_id.is_none());
        assert!(candidate.report.sequence.is_none());
        assert!(candidate.report.interval_started_at_unix.is_none());
        assert!(candidate.report.interval_ended_at_unix.is_none());
        assert!(candidate.report.tunnel_running.is_none());
        assert!(candidate.report.connection_lease_id.is_none());
    }

    #[test]
    fn connection_intent_reason_classes_do_not_echo_unknown_codes() {
        assert_eq!(
            ConnectionIntentReasonClass::from_code("probe_targets_unreachable"),
            ConnectionIntentReasonClass::Network,
        );
        assert_eq!(
            ConnectionIntentReasonClass::from_code("transport_error"),
            ConnectionIntentReasonClass::Network,
        );
        assert_eq!(
            ConnectionIntentReasonClass::from_code(
                "full_error_message private_key=https://private.example",
            ),
            ConnectionIntentReasonClass::Other,
        );
        assert_eq!(ConnectionIntentReasonClass::Other.as_str(), "other");
    }

    #[test]
    fn rotates_and_builds_bounded_report() {
        let directory =
            std::env::temp_dir().join(format!("nelomai-diagnostics-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let baseline = ResourceSnapshot::capture_for_test();
        let diagnostics = AppDiagnostics::new(directory.clone(), baseline).unwrap();
        for index in 0..10_000 {
            diagnostics.record_named(
                "test.event",
                Some(&index.to_string()),
                None,
                Some("safe_code"),
            );
        }
        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        assert!(report.application_log.len() <= MAX_APPLICATION_REPORT_BYTES);
        assert!(report.application_log.contains("test.event"));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn manual_report_can_include_the_current_connection_lease() {
        let directory = std::env::temp_dir().join(format!(
            "nelomai-diagnostics-manual-lease-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        let diagnostics =
            AppDiagnostics::new(directory.clone(), ResourceSnapshot::capture_for_test()).unwrap();
        let lease_id = "12345678-1234-4234-8234-123456789abc";

        let report = diagnostics
            .build_report_with_helper(ResourceSnapshot::capture_for_test(), None, Some(lease_id))
            .unwrap();

        assert_eq!(report.trigger, "manual");
        assert_eq!(report.connection_lease_id.as_deref(), Some(lease_id));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn reads_only_the_requested_tail() {
        let directory =
            std::env::temp_dir().join(format!("nelomai-tail-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("large.log");
        fs::write(&path, vec![b'x'; 2 * 1024 * 1024]).unwrap();

        let tail = read_tail(&path, 1024).unwrap();

        assert_eq!(tail.len(), 1024);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn report_snapshot_releases_writer_before_independent_collection() {
        let directory = std::env::temp_dir().join(format!(
            "nelomai-diagnostics-snapshot-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        let diagnostics =
            AppDiagnostics::new(directory.clone(), ResourceSnapshot::capture_for_test()).unwrap();
        diagnostics.record_named("before_snapshot", None, None, None);
        let snapshot = diagnostics.application_log_snapshot().unwrap();
        assert!(diagnostics.write_gate.try_lock().is_ok());
        diagnostics.record_timed_named(
            "connection.start_candidates",
            None,
            None,
            None,
            std::time::Duration::from_millis(27),
        );
        assert!(snapshot.contains("before_snapshot"));
        assert!(!snapshot.contains("connection.start_candidates"));
        let next = diagnostics.application_log_snapshot().unwrap();
        assert!(next.contains("connection.start_candidates"));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn includes_stage_duration_when_available() {
        let directory = std::env::temp_dir().join(format!(
            "nelomai-diagnostics-duration-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        let baseline = ResourceSnapshot::capture_for_test();
        let diagnostics = AppDiagnostics::new(directory.clone(), baseline).unwrap();
        diagnostics.record_timed(
            CoreLogEvent {
                kind: "connection.local_start_succeeded",
                operation_id: Some("operation-1".to_string()),
                request_id: Some("request-1".to_string()),
                code: None,
            },
            12_345,
        );

        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let record = report
            .application_log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| record["kind"] == "connection.local_start_succeeded")
            .unwrap();

        assert_eq!(record["duration_ms"], 12_345);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn keeps_persistent_android_log_when_logcat_is_large() {
        let previous = format!("{}previous-tail\n", "previous-line\n".repeat(2_000));
        let current = format!("{}current-tail\n", "current-line\n".repeat(2_000));
        let report = combine_android_logs(&previous, &current, &"logcat-line\n".repeat(20_000));

        assert!(report.len() <= MAX_HELPER_REPORT_BYTES);
        assert!(report.contains("[persistent.previous]"));
        assert!(report.contains("previous-tail"));
        assert!(report.contains("[persistent.current]"));
        assert!(report.contains("current-tail"));
        assert!(report.contains("[logcat]"));
    }

    #[test]
    fn appends_native_android_startup_stages_to_application_log() {
        let application = "{\"kind\":\"application.started\"}\n".to_string();
        let native = "{\"kind\":\"startup.android.activity_created\"}\n".to_string();

        let combined = combine_application_and_startup_logs(application, native);

        assert!(combined.contains("application.started"));
        assert!(combined.contains("startup.android.activity_created"));
    }

    #[test]
    fn combines_and_bounds_android_network_incidents() {
        let previous = format!("{}previous-incident\n", "previous\n".repeat(8_000));
        let current = format!("{}current-incident\n", "current\n".repeat(8_000));

        let combined = combine_android_incident_logs(&previous, &current, None).unwrap();

        assert!(combined.len() <= MAX_ANDROID_NETWORK_INCIDENT_REPORT_BYTES);
        assert!(combined.contains("current-incident"));
        assert_eq!(combine_android_incident_logs("", "", None), None);
    }

    #[test]
    fn filters_android_network_incidents_by_current_lease() {
        let current = concat!(
            "{\"event\":\"tunnel.network_incident_detected\",\"details\":{",
            "\"connection_lease_id\":\"lease-current\"}}\n",
            "{\"event\":\"tunnel.network_incident_detected\",\"details\":{",
            "\"connection_lease_id\":\"lease-old\"}}\n",
        );

        let combined = combine_android_incident_logs("", current, Some("lease-current")).unwrap();

        assert!(combined.contains("lease-current"));
        assert!(!combined.contains("lease-old"));
    }

    #[test]
    fn android_probe_report_does_not_invent_missing_counters() {
        let directory = std::env::temp_dir().join(format!(
            "nelomai-diagnostics-probe-{}",
            uuid::Uuid::new_v4()
        ));
        let diagnostics =
            AppDiagnostics::new(directory.clone(), ResourceSnapshot::capture_for_test()).unwrap();
        for result in [
            Err(ProbeFailureCode::HttpError),
            Err(ProbeFailureCode::Timeout),
            Ok(42),
        ] {
            diagnostics.record_android_probe_without_counters("session", &result);
        }
        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let probes: Vec<_> = report
            .application_log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|record| record["kind"] == "tunnel.probe_without_counters")
            .collect();
        assert_eq!(probes.len(), 3);
        assert_eq!(probes[0]["probe_failure_code"], "http_error");
        assert_eq!(probes[1]["probe_failure_code"], "timeout");
        assert_eq!(probes[2]["latency_ms"], 42);
        for probe in probes {
            assert_eq!(probe["operation_id"], "session");
            assert!(probe.get("received_bytes").is_none());
            assert!(probe.get("sent_bytes").is_none());
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn records_data_plane_counters_handshake_and_probe_result() {
        let directory = std::env::temp_dir().join(format!(
            "nelomai-diagnostics-metrics-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        let diagnostics =
            AppDiagnostics::new(directory.clone(), ResourceSnapshot::capture_for_test()).unwrap();
        let previous = TunnelMetrics {
            received_bytes: 100,
            sent_bytes: 50,
            ..TunnelMetrics::default()
        };
        let sample = TunnelMetrics {
            received_bytes: 145,
            sent_bytes: 65,
            latest_handshake_epoch_millis: Some(1),
            probe_target: None,
        };

        diagnostics.record_tunnel_metrics(
            "session-1",
            &sample,
            Some(&previous),
            Some(&Ok(42)),
            Some("probe-success"),
        );
        diagnostics.record_tunnel_metrics(
            "session-2",
            &sample,
            None,
            Some(&Err(ProbeFailureCode::Timeout)),
            Some("probe-timeout"),
        );
        diagnostics.record_tunnel_metrics("session-3", &sample, None, None, None);

        let report = diagnostics
            .build_report(ResourceSnapshot::capture_for_test())
            .unwrap();
        let records: Vec<_> = report
            .application_log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|record| record["kind"] == "tunnel.data_plane_snapshot")
            .collect();
        assert_eq!(records.len(), 3);
        let [record, failed, skipped] = records.as_slice() else {
            unreachable!()
        };
        assert_eq!(record["received_delta_bytes"], 45);
        assert_eq!(record["sent_delta_bytes"], 15);
        assert_eq!(record["latest_handshake_epoch_millis"], 1);
        assert_eq!(record["probe_succeeded"], true);
        assert_eq!(
            record["probe_path"],
            if cfg!(target_os = "android") {
                "direct_node_https"
            } else {
                "panel_https"
            }
        );
        assert_eq!(record["latency_ms"], 42);
        assert!(record.get("probe_failure_code").is_none());
        assert_eq!(record["request_id"], "probe-success");
        assert_eq!(failed["probe_succeeded"], false);
        assert_eq!(failed["latency_ms"], serde_json::Value::Null);
        assert_eq!(failed["probe_failure_code"], "timeout");
        assert_eq!(failed["request_id"], "probe-timeout");
        assert_eq!(skipped["probe_succeeded"], serde_json::Value::Null);
        assert!(skipped.get("probe_failure_code").is_none());
        assert!(skipped.get("request_id").is_none());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn counter_delta_handles_backend_counter_reset() {
        assert_eq!(counter_delta(None, 12), 12);
        assert_eq!(counter_delta(Some(10), 14), 4);
        assert_eq!(counter_delta(Some(10), 3), 3);
    }

    #[cfg(desktop)]
    #[test]
    fn completed_report_preserves_a_newer_resource_interval() {
        for running in [false, true] {
            for same_session in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let diagnostics = AppDiagnostics::new(
                    directory.path().to_path_buf(),
                    ResourceSnapshot::capture_for_test(),
                )
                .unwrap();
                diagnostics.set_automatic_device("device-1");
                diagnostics
                    .observe_automatic_tunnel(Some("connection-1"), true, 10)
                    .unwrap();
                if running {
                    diagnostics
                        .observe_automatic_tunnel(Some("connection-1"), true, 21610)
                        .unwrap();
                } else {
                    diagnostics
                        .observe_automatic_tunnel(None, false, 20)
                        .unwrap();
                }
                let old = diagnostics.pending_automatic_seal().unwrap().unwrap();
                // Interleave begin(new) with the winning writer's post-save
                // completion, not a duplicate materialize that returns false.
                let new_session = if same_session {
                    old.session_id.clone()
                } else {
                    "new-session".into()
                };
                let observation = AutomaticObservation {
                    seal_pending: false,
                    interval_started: Some(crate::automatic_diagnostics::AutomaticInterval {
                        session_id: new_session.clone(),
                        started_at: 30000,
                    }),
                };
                diagnostics.begin_automatic_resource_interval(
                    &observation,
                    ResourceSnapshot::capture_for_test(),
                );
                diagnostics
                    .finish_automatic_resource_interval(&old, ResourceSnapshot::capture_for_test())
                    .unwrap();
                let baseline = diagnostics.automatic_resource_baseline.lock().unwrap();
                let baseline = baseline
                    .last()
                    .expect("old completion must preserve new baseline");
                assert_eq!(baseline.session_id, new_session);
                assert_eq!(baseline.interval_started_at, 30000);
            }
        }
    }

    #[cfg(desktop)]
    #[test]
    fn report_completion_advances_matching_or_missing_baseline_and_clears_on_stop() {
        for missing in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let diagnostics = AppDiagnostics::new(
                directory.path().to_path_buf(),
                ResourceSnapshot::capture_for_test(),
            )
            .unwrap();
            diagnostics.set_automatic_device("device-1");
            let observation = diagnostics
                .observe_automatic_tunnel(Some("connection-1"), true, 10)
                .unwrap();
            if !missing {
                diagnostics.begin_automatic_resource_interval(
                    &observation,
                    ResourceSnapshot::capture_for_test(),
                );
            }
            diagnostics
                .observe_automatic_tunnel(Some("connection-1"), true, 21610)
                .unwrap();
            let checkpoint = diagnostics.pending_automatic_seal().unwrap().unwrap();
            assert!(diagnostics
                .materialize_automatic_report(
                    &checkpoint,
                    ResourceSnapshot::capture_for_test(),
                    None
                )
                .unwrap());
            {
                let baseline = diagnostics.automatic_resource_baseline.lock().unwrap();
                let baseline = baseline
                    .last()
                    .expect("checkpoint must establish next baseline even after restart");
                assert_eq!(baseline.session_id, checkpoint.session_id);
                assert_eq!(baseline.interval_started_at, 21610);
            }
            diagnostics
                .observe_automatic_tunnel(None, false, 21620)
                .unwrap();
            let stop = diagnostics.pending_automatic_seal().unwrap().unwrap();
            assert!(diagnostics
                .materialize_automatic_report(&stop, ResourceSnapshot::capture_for_test(), None)
                .unwrap());
            assert!(diagnostics
                .automatic_resource_baseline
                .lock()
                .unwrap()
                .is_empty());
        }
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn desktop_logout_takes_over_a_stalled_upload_and_releases_on_drop() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let mut stalled = std::pin::pin!(d.upload_until_logout(std::future::pending()));
        tokio::select! {
            biased;
            _ = &mut stalled => panic!("upload stopped before Logout"),
            _ = tokio::task::yield_now() => {}
        }
        let first = d.suspend_uploads_for_logout();
        let second = d.suspend_uploads_for_logout();
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(1), stalled)
            .await
            .unwrap();
        d.upload_until_logout(async { panic!("competing uploader") })
            .await;
        drop(second);
        let mut resumed = false;
        d.upload_until_logout(async {
            resumed = true;
            true
        })
        .await;
        assert!(resumed);
    }

    #[cfg(desktop)]
    #[test]
    fn desktop_logout_publishes_last_accepted_start_until_next_registration() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().into(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.begin_desktop_session("old", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 11).unwrap();
        d.accept_desktop_session("new", 12);
        d.observe_automatic_tunnel(None, false, 13).unwrap();
        let batch = d.pending_stop_reports(true).unwrap();
        let last = batch.last().unwrap().clone();
        assert_eq!(last.connection_id.as_deref(), Some("new"));
        d.materialize_stop_reports(
            batch,
            ResourceSnapshot::capture_for_test(),
            None,
            Default::default(),
        );
        d.clear_automatic_device();
        let state = || {
            let bytes = std::fs::read(directory.path().join("automatic/state.json")).unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };
        assert!(state()["current_device_id"].is_null());
        assert_eq!(state()["unacknowledged_stop_session"], last.session_id);
        d.set_automatic_device("device");
        assert!(state()["unacknowledged_stop_session"].is_null());
    }

    #[cfg(desktop)]
    #[test]
    fn desktop_logout_seals_final_stop_behind_checkpoint_and_older_stop() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.begin_desktop_session("a", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(Some("a"), true, 21610).unwrap();
        d.observe_automatic_tunnel(None, false, 21612).unwrap();
        d.begin_desktop_session("b", 21613, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(None, false, 21614).unwrap();
        assert_eq!(d.pending_stop_reports(false).unwrap().len(), 1);
        let batch = d.pending_stop_reports(true).unwrap();
        assert_eq!(batch.len(), 3);
        let marker = || {
            let bytes = std::fs::read(directory.path().join("automatic/state.json")).unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
                ["unacknowledged_stop_session"]
                .clone()
        };
        assert_eq!(marker(), batch.last().unwrap().session_id);
        let target = batch.last().unwrap().report_id.clone();
        let snapshot = ResourceSnapshot::capture_for_test();
        // Another writer may already have sealed the checkpoint.
        d.materialize_automatic_report(&batch[0], snapshot.clone(), None)
            .unwrap();
        d.materialize_stop_reports(batch, snapshot, None, Default::default());
        assert!(d.pending_automatic_seal().unwrap().is_none());
        let latest = d.automatic.upload_latest_candidate(21615).unwrap().unwrap();
        assert_eq!(latest.report.report_id.as_deref(), Some(target.as_str()));
        assert_eq!(latest.report.trigger, "tunnel_stopped");
        assert_eq!(marker(), latest.report.tunnel_session_id.clone().unwrap());
        drop(latest); // Interrupted upload must not hide this Stop from Logout.
        d.automatic.upload_failed(21616).unwrap();
        let retry = d.automatic.upload_latest_candidate(21617).unwrap().unwrap();
        assert_eq!(marker(), retry.report.tunnel_session_id.clone().unwrap());
        d.automatic.upload_succeeded(&retry, 21618).unwrap();
        assert!(marker().is_null());
    }

    #[cfg(desktop)]
    #[test]
    fn stale_materializer_does_not_clear_new_resource_interval() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        diagnostics
            .observe_automatic_tunnel(Some("connection-1"), true, 10)
            .unwrap();
        diagnostics
            .observe_automatic_tunnel(None, false, 20)
            .unwrap();
        let old = diagnostics.pending_automatic_seal().unwrap().unwrap();
        assert!(diagnostics
            .materialize_automatic_report(&old, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        let observation = diagnostics
            .observe_automatic_tunnel(Some("connection-2"), true, 30)
            .unwrap();
        diagnostics
            .begin_automatic_resource_interval(&observation, ResourceSnapshot::capture_for_test());
        assert!(!diagnostics
            .materialize_automatic_report(&old, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        let baseline = diagnostics.automatic_resource_baseline.lock().unwrap();
        assert_eq!(
            baseline.last().unwrap().session_id,
            observation.interval_started.unwrap().session_id
        );
        assert_eq!(baseline.last().unwrap().interval_started_at, 30);
    }

    #[cfg(desktop)]
    #[test]
    fn automatic_report_omits_resource_delta_without_matching_interval_baseline() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        diagnostics
            .observe_automatic_tunnel(Some("connection-1"), true, 10)
            .unwrap();
        diagnostics
            .observe_automatic_tunnel(None, false, 20)
            .unwrap();
        let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();

        diagnostics
            .materialize_automatic_report(&seal, ResourceSnapshot::capture_for_test(), None)
            .unwrap();
        let candidate = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();

        assert!(candidate.report.resource_usage.is_none());
    }

    #[cfg(desktop)]
    #[test]
    fn delayed_checkpoint_uses_the_observed_boundary_before_the_next_session() {
        let directory = tempfile::tempdir().unwrap();
        let d = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        d.set_automatic_device("device");
        d.begin_desktop_session("a", 10, ResourceSnapshot::capture_for_test);
        d.observe_automatic_tunnel(Some("a"), true, 21610).unwrap();
        let checkpoint = d.pending_automatic_seal().unwrap().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(4));
        d.observe_automatic_tunnel(None, false, 22000).unwrap();
        d.begin_desktop_session("b", 22001, ResourceSnapshot::capture_for_test);
        assert!(d
            .materialize_automatic_report(&checkpoint, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        let stop = d.pending_automatic_seal().unwrap().unwrap();
        assert!(d
            .materialize_automatic_report(&stop, ResourceSnapshot::capture_for_test(), None)
            .unwrap());
        let candidate = d.automatic_latest_upload_candidate(22002).unwrap().unwrap();
        assert_eq!(
            candidate.report.report_id.as_deref(),
            Some(stop.report_id.as_str())
        );
        assert!(
            candidate
                .report
                .resource_usage
                .as_ref()
                .unwrap()
                .session_duration_ms
                > 0
        );
    }

    #[cfg(desktop)]
    #[test]
    fn automatic_report_uses_the_current_interval_resource_baseline() {
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = AppDiagnostics::new(
            directory.path().to_path_buf(),
            ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        diagnostics.set_automatic_device("device-1");
        let observation = diagnostics
            .observe_automatic_tunnel(Some("connection-1"), true, 10)
            .unwrap();
        diagnostics
            .begin_automatic_resource_interval(&observation, ResourceSnapshot::capture_for_test());
        diagnostics
            .observe_automatic_tunnel(None, false, 20)
            .unwrap();
        let seal = diagnostics.pending_automatic_seal().unwrap().unwrap();

        diagnostics
            .materialize_automatic_report(&seal, ResourceSnapshot::capture_for_test(), None)
            .unwrap();
        let candidate = diagnostics.automatic_upload_candidate(20).unwrap().unwrap();

        assert!(candidate.report.resource_usage.is_some());
    }
}
