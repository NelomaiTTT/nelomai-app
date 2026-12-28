//! Bounded metadata only. Never format arbitrary backend errors or resource keys.
use super::{policy::PhysicalPolicyProvider, session::NetworkPolicy};
use crate::ServiceError;
use nelomai_client_tunnel::{
    redundancy::{driver::RouteRefreshError, network::*, Slot},
    DesktopTunnelOptions, KillSwitchAction,
};
use serde::Serialize;
use std::{
    cell::RefCell,
    fmt, io,
    net::IpAddr,
    os::unix::process::ExitStatusExt,
    process::ExitStatus,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Start,
    Stop,
    Prepare,
    PrepareStop,
    PrepareRecoveryStop,
    Attach,
    #[serde(rename = "stage_candidate")]
    CandidateStaging,
    RetireInactive,
    RemoveStandby,
    CommitCandidate,
    ConfirmRole,
    NetworkChanged,
    Status,
    Tick,
    Configuration,
    Policy,
    Network,
    NativeStart,
    NativeStop,
    NativeIdentity,
    NativeRebind,
    Metrics,
    Fingerprint,
    Probe,
    KillSwitchStart,
    KillSwitchArm,
    KillSwitchStatus,
    KillSwitchRelease,
    KillSwitchRefresh,
    #[cfg(target_os = "macos")]
    KillSwitchRetain,
    ForwardNat,
    Firewall,
    FirewallRules,
    FirewallState,
    FirewallOwnership,
    PeerEndpoint,
    RouteRead,
    RouteApply,
    RoutePlan,
    DnsRead,
    DnsApply,
    DnsPlan,
    Binding,
    NetworkJournal,
    SessionJournal,
}
impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = serde_json::to_value(self).map_err(|_| fmt::Error)?;
        f.write_str(value.as_str().ok_or(fmt::Error)?)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FirewallCommandFailure {
    #[cfg(target_os = "macos")]
    #[error("macos_pf_command_failed")]
    PfExit(ExitStatus),
    #[cfg(target_os = "linux")]
    #[error("killswitch_nft_failed")]
    NftExit(ExitStatus),
    #[cfg(target_os = "linux")]
    #[error("killswitch_nft_unavailable")]
    NftUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, thiserror::Error)]
#[error("stage={stage}; origin={origin}; cause={cause}; native_status={native_status:?}")]
pub(crate) struct PairFailure {
    stage: Stage,
    origin: Stage,
    cause: &'static str,
    native_status: Option<i32>,
    #[serde(skip)]
    kind: io::ErrorKind,
}
impl PairFailure {
    pub(crate) fn io(stage: Stage, error: io::Error) -> Self {
        Self::from_io(stage, &error)
    }

    pub(crate) fn from_io(stage: Stage, error: &io::Error) -> Self {
        if let Some(previous) = error.get_ref().and_then(|e| e.downcast_ref::<Self>()) {
            return previous.clone().at_stage(stage);
        }
        if let Some(service) = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<ServiceError>())
        {
            return Self {
                kind: error.kind(),
                ..Self::service(stage, service)
            };
        }
        if error
            .get_ref()
            .is_some_and(|error| error.is::<RouteOwnershipUnconfirmed>())
        {
            return Self {
                stage,
                origin: stage,
                cause: "network_route_ownership_unconfirmed",
                native_status: None,
                kind: error.kind(),
            };
        }
        #[cfg(target_os = "macos")]
        if error.get_ref().is_some_and(|error| {
            error.is::<crate::backend::macos_killswitch::UnconfirmedPfStates>()
        }) {
            return Self {
                stage,
                origin: Stage::FirewallState,
                cause: "macos_pf_states_unconfirmed",
                native_status: None,
                kind: error.kind(),
            };
        }
        #[cfg(target_os = "linux")]
        if let Some(policy) = error.get_ref().and_then(|error| {
            error.downcast_ref::<crate::backend::linux_killswitch::LegacyPolicy>()
        }) {
            use crate::backend::linux_killswitch::LegacyPolicy;
            return Self {
                stage,
                origin: Stage::FirewallRules,
                cause: match policy {
                    LegacyPolicy::InterfaceIndex => "linux_legacy_oif_policy",
                    LegacyPolicy::Lan => "linux_legacy_lan_policy",
                },
                native_status: None,
                kind: error.kind(),
            };
        }
        #[cfg(any(target_os = "linux", test))]
        if error
            .get_ref()
            .is_some_and(|error| error.is::<crate::backend::linux_killswitch::OwnershipConflict>())
        {
            return Self {
                stage,
                origin: Stage::FirewallOwnership,
                cause: "linux_nft_owner_conflict",
                native_status: None,
                kind: error.kind(),
            };
        }
        if let Some(command) = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<FirewallCommandFailure>())
        {
            let (cause, native_status) = match command {
                #[cfg(target_os = "macos")]
                FirewallCommandFailure::PfExit(status) => match status.signal() {
                    Some(signal) => ("macos_pf_command_signaled", Some(signal)),
                    None => ("macos_pf_command_failed", status.code()),
                },
                #[cfg(target_os = "linux")]
                FirewallCommandFailure::NftExit(status) => match status.signal() {
                    Some(signal) => ("linux_nft_command_signaled", Some(signal)),
                    None => ("linux_nft_command_failed", status.code()),
                },
                #[cfg(target_os = "linux")]
                FirewallCommandFailure::NftUnavailable => ("linux_nft_unavailable", None),
            };
            return Self {
                stage,
                origin: stage,
                cause,
                native_status,
                kind: error.kind(),
            };
        }
        let cause = match error.kind() {
            io::ErrorKind::PermissionDenied => "permission_denied",
            io::ErrorKind::NotFound => "not_found",
            io::ErrorKind::InvalidData => "invalid_data",
            io::ErrorKind::InvalidInput => "invalid_input",
            io::ErrorKind::TimedOut => "timed_out",
            io::ErrorKind::WouldBlock => "would_block",
            io::ErrorKind::AlreadyExists => "already_exists",
            io::ErrorKind::Unsupported => "unsupported",
            io::ErrorKind::BrokenPipe => "broken_pipe",
            io::ErrorKind::Interrupted => "interrupted",
            io::ErrorKind::WriteZero => "write_zero",
            _ => "io_failure",
        };
        Self {
            stage,
            origin: stage,
            cause,
            native_status: error.raw_os_error(),
            kind: error.kind(),
        }
    }
    pub(crate) fn service(stage: Stage, error: &ServiceError) -> Self {
        use io::ErrorKind::*;
        // Exact allowlist only: never parse status or metadata from error text.
        let (cause, kind) = match error {
            ServiceError::InvalidRequest => ("invalid_request", InvalidInput),
            ServiceError::InvalidConfiguration => ("invalid_configuration", InvalidInput),
            ServiceError::UnauthorizedClient => ("unauthorized", PermissionDenied),
            ServiceError::UnsupportedProtocol => ("unsupported", Unsupported),
            ServiceError::Backend(code) => match code.as_str() {
                "wireguard_go_start_timeout" | "amneziawg_go_start_timeout" => {
                    ("native_timeout", TimedOut)
                }
                "wireguard_go_start_failed" | "amneziawg_go_start_failed" => {
                    ("native_launch_failed", Other)
                }
                "udp_rebind_unsupported" | "unsupported_operation" => ("unsupported", Unsupported),
                "untrusted_wireguard_go"
                | "untrusted_amneziawg_go"
                | "untrusted_runtime_directory" => ("native_untrusted", PermissionDenied),
                "member_start_fenced" | "member_session_fenced" | "member_recovery_required" => {
                    ("fenced", Other)
                }
                "member_interface_changed"
                | "member_interface_conflict"
                | "member_backend_scope_mismatch" => ("identity_conflict", Other),
                "member_start_incomplete" | "member_stop_pending" | "member_rebind_incomplete" => {
                    ("native_incomplete", Other)
                }
                "physical_route_changed" => ("route_conflict", Other),
                "endpoint_route_lost" => ("endpoint_route_lost", Other),
                "endpoint_route_unavailable" => ("endpoint_route_unavailable", Other),
                "member_not_running" => ("not_running", Other),
                "desktop_killswitch_unavailable" => ("desktop_killswitch_unavailable", Unsupported),
                "desktop_killswitch_unconfirmed" => ("desktop_killswitch_unconfirmed", Other),
                "member_endpoint_unconfirmed" => ("member_endpoint_unconfirmed", Other),
                nelomai_client_tunnel::LEGACY_LINUX_OIF_POLICY => {
                    ("linux_legacy_oif_policy", Other)
                }
                nelomai_client_tunnel::LEGACY_LINUX_LAN_POLICY => {
                    ("linux_legacy_lan_policy", Other)
                }
                _ => ("backend_failure", Other),
            },
            _ => ("service_failure", Other),
        };
        Self {
            stage,
            origin: stage,
            cause,
            native_status: None,
            kind,
        }
    }
    pub(crate) fn into_io(self, stage: Stage) -> io::Error {
        io::Error::new(self.kind, self.at_stage(stage))
    }

    fn at_stage(mut self, stage: Stage) -> Self {
        // Preserve the specific guard failure through the enclosing pair Prepare/Start.
        if !self.is_kill_switch_start() {
            self.stage = stage;
        }
        self
    }

    fn kill_switch_start(origin: Stage, error: &io::Error) -> Self {
        Self::from_io(origin, error).at_stage(Stage::KillSwitchStart)
    }

    pub(crate) fn is_kill_switch_start(&self) -> bool {
        self.stage == Stage::KillSwitchStart
    }

    pub(crate) fn log_line(&self) -> String {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        format!("nelomai_pair_failure: {self}; timestamp_unix={timestamp}")
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn log_to_system(&self) {
        Self::emit_line(&self.log_line());
    }

    pub(crate) fn emit_line(line: &str) {
        #[cfg(target_os = "macos")]
        if let Ok(message) = std::ffi::CString::new(line) {
            unsafe {
                libc::syslog(libc::LOG_ERR, c"%s".as_ptr(), message.as_ptr());
            }
        }
        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            let _ = writeln!(io::stderr().lock(), "{line}");
        }
    }
}

/// Keep the original result, including errors inspected by callers, separate
/// from the bounded diagnostic emitted for the operation.
pub(crate) struct KillSwitchTrace {
    action: Stage,
    failure: Option<PairFailure>,
}

pub(crate) struct KillSwitchStatusFailure {
    failure: PairFailure,
    recorded_at: Instant,
}

const KILL_SWITCH_STATUS_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// A pair may fail over and clean up before returning a generic error. Keep
/// the guard failure available to its actor across that cleanup.
#[derive(Clone, Default)]
pub(crate) struct PairKillSwitchRefresh(Arc<Mutex<PairKillSwitchRefreshState>>);

#[derive(Default)]
struct PairKillSwitchRefreshState {
    pending: Vec<PairFailure>,
    last: Option<KillSwitchStatusFailure>,
}

impl PairKillSwitchRefresh {
    pub(crate) fn record(&self, error: &io::Error) {
        let failure =
            PairFailure::from_io(Stage::Firewall, error).at_stage(Stage::KillSwitchRefresh);
        self.push(failure);
    }

    pub(crate) fn record_start(&self, error: &io::Error) {
        self.push(PairFailure::kill_switch_start(Stage::Firewall, error));
    }

    fn push(&self, failure: PairFailure) {
        let now = Instant::now();
        if let Ok(mut state) = self.0.lock() {
            if same_recent_failure(state.last.as_ref(), Some(&failure), now) {
                return;
            }
            state.pending.push(failure.clone());
            state.last = Some(KillSwitchStatusFailure {
                failure,
                recorded_at: now,
            });
        }
    }

    pub(crate) fn take(&self) -> Vec<String> {
        self.0.lock().map_or_else(
            |_| Vec::new(),
            |mut state| {
                std::mem::take(&mut state.pending)
                    .into_iter()
                    .map(|failure| failure.log_line())
                    .collect()
            },
        )
    }
}

fn same_recent_failure(
    previous: Option<&KillSwitchStatusFailure>,
    failure: Option<&PairFailure>,
    now: Instant,
) -> bool {
    previous.is_some_and(|last| {
        failure == Some(&last.failure)
            && now.duration_since(last.recorded_at) < KILL_SWITCH_STATUS_LOG_INTERVAL
    })
}

impl KillSwitchTrace {
    pub(crate) fn new(action: KillSwitchAction) -> Self {
        let stage = match action {
            KillSwitchAction::Arm => Stage::KillSwitchArm,
            KillSwitchAction::Status => Stage::KillSwitchStatus,
            KillSwitchAction::Release => Stage::KillSwitchRelease,
        };
        Self {
            action: stage,
            failure: None,
        }
    }

    pub(crate) fn start() -> Self {
        Self {
            action: Stage::KillSwitchStart,
            failure: None,
        }
    }

    pub(crate) fn start_failure(self) -> Option<PairFailure> {
        self.failure.map(|failure| failure.at_stage(self.action))
    }

    pub(crate) fn io<T>(&mut self, origin: Stage, result: io::Result<T>) -> io::Result<T> {
        result.inspect_err(|error| {
            self.failure = Some(PairFailure::from_io(origin, error));
        })
    }

    pub(crate) fn service<T>(
        &mut self,
        origin: Stage,
        result: Result<T, ServiceError>,
    ) -> Result<T, ServiceError> {
        result.inspect_err(|error| {
            self.failure = Some(PairFailure::service(origin, error));
        })
    }

    pub(crate) fn failure_to_report<T>(
        self,
        result: &Result<T, ServiceError>,
        last_status_failure: &mut Option<KillSwitchStatusFailure>,
    ) -> Option<PairFailure> {
        self.failure_to_report_at(result, last_status_failure, Instant::now())
    }

    fn failure_to_report_at<T>(
        self,
        result: &Result<T, ServiceError>,
        last_status_failure: &mut Option<KillSwitchStatusFailure>,
        now: Instant,
    ) -> Option<PairFailure> {
        let failure = result.as_ref().err().map(|error| {
            let mut failure = self
                .failure
                .unwrap_or_else(|| PairFailure::service(Stage::Policy, error));
            failure.stage = self.action;
            failure
        });
        if self.action == Stage::KillSwitchStatus {
            if same_recent_failure(last_status_failure.as_ref(), failure.as_ref(), now) {
                return None;
            }
            *last_status_failure = failure.clone().map(|failure| KillSwitchStatusFailure {
                failure,
                recorded_at: now,
            });
        } else if result.is_ok() {
            *last_status_failure = None;
        }
        failure
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn report<T>(
        self,
        result: &Result<T, ServiceError>,
        last_status_failure: &mut Option<KillSwitchStatusFailure>,
    ) {
        if let Some(failure) = self.failure_to_report(result, last_status_failure) {
            failure.log_to_system();
        }
    }
}

pub(crate) fn context(stage: Stage, error: io::Error) -> io::Error {
    PairFailure::io(stage, error).into_io(stage)
}

/// Bridges existing ServiceError APIs without changing their public contract.
/// The driver clears both slots BEFORE each operation (including guards), then
/// consumes only the failure belonging to the returned error. No global state.
#[derive(Default)]
pub(crate) struct FailureSlot(RefCell<Option<PairFailure>>);
impl FailureSlot {
    pub(crate) fn clear(&self) {
        self.0.borrow_mut().take();
    }
    pub(crate) fn take(&self) -> Option<PairFailure> {
        self.0.borrow_mut().take()
    }
    pub(crate) fn service(&self, stage: Stage, error: ServiceError) -> ServiceError {
        self.0
            .borrow_mut()
            .get_or_insert_with(|| PairFailure::service(stage, &error));
        error
    }
    pub(crate) fn network(&self, stage: Stage, error: io::Error) -> ServiceError {
        self.io(stage, error);
        ServiceError::Backend("member_network_failed".into())
    }
    pub(crate) fn kill_switch_start(&self, origin: Stage, error: &io::Error) {
        self.0
            .borrow_mut()
            .get_or_insert_with(|| PairFailure::kill_switch_start(origin, error));
    }

    pub(crate) fn io(&self, stage: Stage, error: io::Error) {
        self.0
            .borrow_mut()
            .get_or_insert_with(|| PairFailure::io(stage, error));
    }
}

pub(crate) struct DiagnosticNetwork<N>(pub N);
fn resource_stage(key: &ResourceKey, write: bool) -> Stage {
    match (key, write) {
        (ResourceKey::Dns(_) | ResourceKey::LinkDns(_) | ResourceKey::LinkDnsRoute(_), false) => {
            Stage::DnsRead
        }
        (ResourceKey::Dns(_) | ResourceKey::LinkDns(_) | ResourceKey::LinkDnsRoute(_), true) => {
            Stage::DnsApply
        }
        (_, false) => Stage::RouteRead,
        (_, true) => Stage::RouteApply,
    }
}
impl<N: NetworkSystem> NetworkSystem for DiagnosticNetwork<N> {
    fn set_route_io_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.0.set_route_io_deadline(deadline);
    }

    fn journal_each_write(&self) -> bool {
        true
    }

    fn observe_routes_on_close(&self) -> bool {
        self.0.observe_routes_on_close()
    }

    fn check_main_routes(
        &mut self,
        present: &[&RouteValue],
        target: &[&RouteValue],
        observe_lost: &mut dyn FnMut(&RouteValue),
    ) -> io::Result<()> {
        self.0
            .check_main_routes(present, target, observe_lost)
            .map_err(|error| context(Stage::Network, error))
    }

    fn member_started(&mut self, slot: Slot, interface: u32) -> io::Result<()> {
        self.0
            .member_started(slot, interface)
            .map_err(|e| context(Stage::Binding, e))
    }
    fn member_stopped(&mut self, slot: Slot, interface: u32) -> io::Result<()> {
        self.0
            .member_stopped(slot, interface)
            .map_err(|e| context(Stage::Binding, e))
    }
    fn session_closed(&mut self) -> io::Result<()> {
        self.0
            .session_closed()
            .map_err(|e| context(Stage::Binding, e))
    }
    fn dns_resources(
        &self,
        interface: u32,
        servers: &[IpAddr],
        services: &[String],
    ) -> io::Result<Vec<NetworkValue>> {
        self.0
            .dns_resources(interface, servers, services)
            .map_err(|e| context(Stage::DnsPlan, e))
    }
    fn route_resources(&self, route: RouteValue) -> io::Result<Vec<NetworkValue>> {
        self.0
            .route_resources(route)
            .map_err(|e| context(Stage::RoutePlan, e))
    }
    fn verify_physical_endpoint(
        &mut self,
        endpoint: IpAddr,
        retained: &[RouteValue],
    ) -> io::Result<()> {
        self.0
            .verify_physical_endpoint(endpoint, retained)
            .map_err(|e| context(Stage::RouteRead, e))
    }
    fn verify_retained_route(&mut self, route: &RouteValue) -> io::Result<bool> {
        self.0
            .verify_retained_route(route)
            .map_err(|e| context(Stage::RouteRead, e))
    }
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        self.0
            .read(key)
            .map_err(|e| context(resource_stage(key, false), e))
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        let mut values = Vec::with_capacity(keys.len());
        // Keep the same origin as an individual read if a mixed route/DNS
        // preflight fails, while forwarding native batching for each group.
        for group in keys.chunk_by(|a, b| resource_stage(a, false) == resource_stage(b, false)) {
            let stage = resource_stage(&group[0], false);
            let current = self.0.read_many(group).map_err(|e| context(stage, e))?;
            if current.len() != group.len() {
                return Err(context(stage, io::ErrorKind::InvalidData.into()));
            }
            values.extend(current);
        }
        Ok(values)
    }
    fn read_many_observed(
        &mut self,
        keys: &[ResourceKey],
        observe: &mut dyn FnMut(&ResourceKey, Option<NetworkValue>),
    ) -> io::Result<()> {
        for group in keys.chunk_by(|a, b| resource_stage(a, false) == resource_stage(b, false)) {
            self.0
                .read_many_observed(group, observe)
                .map_err(|error| context(resource_stage(&group[0], false), error))?;
        }
        Ok(())
    }
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        self.0
            .compare_exchange(key, before, after)
            .map_err(|e| context(resource_stage(key, true), e))
    }
    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        self.0
            .compare_exchange_prepared(key, before, after, prepare)
            .map_err(|e| {
                e.map_io_error(|error| {
                    if error
                        .get_ref()
                        .is_some_and(|source| source.is::<NetworkPreconditionChanged>())
                    {
                        error
                    } else {
                        context(resource_stage(key, true), error)
                    }
                })
            })
    }
}
impl<N: PhysicalPolicyProvider> PhysicalPolicyProvider for DiagnosticNetwork<N> {
    fn resolve_policy(
        &mut self,
        options: &DesktopTunnelOptions,
        endpoints: &[IpAddr],
        owned: &[RouteValue],
    ) -> io::Result<NetworkPolicy> {
        self.0
            .resolve_policy(options, endpoints, owned)
            .map_err(|e| context(Stage::Policy, e))
    }
}
pub(crate) struct DiagnosticJournal<S>(pub S);
impl<S: NetworkJournalStore> NetworkJournalStore for DiagnosticJournal<S> {
    fn save(&mut self, value: &NetworkJournal) -> io::Result<()> {
        self.0
            .save(value)
            .map_err(|e| context(Stage::NetworkJournal, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BatchNetwork {
        batches: Vec<Vec<ResourceKey>>,
        fail_dns: bool,
    }
    impl NetworkSystem for BatchNetwork {
        fn read(&mut self, _: &ResourceKey) -> io::Result<Option<NetworkValue>> {
            Err(io::Error::other("individual_read_forbidden"))
        }
        fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
            self.batches.push(keys.to_vec());
            if self.fail_dns
                && keys
                    .iter()
                    .any(|key| matches!(key, ResourceKey::LinkDns(_)))
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(vec![None; keys.len()])
        }
        fn compare_exchange(
            &mut self,
            _: &ResourceKey,
            _: Option<&NetworkValue>,
            _: Option<&NetworkValue>,
        ) -> io::Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn grouped_diagnostics_forward_native_batches_and_keep_dns_error_origin() {
        let a = ResourceKey::Route("9.9.9.9/32".parse().unwrap(), RouteScope::Global);
        let b = ResourceKey::Route("8.8.8.8/32".parse().unwrap(), RouteScope::Global);
        let dns = ResourceKey::LinkDns(10);
        let mut network = DiagnosticNetwork(BatchNetwork {
            batches: Vec::new(),
            fail_dns: false,
        });
        assert_eq!(
            network
                .read_many(&[a.clone(), b.clone(), dns.clone()])
                .unwrap(),
            vec![None; 3]
        );
        assert_eq!(
            network.0.batches,
            vec![vec![a.clone(), b.clone()], vec![dns.clone()]]
        );
        network.0.fail_dns = true;
        let failure = PairFailure::io(Stage::Start, network.read_many(&[a, b, dns]).unwrap_err());
        assert_eq!(failure.origin, Stage::DnsRead);
        assert_eq!(failure.kind, io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn retained_start_records_the_actual_endpoint_route_result() {
        for code in ["endpoint_route_lost", "endpoint_route_unavailable"] {
            let mut trace = KillSwitchTrace::start();
            let error = trace
                .service::<()>(Stage::RouteRead, Err(ServiceError::Backend(code.into())))
                .unwrap_err();
            assert_eq!(error.code(), code);
            let failure = trace.start_failure().unwrap();
            assert_eq!(failure.stage, Stage::KillSwitchStart);
            assert_eq!(failure.origin, Stage::RouteRead);
            assert_eq!(failure.cause, code);
        }
    }

    #[test]
    fn retained_start_preserves_native_command_failure_through_pair_context() {
        let status = ExitStatus::from_raw(23 << 8);
        #[cfg(target_os = "macos")]
        let (command, cause) = (
            FirewallCommandFailure::PfExit(status),
            "macos_pf_command_failed",
        );
        #[cfg(target_os = "linux")]
        let (command, cause) = (
            FirewallCommandFailure::NftExit(status),
            "linux_nft_command_failed",
        );
        let failure = context(Stage::FirewallRules, io::Error::other(command));
        let slot = FailureSlot::default();
        slot.kill_switch_start(Stage::Firewall, &failure);
        let failure = slot.take().unwrap().into_io(Stage::Start);
        let failure = context(Stage::Prepare, failure);
        let failure = PairFailure::io(Stage::Start, failure);
        assert!(failure.is_kill_switch_start());
        let line = failure.log_line();
        let (fact, time) = line.rsplit_once("; timestamp_unix=").unwrap();
        assert_eq!(
            fact,
            format!("nelomai_pair_failure: stage=kill_switch_start; origin=firewall_rules; cause={cause}; native_status=Some(23)")
        );
        assert!(time.parse::<u64>().unwrap() > 0);
    }

    #[test]
    fn nested_context_preserves_numeric_status_kind_and_first_origin() {
        let error = context(Stage::RouteApply, io::Error::from_raw_os_error(13));
        let error = context(Stage::Network, error);
        let failure = PairFailure::io(Stage::Start, error);
        let report = serde_json::to_value(&failure).unwrap();
        assert_eq!(report["stage"], "start");
        assert_eq!(report["origin"], "route_apply");
        assert_eq!(report["cause"], "permission_denied");
        assert_eq!(report["native_status"], 13);
        assert_eq!(
            failure.into_io(Stage::Start).kind(),
            io::ErrorKind::PermissionDenied
        );
        let error = context(Stage::Policy, io::ErrorKind::Unsupported.into());
        assert_eq!(
            context(Stage::Start, error).kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn arm_diagnostics_distinguish_pf_states_from_other_unsupported_errors() {
        let error = io::Error::new(
            io::ErrorKind::Unsupported,
            crate::backend::macos_killswitch::UnconfirmedPfStates,
        );
        let failure = PairFailure::io(Stage::KillSwitchArm, context(Stage::Firewall, error));
        assert_eq!(failure.stage, Stage::KillSwitchArm);
        assert_eq!(failure.origin, Stage::FirewallState);
        assert_eq!(failure.cause, "macos_pf_states_unconfirmed");
        assert_eq!(failure.kind, io::ErrorKind::Unsupported);

        let error = io::Error::new(io::ErrorKind::Unsupported, "macos_pf_states_unconfirmed");
        let failure = PairFailure::io(Stage::KillSwitchArm, context(Stage::Firewall, error));
        assert_eq!(failure.cause, "unsupported");
    }

    #[test]
    fn killswitch_status_reports_changes_without_replacing_native_errors() {
        let service_error = || {
            Err::<(), _>(ServiceError::Backend(
                "desktop_killswitch_unconfirmed".into(),
            ))
        };
        let status_failure = |last: &mut Option<KillSwitchStatusFailure>, now| {
            let mut trace = KillSwitchTrace::new(KillSwitchAction::Status);
            let original = trace
                .io::<()>(Stage::Firewall, Err(io::Error::from_raw_os_error(13)))
                .unwrap_err();
            assert_eq!(original.raw_os_error(), Some(13));
            trace.failure_to_report_at(&service_error(), last, now)
        };
        let mut last = None;
        let now = Instant::now();
        let diagnostic = status_failure(&mut last, now).unwrap();
        let line = diagnostic.log_line();
        let (diagnostic, timestamp) = line.rsplit_once("; timestamp_unix=").unwrap();
        assert_eq!(
            diagnostic,
            "nelomai_pair_failure: stage=kill_switch_status; origin=firewall; cause=permission_denied; native_status=Some(13)"
        );
        assert!(timestamp.parse::<u64>().unwrap() > 0);
        assert!(status_failure(&mut last, now + Duration::from_secs(29)).is_none());
        assert!(status_failure(&mut last, now + Duration::from_secs(30)).is_some());
        assert!(status_failure(&mut last, now + Duration::from_secs(31)).is_none());
        assert!(KillSwitchTrace::new(KillSwitchAction::Status)
            .failure_to_report(&Ok(()), &mut last)
            .is_none());
        assert!(status_failure(&mut last, now + Duration::from_secs(31)).is_some());
        assert!(KillSwitchTrace::new(KillSwitchAction::Release)
            .failure_to_report(&service_error(), &mut last)
            .is_some());
    }

    #[test]
    fn unknown_text_cannot_spoof_allowlisted_causes_or_status() {
        let secret = "wireguard_go_start_timeout; origin=dns_apply; native_status=42; PrivateKey=secret 192.0.2.1 /private/path";
        let failure =
            PairFailure::service(Stage::NativeStart, &ServiceError::Backend(secret.into()));
        let report = serde_json::to_value(&failure).unwrap();
        assert_eq!(report["origin"], "native_start");
        assert_eq!(report["cause"], "backend_failure");
        assert!(report["native_status"].is_null());
        let failure = PairFailure::io(Stage::DnsApply, io::Error::other(secret));
        let report = serde_json::to_value(failure).unwrap();
        assert_eq!(report["cause"], "io_failure");
        assert!(report["native_status"].is_null());
        for text in ["PrivateKey", "secret", "192.0.2", "/private", "42"] {
            assert!(!report.to_string().contains(text));
        }
        assert!(report.to_string().len() < 256);
    }
}
