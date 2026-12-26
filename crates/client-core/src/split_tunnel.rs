#[cfg(target_os = "macos")]
use crate::MacosStartWake;
use crate::{
    ClientCore, CoreApi, CoreApiError, CoreError, CoreLogger, Phase, SplitTunnelWarningKind,
    StalledDataPlaneRecoveryOutcome, StalledDataPlaneRestartOutcome, StartCancellationEpoch,
};
use futures::{stream, StreamExt};
use nelomai_client_api::{AccessSnapshot, RuntimeAuthState};
use nelomai_client_storage::{
    RuntimeStateStore, StoredSplitTunnelDomainResolution, StoredSplitTunnelState,
};
use nelomai_client_tunnel::{
    DesktopTunnelOptions, OwnedRedundantPolicyOutcome, OwnedRedundantPolicyRequest,
    QuickConnection, QuickReconnect, TunnelCapabilities, TunnelConfiguration, TunnelOptions,
    TunnelPlatform, TunnelStartRequest, TunnelStatus, TunnelTransport,
};
#[cfg(not(target_os = "android"))]
use nelomai_client_tunnel::{KillSwitchState, TunnelError};
#[cfg(target_os = "macos")]
use nelomai_client_tunnel::{WakeDispatchGuard, WAKE_DISPATCH_DEFERRED};
use nelomai_contracts::{
    Connection, Layer, RouteMode, SplitTunnelAddressRuleKind, SplitTunnelAddressRuleScope,
    SplitTunnelAddressRuleUpdate, SplitTunnelApplyResult, SplitTunnelApplyStatus, SplitTunnelMode,
    SplitTunnelPolicy, SplitTunnelRevision, SplitTunnelSelectedPackage, SplitTunnelSettingsUpdate,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    net::IpAddr,
    time::Duration,
};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

const LEGACY_FORMAT_VERSION: u16 = 1;
const ADDRESS_RULE_FORMAT_VERSION: u16 = 2;
const MAX_MANDATORY_PACKAGES: usize = 512;
const MAX_SUGGESTIONS: usize = 128;
const MAX_SELECTED_PACKAGES: usize = 512;
const MAX_IPV4_CIDRS: usize = 16_384;
const MAX_ADDRESS_RULES: usize = 512;
const MAX_IPV4_ADDRESSES_PER_DOMAIN: usize = 64;
const DNS_CONCURRENCY: usize = 8;
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_BATCH_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_ADDRESS_RULE_INPUT_LENGTH: usize = 2_048;
#[cfg(not(target_os = "android"))]
const DOMAIN_REFRESH_SECONDS: i64 = 60;
const REVISION_POLL_SECONDS: i64 = 5 * 60;
const FULL_SYNC_SECONDS: i64 = 24 * 60 * 60;
const FAILED_POLICY_RETRY_SECONDS: i64 = 60 * 60;
const PHYSICAL_NETWORK_RETRY_SECONDS: i64 = 5 * 60;
const UNKNOWN_PHYSICAL_NETWORK: &str = "restore_requires_network_revalidation";
const DEFAULT_ROUTES_RESTORED: &str = "split_tunnel_default_routes_restored";

#[cfg(not(target_os = "android"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DesktopDomainRefresh {
    scope: nelomai_client_tunnel::redundancy::SessionScope,
    role: u64,
    network: u64,
    membership: u64,
    policy: String,
    revision: SplitTunnelRevision,
    next_attempt: i64,
}

#[cfg(not(target_os = "android"))]
pub(super) enum RetainedRefresh<'a> {
    Tick(
        &'a nelomai_client_tunnel::redundancy::protocol::Snapshot,
        StartCancellationEpoch,
    ),
    Cached(StartCancellationEpoch),
    Apply(DomainResolutionMode, StartCancellationEpoch),
}

#[derive(Clone, Default)]
pub(crate) struct RunningSplitTunnelOptions {
    pub(crate) options: TunnelOptions,
    // A usable restart recipe is distinct from proof of native application.
    // Default has neither; even a genuine empty plan must have an owner.
    available_to: Option<(String, crate::StartCancellationEpoch)>,
    native_confirmed: bool,
    // The Windows Start/Refresh receipt, or the snapshot preceding an unconfirmed
    // Refresh. Its scope survives promotion and replacement of the original A.
    pub(super) windows_refresh_base:
        Option<Box<nelomai_client_tunnel::redundancy::protocol::Snapshot>>,
    // Bootstrap can observe members before an overlapping Commit replaces one.
    // Revalidate every projection that kept this receipt against the protected pair.
    windows_bootstrap_leases: Vec<String>,
    equivalent_policy_hash: Option<String>,
}

pub(super) enum RestoredSplitOwner {
    Unknown,
    Singleton,
    #[cfg(not(target_os = "android"))]
    Pair {
        lease_id: String,
        standby_lease_id: Option<String>,
        scope: nelomai_client_tunnel::redundancy::SessionScope,
    },
    Foreign,
}

impl RestoredSplitOwner {
    pub(super) fn from_runtime(
        stored: &nelomai_client_storage::RuntimeStateV1,
        connection: &Connection,
    ) -> Self {
        let Some(pair) = stored.desktop_redundancy.as_ref() else {
            return Self::Singleton;
        };
        #[cfg(not(target_os = "android"))]
        {
            // Bootstrap can project either current member. A candidate is
            // not a current member until its committed map has been saved.
            let member = pair.connection.lease_id == connection.lease_id
                || pair
                    .session
                    .standby
                    .as_ref()
                    .is_some_and(|standby| standby.connection.lease_id == connection.lease_id);
            if pair.stop.is_none()
                && member
                && connection
                    .session_id
                    .as_ref()
                    .is_none_or(|id| id == &pair.session.session_id)
            {
                if let Ok(scope) = crate::desktop_redundancy::scope(pair, stored.slot) {
                    return Self::Pair {
                        lease_id: pair.connection.lease_id.clone(),
                        standby_lease_id: pair
                            .session
                            .standby
                            .as_ref()
                            .map(|member| member.connection.lease_id.clone()),
                        scope,
                    };
                }
            }
        }
        #[cfg(target_os = "android")]
        let _ = (pair, connection);
        Self::Foreign
    }
}

pub(crate) struct StalledLocalRestart {
    connection: Connection,
    epoch: StartCancellationEpoch,
    configuration: TunnelConfiguration,
    options: TunnelOptions,
    step: StalledLocalRestartStep,
    #[cfg(target_os = "macos")]
    route: Option<DeferredRouteApply>,
}

#[cfg(target_os = "macos")]
struct DeferredRouteApply {
    fallback: Option<TunnelOptions>,
    policy: Option<DeferredPolicyReport>,
    resumed_at_unix: i64,
    // Only a fingerprint sampled in the same wake as the dispatched Start
    // can attest to the physical routes installed by that Start.
    fingerprint: Option<String>,
}

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct DeferredPolicyReport {
    requested_hash: String,
    applied_options_hash: Option<String>,
    previous_had_policy: bool,
    rollback: bool,
    proposed_domains: Vec<StoredSplitTunnelDomainResolution>,
    rollback_domains: Vec<StoredSplitTunnelDomainResolution>,
}

#[cfg(target_os = "macos")]
impl DeferredRouteApply {
    fn record(
        self,
        state: &mut StoredSplitTunnelState,
        options: Option<&TunnelOptions>,
    ) -> Result<Option<&'static str>, CoreError> {
        retire_route_facts(state);
        state.applied_physical_network_fingerprint = options.and(self.fingerprint);
        let installed = options.and_then(|options| options.policy_hash.as_deref());
        if let Some(policy) = state
            .cached_policy
            .iter()
            .chain(state.previous_working_policy.iter())
            .find(|policy| {
                Some(policy.policy_hash.as_str()) == installed
                    && !policy_is_superseded(state, policy)
            })
            .cloned()
        {
            record_working_policy(state, &policy);
        }
        let Some(report) = self.policy else {
            return Ok(None);
        };
        let Some(policy) = state
            .cached_policy
            .as_ref()
            .filter(|policy| {
                policy.policy_hash == report.requested_hash && !policy_is_superseded(state, policy)
            })
            .cloned()
        else {
            return Ok(None);
        };
        let mut result = applied_policy_result(&policy, self.resumed_at_unix)?;
        let error = if !report.rollback
            && options.is_some()
            && installed == report.applied_options_hash.as_deref()
        {
            state.domain_resolutions = report.proposed_domains;
            record_working_policy(state, &policy);
            clear_policy_failure(state);
            None
        } else {
            let (status, code) = if options.is_none() {
                (
                    SplitTunnelApplyStatus::Failed,
                    "split_tunnel_rollback_failed",
                )
            } else if report.previous_had_policy && installed.is_none() {
                state.previous_working_policy = None;
                state.domain_resolutions.clear();
                (SplitTunnelApplyStatus::Failed, DEFAULT_ROUTES_RESTORED)
            } else {
                state.domain_resolutions = report.rollback_domains;
                (
                    SplitTunnelApplyStatus::RolledBack,
                    "split_tunnel_apply_failed",
                )
            };
            mark_policy_failure(state, &policy, self.resumed_at_unix);
            result.status = status;
            result.error_code = Some(code.to_owned());
            Some(code)
        };
        state.pending_apply_results.push(result);
        Ok(error)
    }
}

#[derive(Clone, Copy)]
struct RouteRestart<'a> {
    connection: &'a Connection,
    epoch: StartCancellationEpoch,
    configuration: &'a str,
    guard: &'a tokio::sync::MutexGuard<'a, ()>,
    #[cfg(target_os = "macos")]
    policy: Option<&'a DeferredPolicyReport>,
    #[cfg(target_os = "macos")]
    now_unix: i64,
    #[cfg(target_os = "macos")]
    rollback: bool,
}

impl RouteRestart<'_> {
    fn for_rollback(self) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            rollback: true,
            ..self
        }
    }
}

struct PolicyApplyContext {
    now_unix: i64,
    domain_resolution: DomainResolutionMode,
    cancel_epoch: StartCancellationEpoch,
}

#[cfg(not(target_os = "android"))]
struct LiveSplitPolicy<'a> {
    connection: &'a Connection,
    apply: PolicyApplyContext,
    options: TunnelOptions,
    domain_resolutions: Vec<StoredSplitTunnelDomainResolution>,
}

enum RestartNetwork<'a> {
    Keep,
    Observed(Option<&'a str>),
}

enum StalledLocalRestartStep {
    Start { retry_allowed: bool },
    Verify,
    Failed(CoreError),
}

impl StalledLocalRestart {
    pub(crate) fn matches(
        &self,
        connection: Option<&Connection>,
        epoch: StartCancellationEpoch,
    ) -> bool {
        self.epoch == epoch
            && connection
                .is_some_and(|current| same_local_recovery_execution(current, &self.connection))
    }
}

impl RunningSplitTunnelOptions {
    pub(crate) fn confirmed(
        options: TunnelOptions,
        lease_id: &str,
        epoch: crate::StartCancellationEpoch,
    ) -> Self {
        Self {
            options,
            available_to: Some((lease_id.to_owned(), epoch)),
            native_confirmed: true,
            windows_refresh_base: None,
            windows_bootstrap_leases: Vec::new(),
            equivalent_policy_hash: None,
        }
    }

    fn restart_options(&self) -> TunnelOptions {
        let mut options = self.options.clone();
        if let Some(hash) = &self.equivalent_policy_hash {
            options.policy_hash = Some(hash.clone());
        }
        options
    }

    fn is_available_for(&self, lease_id: &str, epoch: crate::StartCancellationEpoch) -> bool {
        self.available_to
            .as_ref()
            .is_some_and(|(owner, applied_epoch)| owner == lease_id && *applied_epoch == epoch)
    }

    fn is_confirmed_for(&self, lease_id: &str, epoch: crate::StartCancellationEpoch) -> bool {
        self.native_confirmed && self.is_available_for(lease_id, epoch)
    }

    #[cfg(not(target_os = "android"))]
    fn has_pair_recipe_for(
        &self,
        lease_id: &str,
        standby_lease_id: Option<&str>,
        scope: &nelomai_client_tunnel::redundancy::SessionScope,
        epoch: crate::StartCancellationEpoch,
    ) -> bool {
        match &self.windows_refresh_base {
            // The pair keeps its routes when a new lease takes over slot A.
            Some(base) => {
                &base.session.scope == scope
                    && self.windows_bootstrap_leases.iter().all(|projected| {
                        projected == lease_id || Some(projected.as_str()) == standby_lease_id
                    })
                    && self
                        .available_to
                        .as_ref()
                        .is_some_and(|(_, applied)| *applied == epoch)
            }
            None => self.is_confirmed_for(lease_id, epoch),
        }
    }

    fn retain_live_recipe_for(
        &mut self,
        connection: &Connection,
        epoch: crate::StartCancellationEpoch,
        owner: &RestoredSplitOwner,
    ) -> bool {
        let retain = match owner {
            RestoredSplitOwner::Singleton => {
                self.windows_refresh_base.is_none()
                    && self.is_confirmed_for(&connection.lease_id, epoch)
            }
            #[cfg(not(target_os = "android"))]
            RestoredSplitOwner::Pair {
                lease_id,
                standby_lease_id,
                scope,
            } => self.has_pair_recipe_for(lease_id, standby_lease_id.as_deref(), scope, epoch),
            RestoredSplitOwner::Unknown if self.windows_refresh_base.is_none() => {
                connection.session_id.is_none()
                    && self.is_confirmed_for(&connection.lease_id, epoch)
            }
            RestoredSplitOwner::Unknown => self.windows_refresh_base.as_ref().is_some_and(|base| {
                self.available_to
                    .as_ref()
                    .is_some_and(|(_, applied)| *applied == epoch)
                    && connection
                        .session_id
                        .as_ref()
                        .is_none_or(|id| id == &base.session.scope.session_id)
                    && base.current_leases.iter().enumerate().any(|(i, lease)| {
                        base.session.committed[i] && lease.as_ref() == Some(&connection.lease_id)
                    })
            }),
            RestoredSplitOwner::Foreign => false,
        };
        if retain
            && self.windows_refresh_base.is_some()
            && !self.windows_bootstrap_leases.contains(&connection.lease_id)
        {
            // No pair can confirm three distinct member projections.
            if self.windows_bootstrap_leases.len() == 2 {
                return false;
            }
            self.windows_bootstrap_leases
                .push(connection.lease_id.clone());
        }
        retain
    }
}

// Local restarts keep the accepted connection context (including Android's
// DNS46 mode), but neither cache a quick action nor select another lease.
fn local_restart_connection(connection: &Connection) -> QuickConnection {
    QuickConnection {
        lease_id: connection.lease_id.clone(),
        layer: connection.layer,
        tic_connection_mode: connection.tic_connection_mode,
        route_mode: connection.route_mode,
        egress_mode: connection.egress_mode,
        allow_alternate: false,
    }
}

pub(super) fn same_local_recovery_execution(current: &Connection, expected: &Connection) -> bool {
    // Preserve the original exact-match behavior, including a locally running
    // offline/WARM execution. Do not turn Warm into an allowed transition.
    if current == expected {
        return true;
    }
    // Issued/Connected and probe URL are observations, not native ownership.
    // Retired lifecycle transitions and changed execution parameters still fence
    // the recovery, even if the cancellation epoch has not changed yet.
    matches!(
        current.status,
        nelomai_contracts::LeaseStatus::Issued | nelomai_contracts::LeaseStatus::Connected
    ) && matches!(
        expected.status,
        nelomai_contracts::LeaseStatus::Issued | nelomai_contracts::LeaseStatus::Connected
    ) && current.lease_id == expected.lease_id
        && current.session_id == expected.session_id
        && current.pool_id == expected.pool_id
        && current.layer == expected.layer
        && current.transport_protocol == expected.transport_protocol
        && current.tic_connection_mode == expected.tic_connection_mode
        && current.route_mode == expected.route_mode
        && current.egress_mode == expected.egress_mode
        && current.pinned == expected.pinned
        && current.stopped_at == expected.stopped_at
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalNetworkPollOutcome {
    Skipped,
    Busy,
    BaselineRecorded,
    ChangePending,
    RetryDeferred,
    Unchanged,
    Reconnected,
    ProbeFailed,
    ReconnectFailed,
}

#[derive(Debug, Default)]
pub(crate) struct PhysicalNetworkChangeDetector {
    applied: Option<String>,
    candidate: Option<String>,
    retry_after_unix: Option<i64>,
    probe_failed: bool,
    reconnect_after_probe_failure: bool,
    reconnect_failure_reported: bool,
}

impl PhysicalNetworkChangeDetector {
    fn observe(&mut self, fingerprint: String, now_unix: i64) -> PhysicalNetworkObservation {
        let reconnect_after_probe_failure = self.reconnect_after_probe_failure;
        self.probe_failed = false;
        self.reconnect_after_probe_failure = false;
        let Some(applied) = self.applied.as_deref() else {
            self.applied = Some(fingerprint);
            self.candidate = None;
            self.retry_after_unix = None;
            return PhysicalNetworkObservation::BaselineRecorded;
        };
        if self.candidate.as_deref() == Some(fingerprint.as_str()) {
            if self
                .retry_after_unix
                .is_some_and(|retry_after| now_unix < retry_after)
            {
                return PhysicalNetworkObservation::RetryDeferred;
            }
            self.retry_after_unix = None;
            return PhysicalNetworkObservation::ConfirmedChange(fingerprint);
        }
        if applied == fingerprint {
            if reconnect_after_probe_failure {
                self.candidate = Some(fingerprint.clone());
                self.retry_after_unix = None;
                self.reconnect_failure_reported = false;
                return PhysicalNetworkObservation::ConfirmedChange(fingerprint);
            }
            self.candidate = None;
            self.retry_after_unix = None;
            self.reconnect_failure_reported = false;
            return PhysicalNetworkObservation::Unchanged;
        }
        self.candidate = Some(fingerprint);
        self.retry_after_unix = None;
        self.reconnect_failure_reported = false;
        PhysicalNetworkObservation::ChangePending
    }

    fn defer_retry(&mut self, now_unix: i64) -> bool {
        self.retry_after_unix = Some(now_unix.saturating_add(PHYSICAL_NETWORK_RETRY_SECONDS));
        let should_report = !self.reconnect_failure_reported;
        self.reconnect_failure_reported = true;
        should_report
    }

    fn mark_applied(&mut self, fingerprint: String) {
        self.applied = Some(fingerprint);
        self.candidate = None;
        self.retry_after_unix = None;
        self.probe_failed = false;
        self.reconnect_after_probe_failure = false;
        self.reconnect_failure_reported = false;
    }

    fn require_revalidation(&mut self) {
        self.applied = Some(UNKNOWN_PHYSICAL_NETWORK.to_string());
        self.candidate = None;
        self.retry_after_unix = None;
        self.probe_failed = false;
        self.reconnect_after_probe_failure = false;
        self.reconnect_failure_reported = false;
    }

    fn mark_probe_failed(&mut self, reconnect_after_recovery: bool) -> bool {
        let first_failure = !self.probe_failed;
        self.probe_failed = true;
        self.reconnect_after_probe_failure |= reconnect_after_recovery;
        first_failure
    }

    pub(crate) fn reset(&mut self) {
        self.applied = None;
        self.candidate = None;
        self.retry_after_unix = None;
        self.probe_failed = false;
        self.reconnect_after_probe_failure = false;
        self.reconnect_failure_reported = false;
    }
}

fn probe_failure_requires_reconnect(error: &nelomai_client_tunnel::TunnelError) -> bool {
    matches!(
        error,
        nelomai_client_tunnel::TunnelError::Backend(code)
            if code == "physical_egress_unavailable"
    )
}

#[derive(Debug, PartialEq, Eq)]
enum PhysicalNetworkObservation {
    BaselineRecorded,
    ChangePending,
    RetryDeferred,
    Unchanged,
    ConfirmedChange(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitTunnelContext {
    pub global_enabled: bool,
    pub platform: TunnelPlatform,
    pub android_api_level: Option<u32>,
    pub layer: Layer,
    pub route_mode: RouteMode,
}

pub fn split_tunnel_active(context: SplitTunnelContext) -> bool {
    if !context.global_enabled {
        return false;
    }
    if context.platform == TunnelPlatform::Android
        && context.android_api_level.is_some_and(|level| level <= 32)
    {
        return false;
    }
    match (context.layer, context.route_mode) {
        (Layer::Tic, RouteMode::ViaTak | RouteMode::Standalone) => true,
        (Layer::Stray, _) => true,
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EffectiveSplitTunnelPolicy {
    pub active: bool,
    pub options: TunnelOptions,
    pub suggested_packages: Vec<SplitTunnelSelectedPackage>,
    pub unavailable_selected_packages: Vec<String>,
}

impl fmt::Debug for EffectiveSplitTunnelPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EffectiveSplitTunnelPolicy")
            .field("active", &self.active)
            .field("options", &self.options)
            .field("suggested_packages_count", &self.suggested_packages.len())
            .field(
                "unavailable_selected_packages_count",
                &self.unavailable_selected_packages.len(),
            )
            .finish()
    }
}

impl EffectiveSplitTunnelPolicy {
    pub fn build(
        policy: &SplitTunnelPolicy,
        installed_packages: &[SplitTunnelSelectedPackage],
        capabilities: TunnelCapabilities,
        layer: Layer,
        route_mode: RouteMode,
    ) -> Result<Self, SplitTunnelPolicyError> {
        Self::build_with_resolved_domains(
            policy,
            installed_packages,
            capabilities,
            layer,
            route_mode,
            &[],
        )
    }

    fn build_with_resolved_domains(
        policy: &SplitTunnelPolicy,
        installed_packages: &[SplitTunnelSelectedPackage],
        capabilities: TunnelCapabilities,
        layer: Layer,
        route_mode: RouteMode,
        resolved_domain_cidrs: &[String],
    ) -> Result<Self, SplitTunnelPolicyError> {
        validate_split_tunnel_policy(policy)?;
        let active = split_tunnel_active(SplitTunnelContext {
            global_enabled: policy.enabled,
            platform: capabilities.platform,
            android_api_level: capabilities.android_api_level,
            layer,
            route_mode,
        });
        if !active {
            return Ok(Self {
                active: false,
                options: TunnelOptions::default(),
                suggested_packages: Vec::new(),
                unavailable_selected_packages: Vec::new(),
            });
        }

        let installed_index = InstalledPackageIndex::new(installed_packages);
        let installed_by_id = installed_packages
            .iter()
            .map(|package| (package.package_id.as_str(), package))
            .collect::<HashMap<_, _>>();
        let canonical_mandatory =
            canonical_available_packages(&policy.mandatory_excluded_packages, &installed_index);
        let canonical_selected =
            canonical_available_packages(&policy.selected_packages, &installed_index);
        let mandatory = canonical_mandatory
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        let selected = canonical_selected
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();

        let unavailable_selected_packages = policy
            .selected_packages
            .iter()
            .filter(|package_id| installed_index.resolve(package_id).is_none())
            .cloned()
            .collect::<Vec<_>>();
        let suggested_packages = suggested_packages(
            installed_packages,
            &policy.suggested_name_fragments,
            &mandatory,
            &selected,
        );

        let (application_mode, package_ids) = if capabilities.application_split_tunnel {
            let package_ids = match policy.mode {
                SplitTunnelMode::ExcludeSelected => ordered_available_packages(
                    canonical_mandatory.iter().chain(canonical_selected.iter()),
                    &installed_by_id,
                    &HashSet::new(),
                ),
                SplitTunnelMode::IncludeSelected => ordered_available_packages(
                    canonical_selected.iter(),
                    &installed_by_id,
                    &mandatory,
                ),
            };
            if policy.mode == SplitTunnelMode::IncludeSelected && package_ids.is_empty() {
                return Err(SplitTunnelPolicyError::EmptyIncludeSelection);
            }
            (Some(policy.mode), package_ids)
        } else {
            (None, Vec::new())
        };

        let mut excluded_ipv4_cidrs = policy.excluded_ipv4_cidrs.clone();
        if capabilities.address_split_tunnel {
            excluded_ipv4_cidrs.extend(policy.address_rules.iter().filter_map(|rule| {
                (rule.kind == SplitTunnelAddressRuleKind::Ipv4)
                    .then(|| rule.value.parse::<std::net::Ipv4Addr>().ok())
                    .flatten()
                    .map(|address| format!("{address}/32"))
            }));
            excluded_ipv4_cidrs.extend(resolved_domain_cidrs.iter().cloned());
            excluded_ipv4_cidrs.sort();
            excluded_ipv4_cidrs.dedup();
        } else {
            excluded_ipv4_cidrs.clear();
        }
        if excluded_ipv4_cidrs.len() > MAX_IPV4_CIDRS {
            return Err(SplitTunnelPolicyError::CidrsLimit);
        }

        let options = TunnelOptions {
            dns46_dot: None,
            dns46_dot_expires_at_unix: 0,
            application_mode,
            package_ids,
            excluded_ipv4_cidrs,
            exclude_local_networks: capabilities.address_split_tunnel
                && (policy.exclude_local_networks
                    || matches!(
                        capabilities.platform,
                        TunnelPlatform::Windows | TunnelPlatform::Linux | TunnelPlatform::Macos
                    )),
            policy_hash: Some(policy.policy_hash.clone()),
            dns_servers: Vec::new(),
        };
        options
            .validate()
            .map_err(|error| SplitTunnelPolicyError::InvalidTunnelOptions {
                code: error.stable_code(),
            })?;

        if capabilities.address_split_tunnel
            && matches!(
                capabilities.platform,
                TunnelPlatform::Linux | TunnelPlatform::Macos
            )
        {
            nelomai_client_tunnel::Ipv4RoutePlan::from_options(
                &DesktopTunnelOptions::from_tunnel_options(&options),
            )
            .and_then(|plan| {
                plan.validate_unix_route_budget(capabilities.platform == TunnelPlatform::Macos)
            })
            .map_err(|error| SplitTunnelPolicyError::InvalidTunnelOptions {
                code: error.stable_code(),
            })?;
        }

        Ok(Self {
            active: true,
            options,
            suggested_packages,
            unavailable_selected_packages,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SplitTunnelPolicyError {
    #[error("unsupported split-tunnel policy format")]
    UnsupportedFormat,
    #[error("split-tunnel policy timestamp is invalid")]
    InvalidTimestamp,
    #[error("split-tunnel mandatory package limit exceeded")]
    MandatoryPackagesLimit,
    #[error("split-tunnel suggestion limit exceeded")]
    SuggestionsLimit,
    #[error("split-tunnel selected package limit exceeded")]
    SelectedPackagesLimit,
    #[error("split-tunnel CIDR limit exceeded")]
    CidrsLimit,
    #[error("include-only split-tunnel requires at least one available application")]
    EmptyIncludeSelection,
    #[error("split-tunnel options are invalid: {code}")]
    InvalidTunnelOptions { code: &'static str },
    #[error("split-tunnel address rule limit exceeded")]
    AddressRulesLimit,
    #[error("split-tunnel address rule is invalid")]
    InvalidAddressRule,
    #[error("split-tunnel address rules require policy format 2")]
    AddressRulesRequireFormatTwo,
    #[error("split-tunnel domain resolution is unavailable")]
    DomainResolutionUnavailable,
}

impl SplitTunnelPolicyError {
    pub fn stable_code(self) -> &'static str {
        match self {
            Self::UnsupportedFormat => "split_tunnel_unsupported_format",
            Self::InvalidTimestamp => "split_tunnel_invalid_timestamp",
            Self::MandatoryPackagesLimit => "split_tunnel_mandatory_packages_limit",
            Self::SuggestionsLimit => "split_tunnel_suggestions_limit",
            Self::SelectedPackagesLimit => "split_tunnel_selected_packages_limit",
            Self::CidrsLimit => "split_tunnel_cidrs_limit",
            Self::EmptyIncludeSelection => "split_tunnel_empty_include_selection",
            Self::InvalidTunnelOptions { code } => code,
            Self::AddressRulesLimit => "split_tunnel_address_rules_limit",
            Self::InvalidAddressRule => "split_tunnel_address_rule_invalid",
            Self::AddressRulesRequireFormatTwo => "split_tunnel_address_rules_unsupported_format",
            Self::DomainResolutionUnavailable => "split_tunnel_domain_resolution_unavailable",
        }
    }
}

pub fn validate_split_tunnel_policy(
    policy: &SplitTunnelPolicy,
) -> Result<(), SplitTunnelPolicyError> {
    if !matches!(
        policy.format_version,
        LEGACY_FORMAT_VERSION | ADDRESS_RULE_FORMAT_VERSION
    ) {
        return Err(SplitTunnelPolicyError::UnsupportedFormat);
    }
    if policy.format_version == LEGACY_FORMAT_VERSION && !policy.address_rules.is_empty() {
        return Err(SplitTunnelPolicyError::AddressRulesRequireFormatTwo);
    }
    if policy.address_revision < 0 || policy.address_rules.len() > MAX_ADDRESS_RULES {
        return Err(SplitTunnelPolicyError::AddressRulesLimit);
    }
    for rule in &policy.address_rules {
        let valid = rule.id > 0
            && match rule.kind {
                SplitTunnelAddressRuleKind::Ipv4 => {
                    rule.value.parse::<std::net::Ipv4Addr>().is_ok()
                }
                SplitTunnelAddressRuleKind::Domain => valid_normalized_domain(&rule.value),
            };
        if !valid {
            return Err(SplitTunnelPolicyError::InvalidAddressRule);
        }
    }
    policy
        .validate_timestamps()
        .map_err(|_| SplitTunnelPolicyError::InvalidTimestamp)?;
    if policy.mandatory_excluded_packages.len() > MAX_MANDATORY_PACKAGES {
        return Err(SplitTunnelPolicyError::MandatoryPackagesLimit);
    }
    if policy.suggested_name_fragments.len() > MAX_SUGGESTIONS {
        return Err(SplitTunnelPolicyError::SuggestionsLimit);
    }
    if policy.selected_packages.len() > MAX_SELECTED_PACKAGES {
        return Err(SplitTunnelPolicyError::SelectedPackagesLimit);
    }
    if policy.excluded_ipv4_cidrs.len() > MAX_IPV4_CIDRS {
        return Err(SplitTunnelPolicyError::CidrsLimit);
    }
    let validate_packages = |mode, package_ids: &[String]| {
        TunnelOptions {
            application_mode: Some(mode),
            package_ids: package_ids.to_vec(),
            policy_hash: Some(policy.policy_hash.clone()),
            ..TunnelOptions::default()
        }
        .validate()
        .map_err(|error| SplitTunnelPolicyError::InvalidTunnelOptions {
            code: error.stable_code(),
        })
    };
    validate_packages(
        SplitTunnelMode::ExcludeSelected,
        &policy.mandatory_excluded_packages,
    )?;
    validate_packages(policy.mode, &policy.selected_packages)?;
    if policy.mode == SplitTunnelMode::ExcludeSelected {
        let effective_packages = policy
            .mandatory_excluded_packages
            .iter()
            .chain(policy.selected_packages.iter())
            .collect::<HashSet<_>>();
        if effective_packages.len() > MAX_SELECTED_PACKAGES {
            return Err(SplitTunnelPolicyError::SelectedPackagesLimit);
        }
    }
    DesktopTunnelOptions {
        protect_start: false,
        excluded_ipv4_cidrs: policy.excluded_ipv4_cidrs.clone(),
        exclude_local_networks: policy.exclude_local_networks,
        policy_hash: Some(policy.policy_hash.clone()),
    }
    .validate()
    .map_err(|error| SplitTunnelPolicyError::InvalidTunnelOptions {
        code: error.stable_code(),
    })?;
    Ok(())
}

fn valid_normalized_domain(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 253
        || value.ends_with('.')
        || !value.contains('.')
        || !value.is_ascii()
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn normalize_address_rule_input(value: &str) -> Result<String, SplitTunnelPolicyError> {
    let candidate = value.trim();
    if candidate.is_empty()
        || candidate.len() > MAX_ADDRESS_RULE_INPUT_LENGTH
        || candidate.chars().any(char::is_control)
    {
        return Err(SplitTunnelPolicyError::InvalidAddressRule);
    }
    if !candidate.contains("://") {
        return Ok(candidate.to_string());
    }
    let parsed = Url::parse(candidate).map_err(|_| SplitTunnelPolicyError::InvalidAddressRule)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SplitTunnelPolicyError::InvalidAddressRule);
    }
    parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .map(str::to_string)
        .ok_or(SplitTunnelPolicyError::InvalidAddressRule)
}

struct DomainResolutionOutcome {
    ipv4_cidrs: Vec<String>,
    had_failures: bool,
    missing_cache: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DomainResolutionMode {
    Refresh,
    ResolveMissing,
    CachedOnly,
}

async fn resolve_policy_domains(
    policy: &SplitTunnelPolicy,
    state: &mut StoredSplitTunnelState,
    now_unix: i64,
    mode: DomainResolutionMode,
) -> DomainResolutionOutcome {
    resolve_policy_domains_with(policy, state, now_unix, mode, resolve_domain_ipv4).await
}

pub(crate) async fn resolve_domain_ipv4(domain: String) -> Option<Vec<String>> {
    tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((domain.as_str(), 0)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|addresses| {
        let mut cidrs = addresses
            .filter_map(|address| match address.ip() {
                IpAddr::V4(address) => Some(format!("{address}/32")),
                IpAddr::V6(_) => None,
            })
            .collect::<Vec<_>>();
        cidrs.sort();
        cidrs.dedup();
        cidrs.truncate(MAX_IPV4_ADDRESSES_PER_DOMAIN);
        cidrs
    })
    .filter(|cidrs| !cidrs.is_empty())
}

async fn resolve_policy_domains_with<F, Fut>(
    policy: &SplitTunnelPolicy,
    state: &mut StoredSplitTunnelState,
    now_unix: i64,
    mode: DomainResolutionMode,
    resolver: F,
) -> DomainResolutionOutcome
where
    F: Fn(String) -> Fut + Clone,
    Fut: Future<Output = Option<Vec<String>>>,
{
    let mut domains = policy
        .address_rules
        .iter()
        .filter(|rule| rule.kind == SplitTunnelAddressRuleKind::Domain)
        .map(|rule| rule.value.clone())
        .collect::<Vec<_>>();
    domains.sort();
    domains.dedup();
    let active_domains = domains.iter().cloned().collect::<HashSet<_>>();
    let mut cached = state
        .domain_resolutions
        .drain(..)
        .filter(|item| active_domains.contains(&item.domain))
        .map(|item| (item.domain.clone(), item))
        .collect::<HashMap<_, _>>();
    let to_resolve = domains
        .iter()
        .filter(|domain| {
            mode != DomainResolutionMode::CachedOnly
                && (mode == DomainResolutionMode::Refresh || !cached.contains_key(domain.as_str()))
        })
        .cloned()
        .collect::<Vec<_>>();

    let lookups = stream::iter(to_resolve.iter().cloned().map(|domain| {
        let resolver = resolver.clone();
        async move {
            let result = resolver(domain.clone()).await.map(|mut cidrs| {
                cidrs.sort();
                cidrs.dedup();
                cidrs.truncate(MAX_IPV4_ADDRESSES_PER_DOMAIN);
                cidrs
            });
            (domain, result.filter(|cidrs| !cidrs.is_empty()))
        }
    }))
    .buffer_unordered(DNS_CONCURRENCY);
    tokio::pin!(lookups);

    let deadline = tokio::time::Instant::now() + DNS_BATCH_TIMEOUT;
    let mut successful = HashSet::new();
    while let Ok(Some((domain, result))) = tokio::time::timeout_at(deadline, lookups.next()).await {
        if let Some(ipv4_cidrs) = result {
            successful.insert(domain.clone());
            cached.insert(
                domain.clone(),
                StoredSplitTunnelDomainResolution {
                    domain,
                    ipv4_cidrs,
                    resolved_at_unix: now_unix,
                },
            );
        }
    }

    let failed_domains = to_resolve
        .iter()
        .filter(|domain| !successful.contains(domain.as_str()))
        .cloned()
        .collect::<HashSet<_>>();
    let missing_cache = domains.iter().any(|domain| !cached.contains_key(domain));
    let mut ipv4_cidrs = domains
        .iter()
        .filter_map(|domain| cached.get(domain))
        .flat_map(|item| item.ipv4_cidrs.iter().cloned())
        .collect::<Vec<_>>();
    ipv4_cidrs.sort();
    ipv4_cidrs.dedup();
    state.domain_resolutions = cached.into_values().collect();
    state
        .domain_resolutions
        .sort_by(|first, second| first.domain.cmp(&second.domain));

    DomainResolutionOutcome {
        ipv4_cidrs,
        had_failures: !failed_domains.is_empty(),
        missing_cache,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitTunnelSyncOutcome {
    Skipped,
    Unchanged,
    Updated { reconnected: bool },
    CachedOffline,
    UnsupportedPolicy,
}

#[derive(Debug)]
pub struct SavedSplitTunnelAddressRules {
    pub policy: SplitTunnelPolicy,
    pub apply_issue: Option<CoreError>,
    pub warning: Option<String>,
}

struct AddressEditEpochs {
    runtime_stop: u64,
    start: crate::StartCancellationEpoch,
}

fn can_apply_local_split_policy(phase: Phase, retained_protection: bool) -> bool {
    phase == Phase::Connected
        || (retained_protection && matches!(phase, Phase::Stopping | Phase::Connecting))
}

#[derive(Debug, PartialEq, Eq)]
enum ConnectedPolicyApplyOutcome {
    PreparationFailed(String),
    LocalOnly,
    Unchanged,
    Deferred,
    StopDeferred,
    ConfigurationUnavailable,
    AppliedWithoutReconnect,
    Applied,
    RolledBack,
    DefaultRoutesRestored,
    StopFailed,
    ApplyFailed,
    ApplyBusy,
    Failed,
}

impl ConnectedPolicyApplyOutcome {
    fn retry_revision(&self, allowed: &(impl Fn() -> bool + Sync)) -> bool {
        matches!(self, Self::StopDeferred) || (matches!(self, Self::Deferred) && !allowed())
    }

    fn reconnected(self) -> bool {
        matches!(
            self,
            Self::Applied | Self::RolledBack | Self::DefaultRoutesRestored | Self::Failed
        )
    }

    fn error_code(&self) -> Option<&'static str> {
        match self {
            Self::Unchanged
            | Self::PreparationFailed(_)
            | Self::LocalOnly
            | Self::AppliedWithoutReconnect
            | Self::Applied => None,
            Self::Deferred | Self::StopDeferred => Some("split_tunnel_apply_deferred"),
            Self::ConfigurationUnavailable => Some("split_tunnel_saved_connection_unavailable"),
            Self::RolledBack => Some("split_tunnel_apply_failed"),
            Self::DefaultRoutesRestored => Some(DEFAULT_ROUTES_RESTORED),
            Self::StopFailed => Some("split_tunnel_stop_failed"),
            Self::ApplyFailed => Some("split_tunnel_apply_failed"),
            Self::ApplyBusy => Some("split_tunnel_apply_busy"),
            Self::Failed => Some("split_tunnel_rollback_failed"),
        }
    }
}

impl<A, S, T, L> ClientCore<A, S, T, L>
where
    A: CoreApi,
    S: RuntimeStateStore,
    T: nelomai_client_tunnel::TunnelController,
    L: CoreLogger,
{
    pub fn set_split_tunnel_installed_packages(&self, packages: Vec<SplitTunnelSelectedPackage>) {
        if let Ok(mut stored) = self.split_tunnel_packages.write() {
            *stored = packages;
        }
    }

    pub async fn split_tunnel_warning(&self) -> Option<String> {
        self.split_tunnel_warning.lock().await.current()
    }

    pub fn cached_split_tunnel_policy(&self) -> Result<Option<SplitTunnelPolicy>, CoreError> {
        self.cached_policy_for_start()
    }

    pub async fn saved_split_tunnel_policy(
        &self,
        platform: TunnelPlatform,
    ) -> Result<Option<SplitTunnelPolicy>, CoreError> {
        let epoch = self.start_cancellation_epoch();
        let mut guard = self.split_tunnel_gate.lock().await;
        self.ensure_start_not_cancelled(epoch)?;
        let mut auth = self.auth.state().await?;
        if platform == TunnelPlatform::Android && auth == RuntimeAuthState::RecoveryRequired {
            // Legacy Stop needs this gate. Wait for Provision without it, then
            // recheck current admission before touching the saved policy.
            drop(guard);
            auth = self.auth.state_after_issuance().await?;
            guard = self.split_tunnel_gate.lock().await;
            self.ensure_start_not_cancelled(epoch)?;
            if auth == RuntimeAuthState::Active {
                auth = self.auth.state().await?;
            }
        }
        match auth {
            RuntimeAuthState::Active => {}
            _ if platform != TunnelPlatform::Android => return Err(CoreError::SignedOut),
            RuntimeAuthState::RecoveryRequired => return Err(CoreError::AuthRecoveryRequired),
            RuntimeAuthState::LogoutPending => return Err(CoreError::StartCancelled),
            RuntimeAuthState::LoggedOut => return Err(CoreError::SignedOut),
            RuntimeAuthState::AuthenticationOutcomeUnknown => {
                return Err(CoreError::AuthenticationOutcomeUnknown);
            }
        }
        self.ensure_start_not_cancelled(epoch)?;
        let state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        self.ensure_start_not_cancelled(epoch)?;
        drop(guard);
        Ok(state
            .cached_policy
            .as_ref()
            .filter(|policy| {
                !policy_is_superseded(&state, policy)
                    && validate_split_tunnel_policy(policy).is_ok()
            })
            .cloned())
    }

    pub async fn split_tunnel_capabilities(&self) -> Result<TunnelCapabilities, CoreError> {
        self.tunnel.capabilities().await.map_err(Into::into)
    }

    pub(crate) async fn initialize_physical_network_detector(
        &self,
        options: &TunnelOptions,
    ) -> Option<String> {
        self.physical_network_change.lock().await.reset();
        if !physical_network_tracking_active(options) {
            return None;
        }
        if let Ok(Some(fingerprint)) = self.tunnel.physical_network_fingerprint().await {
            self.physical_network_change
                .lock()
                .await
                .mark_applied(fingerprint.clone());
            return Some(fingerprint);
        }
        None
    }

    pub(crate) fn clear_applied_physical_network_fingerprint(&self) {
        let Ok(mut state) = self.split_tunnel_store.load() else {
            return;
        };
        // On macOS this save rewrites the protected runtime record. Recheck
        // the stored value on every replay so a failed local clear is retried.
        if cfg!(target_os = "macos") && state.applied_physical_network_fingerprint.is_none() {
            return;
        }
        state.applied_physical_network_fingerprint = None;
        let _ = self.split_tunnel_store.save(&state);
    }

    pub async fn poll_physical_network(
        &self,
        now_unix: i64,
    ) -> Result<PhysicalNetworkPollOutcome, CoreError> {
        self.poll_physical_network_guarded(now_unix, || true).await
    }

    pub async fn poll_physical_network_guarded(
        &self,
        now_unix: i64,
        allowed: impl Fn() -> bool + Send + Sync,
    ) -> Result<PhysicalNetworkPollOutcome, CoreError> {
        self.poll_physical_network_with_scope(
            now_unix,
            &allowed,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    #[cfg(target_os = "macos")]
    pub async fn poll_physical_network_for_wake(
        &self,
        now_unix: i64,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<PhysicalNetworkPollOutcome, CoreError> {
        let scope = MacosStartWake::new(wake_stamp, allowed);
        self.poll_physical_network_with_scope(now_unix, &|| (scope.allowed)(), Some(&scope))
            .await
    }

    async fn poll_physical_network_with_scope(
        &self,
        now_unix: i64,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<PhysicalNetworkPollOutcome, CoreError> {
        #[cfg(target_os = "macos")]
        {
            let lease = self
                .active_recovery_episode
                .lock()
                .await
                .as_ref()
                .and_then(|episode| episode.local_restart.as_ref())
                .filter(|restart| restart.route.is_some())
                .map(|restart| restart.connection.lease_id.clone());
            if let Some(lease) = lease {
                match self
                    .resume_stalled_data_plane_restart_with_scope(
                        &lease,
                        allowed,
                        wake_scope,
                        Some(now_unix),
                    )
                    .await?
                {
                    Some(StalledDataPlaneRestartOutcome::Reconnected) => {
                        return Ok(PhysicalNetworkPollOutcome::Reconnected)
                    }
                    Some(StalledDataPlaneRestartOutcome::Busy) => {
                        return Ok(PhysicalNetworkPollOutcome::RetryDeferred)
                    }
                    Some(StalledDataPlaneRestartOutcome::Failed(_)) => {
                        return Ok(PhysicalNetworkPollOutcome::ReconnectFailed)
                    }
                    _ => {}
                }
            }
        }
        let cancel_epoch = crate::StartCancellationEpoch(
            self.start_cancel_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
        );
        let Ok(_split_guard) = self.split_tunnel_gate.try_lock() else {
            return Ok(PhysicalNetworkPollOutcome::Busy);
        };
        let Ok(_connection_guard) = self.connection_gate.try_lock() else {
            return Ok(PhysicalNetworkPollOutcome::Busy);
        };
        let current = {
            let state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            (state.phase == Phase::Connected)
                .then(|| state.connection.clone())
                .flatten()
        };
        let Some(connection) = current else {
            self.physical_network_change.lock().await.reset();
            return Ok(PhysicalNetworkPollOutcome::Skipped);
        };
        if self.load_runtime()?.desktop_redundancy.is_some()
            || (cfg!(target_os = "android") && connection.session_id.is_some())
            || self
                .await_with_start_cancellation(
                    Some(cancel_epoch),
                    self.tunnel.owns_redundant_session(),
                )
                .await??
        {
            // Legacy stop/start must not replace a retained pair owner.
            self.physical_network_change.lock().await.reset();
            return Ok(PhysicalNetworkPollOutcome::Skipped);
        }
        let options = {
            let running = self.split_tunnel_options.lock().await;
            running
                .is_available_for(&connection.lease_id, cancel_epoch)
                .then(|| running.restart_options())
        };
        let Some(options) = options else {
            self.physical_network_change.lock().await.reset();
            return Ok(PhysicalNetworkPollOutcome::Skipped);
        };
        if options.policy_hash.is_none()
            || (!options.exclude_local_networks && options.excluded_ipv4_cidrs.is_empty())
        {
            self.physical_network_change.lock().await.reset();
            return Ok(PhysicalNetworkPollOutcome::Skipped);
        }
        let fingerprint_result = self
            .await_with_start_cancellation(
                Some(cancel_epoch),
                self.tunnel.physical_network_fingerprint(),
            )
            .await?;
        if !allowed() {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        }
        let fingerprint = match fingerprint_result {
            Ok(Some(fingerprint)) => fingerprint,
            Ok(None) => {
                self.physical_network_change.lock().await.reset();
                return Ok(PhysicalNetworkPollOutcome::Skipped);
            }
            Err(error) => {
                let reconnect_after_recovery = probe_failure_requires_reconnect(&error);
                if self
                    .physical_network_change
                    .lock()
                    .await
                    .mark_probe_failed(reconnect_after_recovery)
                {
                    self.logger.record(crate::CoreLogEvent {
                        kind: "split_tunnel.network_probe_failed",
                        operation_id: None,
                        request_id: None,
                        code: Some(error.to_string()),
                    });
                }
                return Ok(PhysicalNetworkPollOutcome::ProbeFailed);
            }
        };
        let observation = self
            .physical_network_change
            .lock()
            .await
            .observe(fingerprint.clone(), now_unix);
        match observation {
            PhysicalNetworkObservation::BaselineRecorded => {
                return Ok(PhysicalNetworkPollOutcome::BaselineRecorded);
            }
            PhysicalNetworkObservation::ChangePending => {
                return Ok(PhysicalNetworkPollOutcome::ChangePending);
            }
            PhysicalNetworkObservation::RetryDeferred => {
                return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
            }
            PhysicalNetworkObservation::Unchanged => {
                return Ok(PhysicalNetworkPollOutcome::Unchanged);
            }
            PhysicalNetworkObservation::ConfirmedChange(_) => {}
        }

        let stored = self.load_runtime()?;
        let configuration = stored
            .saved_connection
            .as_ref()
            .into_iter()
            .chain(stored.pinned_connection.as_ref())
            .find(|saved| crate::saved_matches_connection(saved, &connection))
            .map(|saved| saved.configuration.clone());
        let Some(configuration) = configuration else {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Operation,
                "split_tunnel_network_reconnect_failed",
            )
            .await;
            let should_report = self
                .physical_network_change
                .lock()
                .await
                .defer_retry(now_unix);
            if should_report {
                self.logger.record(crate::CoreLogEvent {
                    kind: "split_tunnel.network_reconnect_failed",
                    operation_id: None,
                    request_id: None,
                    code: Some("saved_connection_unavailable".to_string()),
                });
            }
            return Ok(PhysicalNetworkPollOutcome::ReconnectFailed);
        };
        if !allowed() {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let options = self.automatic_restart_split_tunnel_options(options).await?;
        if !allowed() {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        }
        let route = RouteRestart {
            #[cfg(target_os = "macos")]
            policy: None,
            #[cfg(target_os = "macos")]
            now_unix,
            #[cfg(target_os = "macos")]
            rollback: false,
            connection: &connection,
            epoch: cancel_epoch,
            configuration: &configuration,
            guard: &_connection_guard,
        };
        #[cfg(target_os = "macos")]
        let _route_restart = self.begin_route_restart();
        let Some(stop_result) = self
            .stop_for_local_restart(
                &connection,
                cancel_epoch,
                false,
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await?
        else {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        };
        self.ensure_restarted_tunnel_current(cancel_epoch, &connection)
            .await?;
        if let Err(error) = stop_result {
            let status = self
                .await_with_start_cancellation(Some(cancel_epoch), self.tunnel.status())
                .await?;
            #[cfg(target_os = "macos")]
            if !allowed() {
                self.park_route_restart(
                    route,
                    &options,
                    Some(&options),
                    StalledLocalRestartStep::Start {
                        retry_allowed: true,
                    },
                )
                .await?;
                return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
            }
            let tunnel_stopped = status.is_ok_and(|status| status != TunnelStatus::Running);
            let should_report = if tunnel_stopped {
                self.publish_local_recovery_phase(cancel_epoch, Phase::Stopping, &connection)
                    .await?;
                self.physical_network_change.lock().await.reset();
                true
            } else {
                self.physical_network_change
                    .lock()
                    .await
                    .defer_retry(now_unix)
            };
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Operation,
                "split_tunnel_network_reconnect_failed",
            )
            .await;
            if should_report {
                self.logger.record(crate::CoreLogEvent {
                    kind: "split_tunnel.network_reconnect_failed",
                    operation_id: None,
                    request_id: None,
                    code: Some(error.to_string()),
                });
            }
            return Ok(PhysicalNetworkPollOutcome::ReconnectFailed);
        }
        self.publish_local_recovery_phase(cancel_epoch, Phase::Connecting, &connection)
            .await?;
        let start = |fallback| {
            self.start_route_attempt(
                route,
                &options,
                fallback,
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
        };
        let Some(first) = start(Some(&options)).await? else {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        };
        if first.is_err() {
            let Some(second) = start(None).await? else {
                return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
            };
            if let Err(error) = second {
                self.publish_local_recovery_phase(cancel_epoch, Phase::Stopping, &connection)
                    .await?;
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_network_reconnect_failed",
                )
                .await;
                self.logger.record(crate::CoreLogEvent {
                    kind: "split_tunnel.network_reconnect_failed",
                    operation_id: None,
                    request_id: None,
                    code: Some(error.to_string()),
                });
                self.physical_network_change.lock().await.reset();
                return Ok(PhysicalNetworkPollOutcome::ReconnectFailed);
            }
        }
        if !self
            .confirm_route_attempt(route, &options, Some(&fingerprint), allowed)
            .await?
        {
            return Ok(PhysicalNetworkPollOutcome::RetryDeferred);
        }
        if let Ok(mut split_state) = self.split_tunnel_store.load() {
            split_state.applied_physical_network_fingerprint = Some(fingerprint);
            if self.split_tunnel_store.save(&split_state).is_err() {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
            } else {
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                    .await;
            }
        } else {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Storage,
                "split_tunnel_state_save_failed",
            )
            .await;
        }
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        self.logger.record(crate::CoreLogEvent {
            kind: "split_tunnel.network_reconnected",
            operation_id: None,
            request_id: None,
            code: None,
        });
        Ok(PhysicalNetworkPollOutcome::Reconnected)
    }

    async fn confirm_route_attempt(
        &self,
        route: RouteRestart<'_>,
        options: &TunnelOptions,
        fingerprint: Option<&str>,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<bool, CoreError> {
        let result = self
            .publish_recovered_split_tunnel_state(
                route.epoch,
                route.connection,
                (options, RestartNetwork::Observed(fingerprint)),
                allowed,
                |_| true,
                route.guard,
            )
            .await;
        #[cfg(target_os = "macos")]
        if matches!(result, Err(CoreError::RecoveryDeferred)) {
            self.park_route_restart(route, options, None, StalledLocalRestartStep::Verify)
                .await?;
            return Ok(false);
        }
        result?;
        Ok(true)
    }

    async fn route_fingerprint(&self, options: &TunnelOptions) -> Option<String> {
        if physical_network_tracking_active(options) {
            self.tunnel
                .physical_network_fingerprint()
                .await
                .ok()
                .flatten()
        } else {
            None
        }
    }

    async fn start_route_attempt(
        &self,
        route: RouteRestart<'_>,
        options: &TunnelOptions,
        _fallback: Option<&TunnelOptions>,
        _allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<Option<Result<(), nelomai_client_tunnel::TunnelError>>, CoreError> {
        self.ensure_start_not_cancelled(route.epoch)?;
        #[cfg(not(target_os = "android"))]
        self.connection_owner
            .lock()
            .await
            .admit_local_restart(route.connection);
        let request = TunnelStartRequest {
            protect_start: cfg!(any(target_os = "linux", target_os = "macos", windows))
                && self.killswitch_requested(),
            configuration: TunnelConfiguration::new(route.configuration.to_owned()),
            options: options.clone(),
            quick_reconnect: QuickReconnect::Disabled,
            quick_connection: Some(local_restart_connection(route.connection)),
            redundancy: None,
        };
        #[cfg(target_os = "macos")]
        let result = if !_allowed() {
            Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()))
        } else if let Some(scope) = wake_scope {
            let start = self
                .tunnel
                .start_guarded(request, self.stalled_start_guard(route.epoch, Some(scope)));
            match self
                .await_with_start_cancellation(Some(route.epoch), start)
                .await
            {
                Ok(result) => result,
                Err(error) => {
                    self.ensure_restarted_tunnel_current(route.epoch, route.connection)
                        .await?;
                    return Err(error);
                }
            }
        } else {
            self.tunnel.start_for_restart(request).await
        };
        #[cfg(not(target_os = "macos"))]
        let result = self.tunnel.start_for_restart(request).await;
        self.ensure_restarted_tunnel_current(route.epoch, route.connection)
            .await?;
        #[cfg(target_os = "macos")]
        {
            let deferred = matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED);
            if deferred || !_allowed() {
                let route = if result.is_err() && !deferred && _fallback.is_some() {
                    route.for_rollback()
                } else {
                    route
                };
                let (options, fallback, step) = match (result, _fallback) {
                    (Ok(()), _) => (options, None, StalledLocalRestartStep::Verify),
                    (Err(_), fallback) if deferred => (
                        options,
                        fallback,
                        StalledLocalRestartStep::Start {
                            retry_allowed: fallback.is_some(),
                        },
                    ),
                    (Err(_), Some(fallback)) => (
                        fallback,
                        None,
                        StalledLocalRestartStep::Start {
                            retry_allowed: false,
                        },
                    ),
                    (Err(error), None) => {
                        (options, None, StalledLocalRestartStep::Failed(error.into()))
                    }
                };
                self.park_route_restart(route, options, fallback, step)
                    .await?;
                return Ok(None);
            }
        }
        Ok(Some(result))
    }

    #[cfg(target_os = "macos")]
    async fn park_route_restart(
        &self,
        route: RouteRestart<'_>,
        options: &TunnelOptions,
        fallback: Option<&TunnelOptions>,
        step: StalledLocalRestartStep,
    ) -> Result<(), CoreError> {
        self.begin_local_restart_episode(route.connection).await;
        let parked = self
            .park_stalled_local_restart(
                StalledLocalRestart {
                    connection: route.connection.clone(),
                    epoch: route.epoch,
                    configuration: TunnelConfiguration::new(route.configuration.to_owned()),
                    options: options.clone(),
                    step,
                    route: Some(DeferredRouteApply {
                        fallback: fallback.cloned(),
                        policy: route.policy.map(|report| DeferredPolicyReport {
                            rollback: route.rollback,
                            ..report.clone()
                        }),
                        resumed_at_unix: route.now_unix,
                        fingerprint: None,
                    }),
                },
                route.guard,
            )
            .await?;
        if !matches!(parked, StalledDataPlaneRestartOutcome::Busy) {
            return Err(CoreError::StartCancelled);
        }
        self.physical_network_change
            .lock()
            .await
            .require_revalidation();
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        retire_route_facts(&mut state);
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)
    }

    #[cfg(target_os = "macos")]
    async fn record_resumed_route(
        &self,
        route: DeferredRouteApply,
        options: Option<&TunnelOptions>,
    ) {
        let result = (|| {
            let mut state = self
                .split_tunnel_store
                .load()
                .map_err(|_| CoreError::Storage)?;
            let warning = route.record(&mut state, options)?;
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
            Ok::<_, CoreError>(warning)
        })();
        match result {
            Ok(Some(warning)) => {
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, warning)
                    .await;
            }
            Ok(None) => {
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                    .await
            }
            Err(_) => {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
            }
        }
    }

    async fn begin_local_restart_episode(&self, connection: &Connection) {
        self.begin_recovery_episode(
            connection,
            crate::ConnectOptions {
                layer: connection.layer,
                tic_connection_mode: connection.tic_connection_mode,
                route_mode: connection.route_mode,
                egress_mode: connection.egress_mode,
                probes: Vec::new(),
                allow_alternate: !connection.pinned
                    && connection.tic_connection_mode
                        == nelomai_contracts::TicConnectionMode::Dynamic,
            },
        )
        .await;
    }

    pub async fn recover_stalled_data_plane(
        &self,
        lease_id: &str,
        recovery: crate::StalledDataPlaneRecovery,
    ) -> Result<crate::StalledDataPlaneRecoveryOutcome, CoreError> {
        self.recover_stalled_data_plane_guarded(lease_id, recovery, &|| true)
            .await
    }

    pub async fn recover_stalled_data_plane_guarded(
        &self,
        lease_id: &str,
        recovery: crate::StalledDataPlaneRecovery,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<crate::StalledDataPlaneRecoveryOutcome, CoreError> {
        self.recover_stalled_data_plane_with_scope(
            lease_id,
            recovery,
            allowed,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    /// Retain the wake scope through the native Start dispatch boundary.
    #[cfg(target_os = "macos")]
    pub async fn recover_stalled_data_plane_guarded_for_wake(
        &self,
        lease_id: &str,
        recovery: crate::StalledDataPlaneRecovery,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<crate::StalledDataPlaneRecoveryOutcome, CoreError> {
        let scope = MacosStartWake::new(wake_stamp, allowed);
        self.recover_stalled_data_plane_with_scope(
            lease_id,
            recovery,
            &|| (scope.allowed)(),
            Some(&scope),
        )
        .await
    }

    async fn recover_stalled_data_plane_with_scope(
        &self,
        lease_id: &str,
        recovery: crate::StalledDataPlaneRecovery,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<crate::StalledDataPlaneRecoveryOutcome, CoreError> {
        let cancel_epoch = crate::StartCancellationEpoch(
            self.start_cancel_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
        );
        let Ok(_intent_recovery_guard) = self.intent_recovery_gate.try_lock() else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        };
        let Ok(_split_guard) = self.split_tunnel_gate.try_lock() else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        };
        let Ok(_connection_guard) = self.connection_gate.try_lock() else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        };
        let connection = {
            let state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            (state.phase == Phase::Connected)
                .then(|| state.connection.clone())
                .flatten()
                .filter(|connection| connection.lease_id == lease_id)
        };
        let Some(connection) = connection else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Skipped);
        };
        if !allowed() {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        }
        if recovery == crate::StalledDataPlaneRecovery::RebindUdp {
            #[cfg(target_os = "macos")]
            {
                // Explicit Stop invalidates the running recipe before it can
                // wait for the lifecycle writer. Even an observation taken
                // after that signal must not rebind the retiring tunnel.
                let running = self.split_tunnel_options.lock().await;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                if !running.is_available_for(lease_id, cancel_epoch) {
                    return Ok(crate::StalledDataPlaneRecoveryOutcome::Skipped);
                }
                if !allowed() {
                    return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
                }
            }
            #[cfg(target_os = "macos")]
            let rebound = {
                let result = self
                    .rebind_udp_with_deadline(cancel_epoch, Duration::from_secs(3), wake_scope)
                    .await;
                self.ensure_start_not_cancelled(cancel_epoch)?;
                if !allowed() {
                    return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
                }
                result?
            };
            #[cfg(not(target_os = "macos"))]
            let rebound = tokio::time::timeout(Duration::from_secs(3), self.tunnel.rebind_udp())
                .await
                .map_err(|_| CoreError::Tunnel("udp_rebind_timeout".to_string()))??;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            return Ok(if rebound {
                crate::StalledDataPlaneRecoveryOutcome::Rebound
            } else {
                crate::StalledDataPlaneRecoveryOutcome::Unsupported
            });
        }

        let stored = self.load_runtime()?;
        let configuration = stored
            .saved_connection
            .as_ref()
            .into_iter()
            .chain(stored.pinned_connection.as_ref())
            .find(|saved| crate::saved_matches_connection(saved, &connection))
            .map(|saved| saved.configuration.clone());
        let Some(configuration) = configuration else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Skipped);
        };
        let options = {
            let running = self.split_tunnel_options.lock().await;
            if !running.is_available_for(&connection.lease_id, cancel_epoch) {
                // Failed restoration is not a genuine default plan. Leave the
                // running owner untouched until its options can be recovered.
                return Ok(crate::StalledDataPlaneRecoveryOutcome::Skipped);
            }
            running.restart_options()
        };
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let options = self.automatic_restart_split_tunnel_options(options).await?;
        if !allowed() {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        }
        let Some(stop_result) = self
            .stop_for_local_restart(
                &connection,
                cancel_epoch,
                false,
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await?
        else {
            return Ok(crate::StalledDataPlaneRecoveryOutcome::Busy);
        };
        self.ensure_restarted_tunnel_current(cancel_epoch, &connection)
            .await?;
        self.begin_local_restart_episode(&connection).await;
        let restart = StalledLocalRestart {
            connection,
            epoch: cancel_epoch,
            #[cfg(target_os = "macos")]
            route: None,
            configuration: TunnelConfiguration::new(configuration),
            options,
            step: StalledLocalRestartStep::Start {
                retry_allowed: true,
            },
        };
        if let Err(error) = stop_result {
            if allowed() {
                let status = self.tunnel.status().await;
                if allowed() && !matches!(status, Ok(TunnelStatus::Stopped | TunnelStatus::Failed))
                {
                    return Err(error.into());
                }
            }
        }
        match self
            .finish_stalled_local_restart(
                restart,
                allowed,
                &_connection_guard,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await?
        {
            StalledDataPlaneRestartOutcome::Busy => Ok(StalledDataPlaneRecoveryOutcome::Busy),
            StalledDataPlaneRestartOutcome::Skipped => Ok(StalledDataPlaneRecoveryOutcome::Skipped),
            StalledDataPlaneRestartOutcome::Reconnected => {
                Ok(StalledDataPlaneRecoveryOutcome::Reconnected)
            }
            StalledDataPlaneRestartOutcome::Failed(error) => Err(error),
        }
    }

    /// Continue an already admitted same-lease repair under a fresh power scope.
    /// Only the original repair can leave a continuation, and Stop retires its epoch.
    pub async fn resume_stalled_data_plane_restart_guarded(
        &self,
        lease_id: &str,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<Option<StalledDataPlaneRestartOutcome>, CoreError> {
        self.resume_stalled_data_plane_restart_with_scope(
            lease_id,
            allowed,
            #[cfg(target_os = "macos")]
            None,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    #[cfg(target_os = "macos")]
    pub async fn resume_stalled_data_plane_restart_guarded_for_wake(
        &self,
        lease_id: &str,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Option<StalledDataPlaneRestartOutcome>, CoreError> {
        let scope = MacosStartWake::new(wake_stamp, allowed);
        self.resume_stalled_data_plane_restart_with_scope(
            lease_id,
            &|| (scope.allowed)(),
            Some(&scope),
            None,
        )
        .await
    }

    async fn resume_stalled_data_plane_restart_with_scope(
        &self,
        lease_id: &str,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
        #[cfg(target_os = "macos")] route_poll: Option<i64>,
    ) -> Result<Option<StalledDataPlaneRestartOutcome>, CoreError> {
        use StalledDataPlaneRestartOutcome::{Busy, Skipped};
        let has_restart = self
            .active_recovery_episode
            .lock()
            .await
            .as_ref()
            .is_some_and(|episode| {
                episode.metrics.session_id == lease_id && episode.local_restart.is_some()
            });
        if !has_restart {
            return Ok(None);
        }
        let Ok(_intent_guard) = self.intent_recovery_gate.try_lock() else {
            return Ok(Some(Busy));
        };
        let Ok(_split_guard) = self.split_tunnel_gate.try_lock() else {
            return Ok(Some(Busy));
        };
        let Ok(connection_guard) = self.connection_gate.try_lock() else {
            return Ok(Some(Busy));
        };
        if !allowed() {
            return Ok(Some(Busy));
        }
        let eligible = self.stalled_restart_is_current(lease_id).await;
        let status = if eligible && !self.runtime_channel_closed() {
            match self.auth.state().await? {
                RuntimeAuthState::RecoveryRequired => return Ok(Some(Busy)),
                RuntimeAuthState::Active => {
                    if !allowed() {
                        return Ok(Some(Busy));
                    }
                    let status = self.tunnel.status().await?;
                    if matches!(status, TunnelStatus::Starting | TunnelStatus::Stopping) {
                        return Ok(Some(Busy));
                    }
                    let stored = self.load_runtime()?;
                    if stored
                        .compatibility
                        .is_some_and(|compatibility| compatibility.update_required)
                        || stored.pending_start.is_some()
                        || stored.pending_compensation_stop.is_some()
                        || stored.pending_stalled_stop.is_some()
                        || stored.desktop_redundancy.is_some()
                    {
                        None
                    } else {
                        Some(status)
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let mut state = self.state.lock().await;
        let mut active = self.active_recovery_episode.lock().await;
        let Some(pending) = active
            .as_mut()
            .filter(|episode| episode.metrics.session_id == lease_id)
            .map(|episode| &mut episode.local_restart)
        else {
            return Ok(None);
        };
        let Some(restart) = pending.as_ref() else {
            return Ok(None);
        };
        #[cfg(target_os = "macos")]
        if restart.route.is_some() != route_poll.is_some() {
            return Ok(None);
        }
        if state.phase != Phase::Stopping
            || self.runtime_channel_closed()
            || self.ensure_start_not_cancelled(restart.epoch).is_err()
            || !restart.matches(state.connection.as_ref(), restart.epoch)
            || status.is_none()
        {
            *pending = None;
            return Ok(Some(Skipped));
        }
        if !allowed() {
            return Ok(Some(Busy));
        }
        #[cfg(target_os = "macos")]
        let _route_restart = route_poll.is_some().then(|| self.begin_route_restart());
        let mut restart = pending.take().expect("checked pending restart");
        #[cfg(target_os = "macos")]
        if let (Some(route), Some(now_unix)) = (&mut restart.route, route_poll) {
            route.resumed_at_unix = now_unix;
        }
        match (status, &restart.step) {
            (
                Some(TunnelStatus::Stopped | TunnelStatus::Failed),
                StalledLocalRestartStep::Verify,
            ) => {
                #[cfg(target_os = "macos")]
                let repair_routes = route_poll.is_some();
                #[cfg(not(target_os = "macos"))]
                let repair_routes = false;
                restart.step = if repair_routes {
                    // The previous wake's successful Start has since stopped.
                    StalledLocalRestartStep::Start {
                        retry_allowed: false,
                    }
                } else {
                    StalledLocalRestartStep::Failed(CoreError::Tunnel(
                        "tunnel_runtime_stopped".into(),
                    ))
                };
            }
            (Some(TunnelStatus::Stopped | TunnelStatus::Failed), _) => {}
            (Some(TunnelStatus::Running), StalledLocalRestartStep::Verify) => {}
            (Some(TunnelStatus::Running), _) => {
                // Native may still be running after a failed Stop or an
                // ambiguous Start result. Keep the current lease available
                // for fresh probes without attesting the prepared routes.
                state.phase = Phase::Connected;
                *active = None;
                return Ok(Some(Skipped));
            }
            _ => return Ok(Some(Skipped)),
        }
        state.phase = Phase::Connecting;
        drop(active);
        drop(state);
        self.finish_stalled_local_restart(
            restart,
            allowed,
            &connection_guard,
            #[cfg(target_os = "macos")]
            wake_scope,
        )
        .await
        .map(Some)
    }

    pub(crate) async fn has_stalled_local_restart(&self, connection: Option<&Connection>) -> bool {
        let epoch = self.start_cancellation_epoch();
        self.active_recovery_episode
            .lock()
            .await
            .as_ref()
            .and_then(|episode| episode.local_restart.as_ref())
            .is_some_and(|restart| restart.matches(connection, epoch))
    }

    async fn stalled_restart_is_current(&self, lease_id: &str) -> bool {
        let state = self.state.lock().await;
        state.phase == Phase::Stopping
            && state
                .connection
                .as_ref()
                .is_some_and(|connection| connection.lease_id == lease_id)
            && self
                .has_stalled_local_restart(state.connection.as_ref())
                .await
    }

    async fn park_stalled_local_restart(
        &self,
        restart: StalledLocalRestart,
        connection_guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<StalledDataPlaneRestartOutcome, CoreError> {
        let mut state = self.state.lock().await;
        let mut active = self.active_recovery_episode.lock().await;
        if self.ensure_start_not_cancelled(restart.epoch).is_err()
            || self.runtime_channel_closed()
            || !restart.matches(state.connection.as_ref(), restart.epoch)
            || !matches!(
                state.phase,
                Phase::Connected | Phase::Connecting | Phase::Stopping
            )
        {
            drop(active);
            drop(state);
            if matches!(restart.step, StalledLocalRestartStep::Verify) {
                return self
                    .publish_stalled_local_restart(restart, false, &|| true, connection_guard)
                    .await;
            }
            self.ensure_start_not_cancelled(restart.epoch)?;
            return Ok(StalledDataPlaneRestartOutcome::Skipped);
        }
        let Some(episode) = active
            .as_mut()
            .filter(|episode| episode.metrics.session_id == restart.connection.lease_id)
        else {
            return Ok(StalledDataPlaneRestartOutcome::Skipped);
        };
        // Keep the same accepted connection and its Stop action while native
        // has no confirmed tunnel. An inferred Stop must leave this repair alone.
        state.phase = Phase::Stopping;
        #[cfg(target_os = "macos")]
        let mut restart = restart;
        #[cfg(target_os = "macos")]
        if let Some(route) = &mut restart.route {
            route.fingerprint = None;
        }
        episode.local_restart = Some(restart);
        Ok(StalledDataPlaneRestartOutcome::Busy)
    }

    async fn finish_stalled_local_restart(
        &self,
        mut restart: StalledLocalRestart,
        allowed: &(impl Fn() -> bool + Sync),
        connection_guard: &tokio::sync::MutexGuard<'_, ()>,
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<StalledDataPlaneRestartOutcome, CoreError> {
        loop {
            if !allowed() {
                return self
                    .park_stalled_local_restart(restart, connection_guard)
                    .await;
            }
            {
                let mut state = self.state.lock().await;
                if self.ensure_start_not_cancelled(restart.epoch).is_err()
                    || self.runtime_channel_closed()
                    || !restart.matches(state.connection.as_ref(), restart.epoch)
                    || !matches!(
                        state.phase,
                        Phase::Connected | Phase::Connecting | Phase::Stopping
                    )
                {
                    drop(state);
                    if matches!(restart.step, StalledLocalRestartStep::Verify) {
                        return self
                            .publish_stalled_local_restart(
                                restart,
                                false,
                                &|| true,
                                connection_guard,
                            )
                            .await;
                    }
                    self.ensure_start_not_cancelled(restart.epoch)?;
                    return Ok(StalledDataPlaneRestartOutcome::Skipped);
                }
                state.phase = if matches!(restart.step, StalledLocalRestartStep::Failed(_)) {
                    Phase::Stopping
                } else {
                    Phase::Connecting
                };
            }
            if !allowed() {
                return self
                    .park_stalled_local_restart(restart, connection_guard)
                    .await;
            }
            match restart.step {
                StalledLocalRestartStep::Start { retry_allowed } => {
                    #[cfg(target_os = "macos")]
                    if let Some(route) = &mut restart.route {
                        let Ok(state) = self.split_tunnel_store.load() else {
                            return self
                                .park_stalled_local_restart(restart, connection_guard)
                                .await;
                        };
                        restart.options =
                            restart_options_for_current_split_policy(&state, restart.options);
                        route.fingerprint = self.route_fingerprint(&restart.options).await;
                        if !allowed() {
                            return self
                                .park_stalled_local_restart(restart, connection_guard)
                                .await;
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    self.connection_owner
                        .lock()
                        .await
                        .admit_local_restart(&restart.connection);
                    let request = TunnelStartRequest {
                        protect_start: cfg!(any(target_os = "linux", target_os = "macos", windows))
                            && self.killswitch_requested(),
                        configuration: TunnelConfiguration::new(
                            restart.configuration.expose().to_owned(),
                        ),
                        options: restart.options.clone(),
                        quick_reconnect: QuickReconnect::Disabled,
                        quick_connection: Some(local_restart_connection(&restart.connection)),
                        redundancy: None,
                    };
                    #[cfg(target_os = "macos")]
                    let result = {
                        let start = self.tunnel.start_guarded(
                            request,
                            self.stalled_start_guard(restart.epoch, wake_scope),
                        );
                        match self
                            .await_with_start_cancellation(Some(restart.epoch), start)
                            .await
                        {
                            Ok(result) => result,
                            Err(error) => {
                                // Dropping the waiter revokes native admission. Compensate
                                // if Start may have crossed the final dispatch check.
                                self.ensure_restarted_tunnel_current(
                                    restart.epoch,
                                    &restart.connection,
                                )
                                .await?;
                                return Err(error);
                            }
                        }
                    };
                    #[cfg(not(target_os = "macos"))]
                    let result = self.tunnel.start_for_restart(request).await;

                    #[cfg(target_os = "macos")]
                    if matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED)
                    {
                        // No Start was dispatched. Preserve this step and its retry budget.
                        return self
                            .park_stalled_local_restart(restart, connection_guard)
                            .await;
                    }
                    self.ensure_restarted_tunnel_current(restart.epoch, &restart.connection)
                        .await?;
                    restart.step = match result {
                        Ok(()) => StalledLocalRestartStep::Verify,
                        Err(error) if retry_allowed => {
                            #[cfg(target_os = "macos")]
                            if let Some(route) = &mut restart.route {
                                if let Some(fallback) = route.fallback.take() {
                                    restart.options = fallback;
                                    if let Some(policy) = &mut route.policy {
                                        policy.rollback = true;
                                    }
                                }
                            }
                            self.logger.record(crate::CoreLogEvent {
                                kind: "tunnel.stall.local_start_retry",
                                operation_id: None,
                                request_id: None,
                                code: Some(error.to_string()),
                            });
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            StalledLocalRestartStep::Start {
                                retry_allowed: false,
                            }
                        }
                        Err(error) => StalledLocalRestartStep::Failed(error.into()),
                    };
                }
                StalledLocalRestartStep::Verify => {
                    if restart.configuration.transport() == TunnelTransport::AmneziaWg3 {
                        let result = self
                            .ensure_awg3_handshake_guarded(
                                &restart.connection.lease_id,
                                None,
                                restart.epoch,
                                allowed,
                                #[cfg(target_os = "macos")]
                                wake_scope,
                            )
                            .await;
                        if !allowed() || matches!(result, Err(CoreError::RecoveryDeferred)) {
                            return self
                                .park_stalled_local_restart(restart, connection_guard)
                                .await;
                        }
                        if let Err(error) = result {
                            self.ensure_start_not_cancelled(restart.epoch)?;
                            #[cfg(target_os = "macos")]
                            let cleanup = if let Some(wake) = wake_scope {
                                let result =
                                    self.stop_singleton_for_wake(restart.epoch, wake).await;
                                // Explicit Stop now owns the running lease. A rejected
                                // close cannot require compensating a late native Start.
                                self.ensure_start_not_cancelled(restart.epoch)?;
                                if matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED)
                                {
                                    // The helper left this tunnel running. Only a new
                                    // handshake observation can justify closing it.
                                    return self
                                        .park_stalled_local_restart(restart, connection_guard)
                                        .await;
                                }
                                result
                            } else {
                                self.tunnel.stop().await
                            };
                            #[cfg(not(target_os = "macos"))]
                            let cleanup = self.tunnel.stop().await;
                            self.publish_local_recovery_phase(
                                restart.epoch,
                                Phase::Stopping,
                                &restart.connection,
                            )
                            .await?;
                            cleanup?;
                            restart.step = StalledLocalRestartStep::Failed(error);
                            continue;
                        }
                    }
                    return self
                        .publish_stalled_local_restart(restart, true, allowed, connection_guard)
                        .await;
                }
                StalledLocalRestartStep::Failed(error) => {
                    if !cfg!(target_os = "macos") {
                        return Err(error);
                    }
                    let status = self.tunnel.status().await;
                    self.ensure_start_not_cancelled(restart.epoch)?;
                    if !allowed()
                        || matches!(
                            status,
                            Err(_) | Ok(TunnelStatus::Starting | TunnelStatus::Stopping)
                        )
                    {
                        restart.step = StalledLocalRestartStep::Failed(error);
                        return self
                            .park_stalled_local_restart(restart, connection_guard)
                            .await;
                    }
                    return if matches!(status, Ok(TunnelStatus::Stopped | TunnelStatus::Failed)) {
                        #[cfg(target_os = "macos")]
                        if let Some(route) = restart.route {
                            self.record_resumed_route(route, None).await;
                        }
                        Ok(StalledDataPlaneRestartOutcome::Failed(error))
                    } else {
                        Err(error)
                    };
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn stalled_start_guard(
        &self,
        epoch: StartCancellationEpoch,
        wake_scope: Option<&MacosStartWake>,
    ) -> WakeDispatchGuard {
        let start_epoch = self.start_cancel_epoch.clone();
        let stop_gate = self.local_stop_gate.clone();
        let auth = self.auth.clone();
        let wake_stamp = wake_scope.and_then(|scope| scope.stamp);
        let wake_allowed = wake_scope.map(|scope| scope.allowed.clone());
        WakeDispatchGuard::new(wake_stamp, move || {
            wake_allowed.as_ref().is_none_or(|allowed| allowed())
                && !auth.is_channel_closed()
                && crate::start_is_current(&stop_gate, &start_epoch, epoch)
        })
    }

    async fn publish_stalled_local_restart(
        &self,
        restart: StalledLocalRestart,
        accepted: bool,
        allowed: &(impl Fn() -> bool + Sync),
        connection_guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<StalledDataPlaneRestartOutcome, CoreError> {
        #[cfg(target_os = "macos")]
        let network = restart
            .route
            .as_ref()
            .map_or(RestartNetwork::Keep, |route| {
                RestartNetwork::Observed(route.fingerprint.as_deref())
            });
        #[cfg(not(target_os = "macos"))]
        let network = RestartNetwork::Keep;
        let result = self
            .publish_recovered_split_tunnel_state(
                restart.epoch,
                &restart.connection,
                (&restart.options, network),
                allowed,
                |phase| {
                    accepted
                        && matches!(
                            phase,
                            Phase::Connected | Phase::Connecting | Phase::Stopping
                        )
                        && !self.runtime_channel_closed()
                },
                connection_guard,
            )
            .await;
        if matches!(result, Err(CoreError::RecoveryDeferred)) {
            return Box::pin(self.park_stalled_local_restart(restart, connection_guard)).await;
        }
        result?;
        #[cfg(target_os = "macos")]
        if let Some(route) = restart.route {
            self.record_resumed_route(route, Some(&restart.options))
                .await;
        }
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
            .await;
        *self.active_recovery_episode.lock().await = None;
        Ok(StalledDataPlaneRestartOutcome::Reconnected)
    }

    async fn ensure_restarted_tunnel_current(
        &self,
        epoch: StartCancellationEpoch,
        connection: &Connection,
    ) -> Result<(), CoreError> {
        if !cfg!(target_os = "macos") {
            return self.ensure_offline_start_current(epoch).await;
        }
        if self.ensure_start_not_cancelled(epoch).is_ok() {
            return Ok(());
        }
        // Keep the accepted lease available to the waiting Stop and its worker.
        // A late native Start can still finish after a busy helper rejects close.
        if let Err(error) = self.tunnel.stop().await {
            let mut state = self.state.lock().await;
            if state
                .connection
                .as_ref()
                .is_some_and(|current| same_local_recovery_execution(current, connection))
            {
                state.phase = Phase::Stopping;
                self.pending_compensation_stop_identity(
                    &connection.lease_id,
                    true,
                    None,
                    connection.session_id.as_deref(),
                )?;
            } else if state.connection.is_none() {
                state.phase = Phase::Error;
            }
            return Err(error.into());
        }
        Err(CoreError::StartCancelled)
    }

    async fn publish_local_recovery_phase(
        &self,
        cancel_epoch: crate::StartCancellationEpoch,
        phase: Phase,
        connection: &Connection,
    ) -> Result<(), CoreError> {
        let mut state = self.state.lock().await;
        if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            drop(state);
            return self
                .ensure_restarted_tunnel_current(cancel_epoch, connection)
                .await;
        }
        if !state
            .connection
            .as_ref()
            .is_some_and(|current| same_local_recovery_execution(current, connection))
        {
            return Err(CoreError::StartCancelled);
        }
        // Bootstrap may have enriched this same execution since it was
        // captured. Change only its phase, not its newer observed metadata.
        state.phase = phase;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn stop_singleton_for_wake(
        &self,
        epoch: StartCancellationEpoch,
        wake: &MacosStartWake,
    ) -> Result<(), TunnelError> {
        let guard = self
            .stalled_start_guard(epoch, Some(wake))
            .with_cancellation(self.desktop_epoch_cancelled(epoch));
        self.tunnel.stop_if_unowned_guarded(guard).await
    }

    async fn stop_for_local_restart(
        &self,
        connection: &Connection,
        epoch: StartCancellationEpoch,
        retained_protection: bool,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<Option<Result<(), nelomai_client_tunnel::TunnelError>>, CoreError> {
        let state = self.state.lock().await;
        let mut running = self.split_tunnel_options.lock().await;
        self.ensure_start_not_cancelled(epoch)?;
        if !can_apply_local_split_policy(state.phase, retained_protection)
            || !state
                .connection
                .as_ref()
                .is_some_and(|current| same_local_recovery_execution(current, connection))
        {
            return Err(CoreError::StartCancelled);
        }
        if !allowed() {
            return Ok(None);
        }
        #[cfg(target_os = "macos")]
        let was_confirmed = running.is_confirmed_for(&connection.lease_id, epoch);
        // Stop may commit even if the caller loses its reply. Keep the recipe,
        // but retire its attestation across that ambiguous dispatch window.
        running.native_confirmed = false;
        running.windows_refresh_base = None;
        #[cfg(not(target_os = "android"))]
        self.foreground_sequence
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(running);
        drop(state);
        #[cfg(target_os = "macos")]
        if let Some(wake) = wake_scope {
            let result = self.stop_singleton_for_wake(epoch, wake).await;
            if matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED)
            {
                // Native proved that no Stop was sent. A newer lease or a user
                // Stop still owns its own state and may not inherit this proof.
                if was_confirmed {
                    let state = self.state.lock().await;
                    let mut running = self.split_tunnel_options.lock().await;
                    if self.ensure_start_not_cancelled(epoch).is_ok()
                        && state.phase == Phase::Connected
                        && state.connection.as_ref().is_some_and(|current| {
                            same_local_recovery_execution(current, connection)
                        })
                        && running.is_available_for(&connection.lease_id, epoch)
                    {
                        running.native_confirmed = true;
                    }
                }
                return Ok(None);
            }
            return Ok(Some(result));
        }
        Ok(Some(self.tunnel.stop_for_restart().await))
    }

    async fn publish_recovered_split_tunnel_state(
        &self,
        cancel_epoch: crate::StartCancellationEpoch,
        connection: &Connection,
        (options, network): (&TunnelOptions, RestartNetwork<'_>),
        allowed: &(impl Fn() -> bool + Sync),
        may_publish: impl Fn(Phase) -> bool + Send,
        _connection_guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(), CoreError> {
        let mut state = self.state.lock().await;
        let mut running = self.split_tunnel_options.lock().await;
        let mut detector = match network {
            RestartNetwork::Observed(_) => Some(self.physical_network_change.lock().await),
            RestartNetwork::Keep => None,
        };
        if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
            drop(detector);
            drop(running);
            drop(state);
            return self
                .ensure_restarted_tunnel_current(cancel_epoch, connection)
                .await;
        }
        if !may_publish(state.phase)
            || !state
                .connection
                .as_ref()
                .is_some_and(|current| same_local_recovery_execution(current, connection))
        {
            let rejected_state = state.clone();
            drop(detector);
            drop(running);
            drop(state);
            // This operation still holds the connection gate, so another Core
            // Start cannot have replaced its dispatched transport. Independent
            // native owners are fenced again when executing legacy-only Stop.
            let cleanup = self.tunnel.stop_if_unowned().await;
            if cleanup.is_err()
                && self
                    .tunnel
                    .owns_redundant_session()
                    .await
                    .is_ok_and(|owned| owned)
            {
                return Err(CoreError::StartCancelled);
            }
            let mut state = self.state.lock().await;
            *self.split_tunnel_options.lock().await = RunningSplitTunnelOptions::default();
            // Preserve newer metadata and a concurrent Stop's presentation.
            if self.ensure_start_not_cancelled(cancel_epoch).is_ok()
                && *state == rejected_state
                && matches!(
                    state.phase,
                    Phase::Ready | Phase::Connected | Phase::Connecting | Phase::Stopping
                )
            {
                state.phase = if cleanup.is_ok() {
                    Phase::Stopping
                } else {
                    Phase::Error
                };
            }
            cleanup.map_err(CoreError::from)?;
            return Err(CoreError::StartCancelled);
        }
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // Only a successful native restart attests to the exact dispatched
        // options. Publish that attestation with the same owner/generation.
        if let (Some(detector), RestartNetwork::Observed(fingerprint)) = (&mut detector, network) {
            match fingerprint {
                Some(sample) => detector.mark_applied(sample.to_owned()),
                None if physical_network_tracking_active(options) => {
                    detector.require_revalidation()
                }
                None => detector.reset(),
            }
        }
        *running = RunningSplitTunnelOptions::confirmed(
            options.clone(),
            &connection.lease_id,
            cancel_epoch,
        );
        state.phase = Phase::Connected;
        Ok(())
    }

    async fn retire_split_tunnel_confirmation(
        &self,
        connection: &Connection,
        cancel_epoch: crate::StartCancellationEpoch,
        retained_protection: bool,
    ) -> Result<(), CoreError> {
        let state = self.state.lock().await;
        let mut running = self.split_tunnel_options.lock().await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !can_apply_local_split_policy(state.phase, retained_protection)
            || !state
                .connection
                .as_ref()
                .is_some_and(|current| same_local_recovery_execution(current, connection))
        {
            return Err(CoreError::StartCancelled);
        }
        // Once native replacement begins, the previous instance may be gone.
        // Keep its options for retry, but only success can confirm them again.
        running.native_confirmed = false;
        Ok(())
    }

    pub async fn split_tunnel_settings_require_reconnect(
        &self,
        request: &SplitTunnelSettingsUpdate,
    ) -> Result<bool, CoreError> {
        let current = {
            let state = self.state.lock().await;
            (state.phase == Phase::Connected)
                .then(|| state.connection.clone())
                .flatten()
        };
        let Some(connection) = current else {
            return Ok(false);
        };
        let capabilities = self.tunnel.capabilities().await?;
        // These Android versions ignore split options at the native boundary;
        // preference changes cannot require replacement of the live tunnel.
        if capabilities.platform == TunnelPlatform::Android
            && capabilities
                .android_api_level
                .is_some_and(|level| level <= 32)
        {
            return Ok(false);
        }
        #[cfg(not(target_os = "android"))]
        if self.split_killswitch_may_be_enforced().await
            || self.tunnel.desktop_live_split_supported().await?
        {
            return Ok(false);
        }
        let running = self.split_tunnel_options.lock().await.clone();
        let confirmed = running.is_confirmed_for(
            &connection.lease_id,
            crate::StartCancellationEpoch(
                self.start_cancel_epoch
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
        );
        if confirmed
            && capabilities.platform == TunnelPlatform::Windows
            && running.options.policy_hash.is_none()
            && running.options.exclude_local_networks
        {
            // An ordinary Windows session started with LAN-only defaults defers
            // the first policy until the next explicit Start.
            return Ok(false);
        }
        // A stored working hash is not an attestation of an independently
        // started Android tunnel. A save may require a replacement even when
        // the request is identical to the cache, so obtain confirmation first.
        if capabilities.platform == TunnelPlatform::Android && !confirmed {
            return Ok(true);
        }
        #[cfg(not(target_os = "android"))]
        if matches!(
            capabilities.platform,
            TunnelPlatform::Macos | TunnelPlatform::Linux | TunnelPlatform::Windows
        ) && self.load_runtime()?.desktop_redundancy.is_some()
        {
            return Ok(false); // Retained pairs replace routes in place.
        }
        let stored = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let Some(policy) = stored.cached_policy.as_ref().filter(|policy| {
            !policy_is_superseded(&stored, policy) && validate_split_tunnel_policy(policy).is_ok()
        }) else {
            // An ordinary Save can return a new plan that requires Stop/Start.
            return Ok(true);
        };
        let packages = self
            .split_tunnel_packages
            .read()
            .map(|packages| packages.clone())
            .unwrap_or_default();
        // Compare using last-good addresses for exactly the domains still in
        // the policy. Preflight is observational and must not perform DNS I/O.
        let resolved_domains = policy
            .address_rules
            .iter()
            .filter(|rule| rule.kind == SplitTunnelAddressRuleKind::Domain)
            .flat_map(|rule| {
                stored
                    .domain_resolutions
                    .iter()
                    .filter(move |item| item.domain == rule.value)
            })
            .flat_map(|item| item.ipv4_cidrs.iter().cloned())
            .collect::<Vec<_>>();
        let current = EffectiveSplitTunnelPolicy::build_with_resolved_domains(
            policy,
            &packages,
            capabilities,
            connection.layer,
            connection.route_mode,
            &resolved_domains,
        )
        .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))?;
        let mut proposed = policy.clone();
        proposed.mode = request.mode;
        proposed.exclude_local_networks = request.exclude_local_networks;
        proposed.selected_packages = request
            .selected_packages
            .iter()
            .map(|package| package.package_id.clone())
            .collect();
        let proposed = EffectiveSplitTunnelPolicy::build_with_resolved_domains(
            &proposed,
            &packages,
            capabilities,
            connection.layer,
            connection.route_mode,
            &resolved_domains,
        )
        .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))?;
        let current = if confirmed {
            &running.options
        } else {
            &current.options
        };
        Ok(!current.has_same_effective_routes(&proposed.options))
    }

    pub async fn reset_split_tunnel_state(&self) -> Result<(), CoreError> {
        let _guard = self.split_tunnel_gate.lock().await;
        self.split_tunnel_store
            .delete()
            .map_err(|_| CoreError::Storage)?;
        if let Ok(mut packages) = self.split_tunnel_packages.write() {
            packages.clear();
        }
        *self.split_tunnel_options.lock().await = RunningSplitTunnelOptions::default();
        self.clear_all_split_tunnel_warnings().await;
        self.physical_network_change.lock().await.reset();
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    pub(crate) async fn refresh_retained_split_tunnel<F, Fut>(
        &self,
        state: &mut StoredSplitTunnelState,
        now_unix: i64,
        resolver: F,
        source: RetainedRefresh<'_>,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>, CoreError>
    where
        F: Fn(String) -> Fut + Clone,
        Fut: Future<Output = Option<Vec<String>>>,
    {
        use crate::desktop_redundancy;
        use nelomai_client_tunnel::redundancy::{protocol::Command, session::SessionPhase};
        let stored = self.load_runtime()?;
        let Some(pair) = stored.desktop_redundancy.as_ref() else {
            return Ok(None);
        };
        let Some(policy) = state.cached_policy.clone() else {
            return Ok(None);
        };
        let (observation, explicit_apply, cancel) = match source {
            RetainedRefresh::Tick(snapshot, epoch) => (Some(snapshot), None, epoch),
            RetainedRefresh::Cached(epoch) => (None, None, epoch),
            RetainedRefresh::Apply(mode, epoch) => (None, Some(mode), epoch),
        };
        let force = explicit_apply.is_some();
        let revision = policy_revision(&policy);
        let policy_changed = state.working_policy_hash.as_deref()
            != Some(policy.policy_hash.as_str())
            || state.working_policy_revision.as_ref() != Some(&revision);
        let refresh_domains = policy.enabled
            && policy
                .address_rules
                .iter()
                .any(|rule| rule.kind == SplitTunnelAddressRuleKind::Domain);
        if pair.stop.is_some()
            || stored.pending_compensation_stop.is_some()
            || policy_is_superseded(state, &policy)
            || (!force && !policy_changed && !refresh_domains)
        {
            return Ok(None);
        }
        let check = || self.ensure_start_not_cancelled(cancel);
        let capabilities = self
            .await_while_current(self.tunnel.capabilities(), check)
            .await??;
        if !matches!(
            capabilities.platform,
            TunnelPlatform::Windows | TunnelPlatform::Macos | TunnelPlatform::Linux
        ) {
            return Ok(None);
        }
        let unix_desktop = matches!(
            capabilities.platform,
            TunnelPlatform::Macos | TunnelPlatform::Linux
        );
        if observation.is_some() && revision_poll_due(state, now_unix) {
            return Ok(None);
        }
        let apply_pending_policy = !force && policy_changed;
        let refresh_due = if apply_pending_policy {
            policy_retry_due(state, &policy, now_unix)
        } else {
            refresh_domains
        };
        if !force && !refresh_due {
            return Ok(None);
        }
        self.ensure_start_not_cancelled(cancel)?;
        let snapshot = match observation {
            Some(value) => value.clone(),
            None => {
                let _writer = self
                    .await_while_current(self.connection_gate.lock(), check)
                    .await?;
                self.await_while_current(
                    self.tunnel.desktop_redundancy_command(Command::Status {
                        scope: desktop_redundancy::scope(pair, stored.slot)?,
                    }),
                    check,
                )
                .await??
            }
        };
        desktop_redundancy::validate_snapshot(pair, stored.slot, &snapshot)?;
        if snapshot.session.phase != SessionPhase::Running
            || !snapshot.session.role_confirmed
            || snapshot.stalled
            || snapshot.cleanup_pending
            || snapshot.retirement_pending
        {
            return Ok(None);
        }
        let context = DesktopDomainRefresh {
            scope: snapshot.session.scope.clone(),
            role: snapshot.session.role_generation,
            network: snapshot.session.network_epoch,
            membership: snapshot.session.membership_generation,
            policy: policy.policy_hash.clone(),
            revision,
            next_attempt: now_unix.saturating_add(DOMAIN_REFRESH_SECONDS),
        };
        let previous_context = self.desktop_domain_refresh.lock().await.clone();
        let same_context = previous_context.as_ref().is_some_and(|old| {
            old.scope == context.scope
                && old.role == context.role
                && old.network == context.network
                && old.membership == context.membership
                && old.policy == context.policy
                && old.revision == context.revision
        });
        if !force
            && same_context
            && previous_context
                .as_ref()
                .is_some_and(|old| now_unix < old.next_attempt)
        {
            return Ok(None);
        }
        let access = self.access_snapshot().await;
        if !allowed() {
            return Ok(None);
        }
        let access = access?;
        if stored.auth_scope.as_ref()
            != Some(&nelomai_client_storage::RuntimeAuthScope {
                auth_epoch: access.auth_epoch(),
                family: access.family().into(),
                identity: access.identity().clone(),
            })
        {
            return Err(CoreError::Storage);
        }
        let active = capabilities.address_split_tunnel
            && split_tunnel_active(SplitTunnelContext {
                global_enabled: policy.enabled,
                platform: capabilities.platform,
                android_api_level: capabilities.android_api_level,
                layer: pair.connection.layer,
                route_mode: pair.connection.route_mode,
            });
        let mut resolved_state = state.clone();
        let resolved = if active {
            let Ok(resolved) = self
                .await_while_current(
                    resolve_policy_domains_with(
                        &policy,
                        &mut resolved_state,
                        now_unix,
                        explicit_apply.unwrap_or(DomainResolutionMode::Refresh),
                        resolver,
                    ),
                    check,
                )
                .await
            else {
                // The caller still owns its offline/skip outcome on a normal Stop.
                return Ok(None);
            };
            resolved
        } else {
            resolved_state.domain_resolutions.clear();
            DomainResolutionOutcome {
                ipv4_cidrs: Vec::new(),
                had_failures: false,
                missing_cache: false,
            }
        };
        let Ok(_writer) = self
            .await_while_current(self.connection_gate.lock(), check)
            .await
        else {
            return Ok(None);
        };
        let current = self.load_runtime()?;
        let current_policy = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        if self.ensure_start_not_cancelled(cancel).is_err()
            || current.auth_scope != stored.auth_scope
            || current.desktop_redundancy != stored.desktop_redundancy
            || current.pending_compensation_stop.is_some()
            || current_policy.cached_policy.as_ref() != Some(&policy)
            || policy_is_superseded(&current_policy, &policy)
        {
            return Ok(None);
        }
        let fresh = self
            .await_while_current(
                self.tunnel.desktop_redundancy_command(Command::Status {
                    scope: snapshot.session.scope.clone(),
                }),
                check,
            )
            .await??;
        if !allowed() || fresh != snapshot {
            return Ok(None);
        }
        if unix_desktop {
            self.update_domain_resolution_warning(&resolved).await;
        }
        if resolved.missing_cache {
            let mut refresh = self.desktop_domain_refresh.lock().await;
            if !allowed() {
                return Ok(None);
            }
            *refresh = Some(context);
            return Err(CoreError::SplitTunnel(
                "split_tunnel_domain_resolution_unavailable".into(),
            ));
        }
        let packages = self
            .split_tunnel_packages
            .read()
            .map(|p| p.clone())
            .unwrap_or_default();
        let mut options = self.with_dns_servers(
            EffectiveSplitTunnelPolicy::build_with_resolved_domains(
                &policy,
                &packages,
                capabilities,
                pair.connection.layer,
                pair.connection.route_mode,
                &resolved.ipv4_cidrs,
            )
            .map_err(|e| CoreError::SplitTunnel(e.stable_code().into()))?
            .options,
        );
        // Bootstrap can invalidate the receipt independently of connection_gate.
        // Keep validation and dispatch preparation under the same options lock.
        let mut running = self.split_tunnel_options.lock().await;
        let previous = running.clone();
        let base = previous.windows_refresh_base.as_deref();
        let same_pair = previous.has_pair_recipe_for(
            &pair.connection.lease_id,
            pair.session
                .standby
                .as_ref()
                .map(|member| member.connection.lease_id.as_str()),
            &fresh.session.scope,
            cancel,
        );
        let confirmed = previous.native_confirmed && same_pair;
        let retain_windows_answers = capabilities.platform == TunnelPlatform::Windows
            && previous.options.policy_hash == options.policy_hash
            && same_pair
            && (previous.native_confirmed
                || base.is_some_and(|base| base.session == fresh.session));
        // Unix uses the per-domain result above: fresh answers replace the
        // old addresses while failed lookups keep their last good answers.
        if retain_windows_answers {
            let mut retained = previous.options.excluded_ipv4_cidrs.clone();
            let mut seen = retained.iter().cloned().collect::<HashSet<_>>();
            for cidr in &options.excluded_ipv4_cidrs {
                if retained.len() >= MAX_IPV4_CIDRS {
                    break;
                }
                if seen.insert(cidr.clone()) {
                    retained.push(cidr.clone());
                }
            }
            retained.sort();
            options.excluded_ipv4_cidrs = retained;
            options
                .validate()
                .map_err(|e| CoreError::SplitTunnel(e.stable_code().into()))?;
        }
        let pending_result = apply_pending_policy
            .then(|| applied_policy_result(&policy, now_unix))
            .transpose()?;
        let mut refresh = self.desktop_domain_refresh.lock().await;
        if !allowed() {
            return Ok(None);
        }
        *refresh = Some(context);
        drop(refresh);
        let (updated, mut running) = if confirmed
            && previous.options.has_same_effective_routes(&options)
        {
            (fresh, running)
        } else {
            // Native may commit before its reply is lost or this wait is cancelled.
            // Keep the restart recipe, but require a fresh exact ACK after dispatch.
            running.windows_refresh_base = retain_windows_answers.then(|| Box::new(fresh.clone()));
            running.native_confirmed = false;
            drop(running);
            let command = Command::RefreshSplitTunnel {
                scope: fresh.session.scope.clone(),
                expected_revision: fresh.session.local_revision,
                expected_network_epoch: fresh.session.network_epoch,
                expected_role_generation: fresh.session.role_generation,
                expected_membership_generation: fresh.session.membership_generation,
                options: DesktopTunnelOptions::from_tunnel_options(&options),
            };
            #[cfg(target_os = "macos")]
            let result = if let Some(scope) = wake_scope {
                let guard = self
                    .stalled_start_guard(cancel, Some(scope))
                    .with_cancellation(self.desktop_epoch_cancelled(cancel));
                self.tunnel
                    .desktop_redundancy_command_guarded(command, guard)
                    .await
            } else {
                self.tunnel.desktop_redundancy_command(command).await
            };
            #[cfg(not(target_os = "macos"))]
            let result = self.tunnel.desktop_redundancy_command(command).await;
            #[cfg(target_os = "macos")]
            if wake_scope.is_some()
                && matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED)
            {
                // The transport proves that it did not submit this mutation.
                // Keep the old instance's attestation and its original retry window.
                let mut running = self.split_tunnel_options.lock().await;
                if self.ensure_start_not_cancelled(cancel).is_ok()
                    && previous.is_confirmed_for(&pair.connection.lease_id, cancel)
                    && running.is_available_for(&pair.connection.lease_id, cancel)
                {
                    running.native_confirmed = true;
                }
                *self.desktop_domain_refresh.lock().await = previous_context;
                return Ok(None);
            }
            let updated = result?;
            let mut expected = fresh;
            expected.session.local_revision = expected
                .session
                .local_revision
                .checked_add(1)
                .ok_or(CoreError::Storage)?;
            if updated != expected {
                return Err(CoreError::Tunnel("split_tunnel_refresh_unconfirmed".into()));
            }
            (updated, self.split_tunnel_options.lock().await)
        };
        self.ensure_start_not_cancelled(cancel)?;
        let mut applied =
            RunningSplitTunnelOptions::confirmed(options, &pair.connection.lease_id, cancel);
        if capabilities.platform == TunnelPlatform::Windows {
            applied.windows_refresh_base = Some(Box::new(updated.clone()));
        }
        *running = applied;
        drop(running);
        record_working_policy(state, &policy);
        state.domain_resolutions = resolved_state.domain_resolutions;
        if let Some(result) = pending_result {
            // Both background callers persist the result with the working hash.
            clear_policy_failure(state);
            state.pending_apply_results.push(result);
        }
        Ok(Some(updated))
    }

    async fn tracks_split_tunnel_revisions(
        &self,
        state: &StoredSplitTunnelState,
    ) -> Result<bool, CoreError> {
        if state.observed_panel_revision.is_some() {
            return Ok(true);
        }
        #[cfg(target_os = "android")]
        return Ok(false);
        #[cfg(not(target_os = "android"))]
        Ok(match self.tunnel.capabilities().await?.platform {
            TunnelPlatform::Macos | TunnelPlatform::Linux => true,
            TunnelPlatform::Windows => self.load_runtime()?.desktop_redundancy.is_some(),
            _ => false,
        })
    }

    pub async fn synchronize_split_tunnel(
        &self,
        now_unix: i64,
        force_full: bool,
    ) -> Result<SplitTunnelSyncOutcome, CoreError> {
        self.synchronize_split_tunnel_guarded(now_unix, force_full, &|| true)
            .await
    }

    pub async fn synchronize_split_tunnel_guarded(
        &self,
        now_unix: i64,
        force_full: bool,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<SplitTunnelSyncOutcome, CoreError> {
        self.synchronize_split_tunnel_with_resolver_guarded(
            now_unix,
            force_full,
            false,
            resolve_domain_ipv4,
            allowed,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    #[cfg(target_os = "macos")]
    pub async fn synchronize_split_tunnel_for_wake(
        &self,
        now_unix: i64,
        retry_revision: bool,
        wake_stamp: Option<i64>,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<SplitTunnelSyncOutcome, CoreError> {
        let scope = MacosStartWake::new(wake_stamp, allowed);
        self.synchronize_split_tunnel_with_resolver_guarded(
            now_unix,
            false,
            retry_revision,
            resolve_domain_ipv4,
            &|| (scope.allowed)(),
            Some(&scope),
        )
        .await
    }

    pub async fn retry_split_tunnel_revision_guarded(
        &self,
        now_unix: i64,
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<SplitTunnelSyncOutcome, CoreError> {
        self.synchronize_split_tunnel_with_resolver_guarded(
            now_unix,
            false,
            true,
            resolve_domain_ipv4,
            allowed,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn synchronize_split_tunnel_with_resolver<F, Fut>(
        &self,
        now_unix: i64,
        force_full: bool,
        resolver: F,
    ) -> Result<SplitTunnelSyncOutcome, CoreError>
    where
        F: Fn(String) -> Fut + Clone,
        Fut: Future<Output = Option<Vec<String>>>,
    {
        self.synchronize_split_tunnel_with_resolver_guarded(
            now_unix,
            force_full,
            false,
            resolver,
            &|| true,
            #[cfg(target_os = "macos")]
            None,
        )
        .await
    }

    async fn synchronize_split_tunnel_with_resolver_guarded<F, Fut>(
        &self,
        now_unix: i64,
        force_full: bool,
        retry_revision: bool,
        resolver: F,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<SplitTunnelSyncOutcome, CoreError>
    where
        F: Fn(String) -> Fut + Clone,
        Fut: Future<Output = Option<Vec<String>>>,
    {
        let epochs = self.address_edit_epochs();
        let _guard = self.split_tunnel_gate.lock().await;
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        self.ensure_address_edit_runtime_current(&epochs)?;
        if self.logout_recovery_pending() {
            return Err(CoreError::StartCancelled);
        }
        let still_current =
            || allowed() && self.ensure_address_edit_runtime_current(&epochs).is_ok();
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let revision_check_due =
            force_full || retry_revision || revision_poll_due(&state, now_unix);
        if !revision_check_due {
            let refreshed = self
                .refresh_cached_split_tunnel(
                    &mut state,
                    now_unix,
                    resolver,
                    &epochs,
                    allowed,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                )
                .await?;
            return Ok(if refreshed {
                SplitTunnelSyncOutcome::Updated { reconnected: false }
            } else {
                SplitTunnelSyncOutcome::Skipped
            });
        }

        // A due revision check takes precedence over installing cached exclusions.
        let access = self.access_snapshot().await;
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        let mut access_token = access?;
        let revision = self
            .request_split_tunnel_revision(&mut access_token, allowed, &epochs)
            .await;
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        let revision = match revision {
            Ok(revision) => revision,
            Err(CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable)) => {
                self.flush_pending_apply_results(
                    &mut access_token,
                    &mut state,
                    &still_current,
                    None,
                )
                .await;
                self.ensure_address_edit_runtime_current(&epochs)?;
                if !allowed() {
                    self.split_tunnel_store
                        .save(&state)
                        .map_err(|_| CoreError::Storage)?;
                    return Ok(SplitTunnelSyncOutcome::Skipped);
                }
                state.last_revision_check_unix = Some(now_unix);
                return self
                    .finish_offline_split_tunnel_sync(
                        &mut state,
                        now_unix,
                        Some(resolver),
                        &epochs,
                        allowed,
                        #[cfg(target_os = "macos")]
                        wake_scope,
                    )
                    .await;
            }
            Err(error) => return Err(error),
        };

        let track_revision = self
            .await_while_current(self.tracks_split_tunnel_revisions(&state), || {
                self.ensure_address_edit_runtime_current(&epochs)
            })
            .await??;
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        self.ensure_address_edit_runtime_current(&epochs)?;
        let observed_changed = track_revision && observe_panel_revision(&mut state, &revision);
        let cached_superseded = state
            .cached_policy
            .as_ref()
            .is_some_and(|policy| policy_is_superseded(&state, policy));
        if observed_changed && cached_superseded {
            // Retain evidence against the old cache even if loading the new
            // policy fails or the process exits during the request.
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
        }
        let force_revision_changed = revision.force_revision > state.last_seen_force_revision;
        let address_revision_changed =
            revision.address_revision != state.last_seen_address_revision;
        let full_sync_due = force_full
            || state.cached_policy.is_none()
            || cached_superseded
            || state
                .last_full_sync_unix
                .is_none_or(|last| now_unix.saturating_sub(last) >= FULL_SYNC_SECONDS)
            || state.cached_policy.as_ref().is_some_and(|policy| {
                policy.revision != revision.revision || policy.enabled != revision.enabled
            })
            || force_revision_changed
            || address_revision_changed;
        let (refreshed, refresh_error) = if full_sync_due {
            (false, None)
        } else {
            match self
                .refresh_cached_split_tunnel(
                    &mut state,
                    now_unix,
                    resolver.clone(),
                    &epochs,
                    allowed,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                )
                .await
            {
                Ok(refreshed) => (refreshed, None),
                Err(error @ (CoreError::SplitTunnel(_) | CoreError::Tunnel(_))) => {
                    (false, Some(error))
                }
                Err(error) => return Err(error),
            }
        };
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        self.flush_pending_apply_results(&mut access_token, &mut state, &still_current, None)
            .await;
        self.ensure_address_edit_runtime_current(&epochs)?;
        if !allowed() {
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        state.last_revision_check_unix = Some(now_unix);
        if !full_sync_due {
            state.last_seen_force_revision = revision.force_revision;
            state.last_seen_address_revision = revision.address_revision;
            let needs_retry = state.cached_policy.as_ref().is_some_and(|policy| {
                policy_application_pending(&state, policy)
                    && policy_retry_due(&state, policy, now_unix)
            }) && (self.killswitch_requested()
                || self.connected_connection().await.is_some());
            if let Some(policy) = (needs_retry
                && self.ensure_start_not_cancelled(epochs.start).is_ok())
            .then(|| state.cached_policy.clone())
            .flatten()
            {
                let outcome = Box::pin(self.apply_policy_if_connected(
                    &policy,
                    &mut state,
                    &mut access_token,
                    PolicyApplyContext {
                        now_unix,
                        domain_resolution: DomainResolutionMode::Refresh,
                        cancel_epoch: epochs.start,
                    },
                    &still_current,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                ))
                .await?;
                if outcome.retry_revision(allowed) {
                    state.last_revision_check_unix = None;
                }
                self.split_tunnel_store
                    .save(&state)
                    .map_err(|_| CoreError::Storage)?;
                return Ok(SplitTunnelSyncOutcome::Updated {
                    reconnected: outcome.reconnected(),
                });
            }
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
            if let Some(error) = refresh_error {
                return Err(error);
            }
            if state.cached_policy.as_ref().is_none_or(|policy| {
                state.working_policy_hash.as_deref() == Some(policy.policy_hash.as_str())
            }) {
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Sync)
                    .await;
            }
            return Ok(if refreshed {
                SplitTunnelSyncOutcome::Updated { reconnected: false }
            } else {
                SplitTunnelSyncOutcome::Unchanged
            });
        }

        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        let policy = self
            .request_split_tunnel_policy(&mut access_token, allowed, &epochs)
            .await;
        if !allowed() {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        let policy = match policy {
            Ok(policy) => policy,
            Err(CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable)) => {
                return self
                    .finish_offline_split_tunnel_sync(
                        &mut state,
                        now_unix,
                        Some(resolver),
                        &epochs,
                        allowed,
                        #[cfg(target_os = "macos")]
                        wake_scope,
                    )
                    .await;
            }
            Err(error) => return Err(error),
        };
        self.ensure_address_edit_runtime_current(&epochs)?;
        if let Err(error) = validate_split_tunnel_policy(&policy) {
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
            self.set_split_tunnel_warning(SplitTunnelWarningKind::Sync, error.stable_code())
                .await;
            return Ok(SplitTunnelSyncOutcome::UnsupportedPolicy);
        }
        if policy_is_superseded(&state, &policy) {
            return self
                .finish_offline_split_tunnel_sync(
                    &mut state,
                    now_unix,
                    None::<F>,
                    &epochs,
                    allowed,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                )
                .await;
        }

        let changed = state
            .cached_policy
            .as_ref()
            .is_none_or(|cached| cached.policy_hash != policy.policy_hash);
        remember_previous_working_policy(&mut state);
        update_policy_retry(&mut state, &policy);
        if state.observed_panel_revision.is_some() {
            observe_panel_revision(&mut state, &policy_revision(&policy));
        }
        state.cached_policy = Some(policy.clone());
        state.last_full_sync_unix = Some(now_unix);
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)?;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Sync)
            .await;
        let needs_apply = force_full
            || force_revision_changed
            || changed
            || policy_application_pending(&state, &policy)
            || policy
                .address_rules
                .iter()
                .any(|rule| rule.kind == SplitTunnelAddressRuleKind::Domain);
        let outcome = if needs_apply && self.ensure_start_not_cancelled(epochs.start).is_ok() {
            // The refresh scheduler keeps a policy snapshot across awaits.
            // Heap-allocate the nested apply and rollback state.
            Box::pin(self.apply_policy_if_connected(
                &policy,
                &mut state,
                &mut access_token,
                PolicyApplyContext {
                    now_unix,
                    domain_resolution: DomainResolutionMode::Refresh,
                    cancel_epoch: epochs.start,
                },
                &still_current,
                #[cfg(target_os = "macos")]
                wake_scope,
            ))
            .await?
        } else {
            ConnectedPolicyApplyOutcome::Unchanged
        };
        if outcome.retry_revision(allowed) {
            state.last_revision_check_unix = None;
        } else {
            state.last_seen_force_revision = revision.force_revision.max(policy.force_revision);
            state.last_seen_address_revision =
                revision.address_revision.max(policy.address_revision);
        }
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)?;
        Ok(SplitTunnelSyncOutcome::Updated {
            reconnected: outcome.reconnected(),
        })
    }

    async fn refresh_cached_split_tunnel<F, Fut>(
        &self,
        state: &mut StoredSplitTunnelState,
        now_unix: i64,
        resolver: F,
        epochs: &AddressEditEpochs,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<bool, CoreError>
    where
        F: Fn(String) -> Fut + Clone,
        Fut: Future<Output = Option<Vec<String>>>,
    {
        self.ensure_address_edit_runtime_current(epochs)?;
        if !allowed() || self.ensure_start_not_cancelled(epochs.start).is_err() {
            return Ok(false);
        }
        #[cfg(not(target_os = "android"))]
        let refreshed = self
            .refresh_retained_split_tunnel(
                state,
                now_unix,
                resolver,
                RetainedRefresh::Cached(epochs.start),
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await?
            .is_some();
        #[cfg(target_os = "android")]
        let refreshed = {
            let _ = (now_unix, resolver);
            false
        };
        if refreshed {
            self.ensure_address_edit_runtime_current(epochs)?;
            self.split_tunnel_store
                .save(state)
                .map_err(|_| CoreError::Storage)?;
        }
        Ok(refreshed)
    }

    async fn finish_offline_split_tunnel_sync<F, Fut>(
        &self,
        state: &mut StoredSplitTunnelState,
        now_unix: i64,
        resolver: Option<F>,
        epochs: &AddressEditEpochs,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<SplitTunnelSyncOutcome, CoreError>
    where
        F: Fn(String) -> Fut + Clone,
        Fut: Future<Output = Option<Vec<String>>>,
    {
        if let Some(resolver) = resolver {
            match self
                .refresh_cached_split_tunnel(
                    state,
                    now_unix,
                    resolver,
                    epochs,
                    allowed,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                )
                .await
            {
                Ok(_)
                | Err(CoreError::SplitTunnel(_) | CoreError::Tunnel(_))
                | Err(CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable)) => {}
                Err(error) => return Err(error),
            }
        }
        self.ensure_address_edit_runtime_current(epochs)?;
        let deferred = !allowed();
        if deferred {
            state.last_revision_check_unix = None;
        }
        self.split_tunnel_store
            .save(state)
            .map_err(|_| CoreError::Storage)?;
        if deferred {
            return Ok(SplitTunnelSyncOutcome::Skipped);
        }
        self.set_split_tunnel_warning(SplitTunnelWarningKind::Sync, "split_tunnel_cached_offline")
            .await;
        Ok(SplitTunnelSyncOutcome::CachedOffline)
    }

    pub async fn save_split_tunnel_settings(
        &self,
        request: &SplitTunnelSettingsUpdate,
        now_unix: i64,
    ) -> Result<SplitTunnelPolicy, CoreError> {
        let _guard = self.split_tunnel_gate.lock().await;
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let track_revision = self.tracks_split_tunnel_revisions(&state).await?;
        let mut access_token = self.access_snapshot().await?;
        self.flush_pending_apply_results(&mut access_token, &mut state, &|| true, None)
            .await;
        let policy = self
            .request_split_tunnel_settings(&mut access_token, request)
            .await?;
        validate_split_tunnel_policy(&policy)
            .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))?;
        if policy_is_superseded(&state, &policy) {
            return Err(CoreError::SplitTunnel("split_tunnel_cached_offline".into()));
        }
        let changed = state
            .cached_policy
            .as_ref()
            .is_none_or(|cached| cached.policy_hash != policy.policy_hash);
        remember_previous_working_policy(&mut state);
        update_policy_retry(&mut state, &policy);
        if track_revision {
            observe_panel_revision(&mut state, &policy_revision(&policy));
        }
        state.cached_policy = Some(policy.clone());
        state.last_full_sync_unix = Some(now_unix);
        state.last_revision_check_unix = Some(now_unix);
        state.last_seen_force_revision = policy.force_revision;
        state.last_seen_address_revision = policy.address_revision;
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)?;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Sync)
            .await;
        let needs_apply = changed
            || state.working_policy_hash.as_deref() != Some(policy.policy_hash.as_str())
            // Explicit Save must check the live plan even when the cache and
            // working hash agree: both can predate a native background Start.
            || self.state.lock().await.phase == Phase::Connected
            || self.killswitch_requested()
            || self.tunnel.retains_protection().await?;
        let outcome = if needs_apply {
            // Settings preflight compares cached domain addresses. Refreshing
            // them here could introduce an unconfirmed route replacement.
            self.apply_policy_if_connected(
                &policy,
                &mut state,
                &mut access_token,
                PolicyApplyContext {
                    now_unix,
                    domain_resolution: DomainResolutionMode::CachedOnly,
                    cancel_epoch: self.start_cancellation_epoch(),
                },
                &|| true,
                #[cfg(target_os = "macos")]
                None,
            )
            .await?
        } else {
            ConnectedPolicyApplyOutcome::Unchanged
        };
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)?;
        if matches!(outcome, ConnectedPolicyApplyOutcome::PreparationFailed(_))
            && self.tunnel.capabilities().await?.platform == TunnelPlatform::Android
        {
            return Err(CoreError::SplitTunnel("split_tunnel_apply_failed".into()));
        }
        if let Some(code) = outcome.error_code() {
            return Err(CoreError::SplitTunnel(code.to_string()));
        }
        Ok(policy)
    }

    fn address_edit_epochs(&self) -> AddressEditEpochs {
        AddressEditEpochs {
            runtime_stop: self
                .runtime_stop_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
            start: self.start_cancellation_epoch(),
        }
    }

    fn ensure_address_edit_runtime_current(
        &self,
        epochs: &AddressEditEpochs,
    ) -> Result<(), CoreError> {
        if self
            .runtime_stop_epoch
            .load(std::sync::atomic::Ordering::SeqCst)
            != epochs.runtime_stop
        {
            return Err(CoreError::StartCancelled);
        }
        Ok(())
    }

    pub async fn add_split_tunnel_address_rule(
        &self,
        request: &SplitTunnelAddressRuleUpdate,
        now_unix: i64,
    ) -> Result<SavedSplitTunnelAddressRules, CoreError> {
        let epochs = self.address_edit_epochs();
        let _guard = self.split_tunnel_gate.lock().await;
        let normalized_request = SplitTunnelAddressRuleUpdate {
            value: normalize_address_rule_input(&request.value)
                .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))?,
            scope: request.scope,
        };
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let mut access_token = self.access_snapshot().await?;
        self.flush_pending_apply_results(&mut access_token, &mut state, &|| true, None)
            .await;
        let track_revision = self.tracks_split_tunnel_revisions(&state).await?;
        self.ensure_address_edit_runtime_current(&epochs)?;
        self.ensure_start_not_cancelled(epochs.start)?;
        let policy = self
            .request_add_split_tunnel_address_rule(&mut access_token, &normalized_request)
            .await?;
        self.apply_updated_address_rule_policy(
            policy,
            &mut state,
            &mut access_token,
            now_unix,
            track_revision,
            epochs,
        )
        .await
    }

    pub async fn remove_split_tunnel_address_rule(
        &self,
        rule_id: i64,
        scope: SplitTunnelAddressRuleScope,
        now_unix: i64,
    ) -> Result<SavedSplitTunnelAddressRules, CoreError> {
        let epochs = self.address_edit_epochs();
        let _guard = self.split_tunnel_gate.lock().await;
        if rule_id <= 0 {
            return Err(CoreError::SplitTunnel(
                SplitTunnelPolicyError::InvalidAddressRule
                    .stable_code()
                    .into(),
            ));
        }
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let mut access_token = self.access_snapshot().await?;
        self.flush_pending_apply_results(&mut access_token, &mut state, &|| true, None)
            .await;
        let track_revision = self.tracks_split_tunnel_revisions(&state).await?;
        self.ensure_address_edit_runtime_current(&epochs)?;
        self.ensure_start_not_cancelled(epochs.start)?;
        let policy = self
            .request_remove_split_tunnel_address_rule(&mut access_token, rule_id, scope)
            .await?;
        self.apply_updated_address_rule_policy(
            policy,
            &mut state,
            &mut access_token,
            now_unix,
            track_revision,
            epochs,
        )
        .await
    }

    async fn apply_updated_address_rule_policy(
        &self,
        policy: SplitTunnelPolicy,
        state: &mut StoredSplitTunnelState,
        access_token: &mut AccessSnapshot,
        now_unix: i64,
        track_revision: bool,
        epochs: AddressEditEpochs,
    ) -> Result<SavedSplitTunnelAddressRules, CoreError> {
        // A local Stop can cancel route application after the panel has
        // committed the mutation. Keep the policy for the next Start. A stop
        // from the auth owner (logout, transition, or channel loss) fences
        // the response itself, and account changes drain the split writer.
        validate_split_tunnel_policy(&policy)
            .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))?;
        if policy_is_superseded(state, &policy) {
            return Err(CoreError::SplitTunnel("split_tunnel_cached_offline".into()));
        }
        remember_previous_working_policy(state);
        update_policy_retry(state, &policy);
        if track_revision {
            observe_panel_revision(state, &policy_revision(&policy));
        }
        state.cached_policy = Some(policy.clone());
        state.last_full_sync_unix = Some(now_unix);
        state.last_revision_check_unix = Some(now_unix);
        state.last_seen_force_revision = policy.force_revision;
        state.last_seen_address_revision = policy.address_revision;
        self.ensure_address_edit_runtime_current(&epochs)?;
        self.split_tunnel_store
            .save(state)
            .map_err(|_| CoreError::Storage)?;
        let apply_issue = match self
            .apply_policy_if_connected(
                &policy,
                state,
                access_token,
                PolicyApplyContext {
                    now_unix,
                    domain_resolution: DomainResolutionMode::Refresh,
                    cancel_epoch: epochs.start,
                },
                &|| true,
                #[cfg(target_os = "macos")]
                None,
            )
            .await
        {
            Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code)) => {
                Some(CoreError::SplitTunnel(code))
            }
            Ok(ConnectedPolicyApplyOutcome::LocalOnly) => Some(CoreError::SplitTunnel(
                "split_tunnel_policy_deferred".into(),
            )),
            Ok(outcome) => outcome
                .error_code()
                .map(|code| CoreError::SplitTunnel(code.into())),
            Err(issue @ (CoreError::SplitTunnel(_) | CoreError::Tunnel(_))) => Some(issue),
            Err(error) => return Err(error),
        };
        self.ensure_start_not_cancelled(epochs.start)?;
        self.split_tunnel_store
            .save(state)
            .map_err(|_| CoreError::Storage)?;
        let warning = self.split_tunnel_warning().await;
        self.ensure_start_not_cancelled(epochs.start)?;
        Ok(SavedSplitTunnelAddressRules {
            policy,
            apply_issue,
            warning,
        })
    }

    async fn update_domain_resolution_warning(&self, outcome: &DomainResolutionOutcome) {
        if outcome.missing_cache {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Dns,
                "split_tunnel_domain_resolution_unavailable",
            )
            .await;
        } else if outcome.had_failures {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Dns,
                "split_tunnel_domain_resolution_failed",
            )
            .await;
        } else {
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Dns)
                .await;
        }
    }

    async fn effective_tunnel_options_with_state(
        &self,
        policy: &SplitTunnelPolicy,
        layer: Layer,
        route_mode: RouteMode,
        state: &mut StoredSplitTunnelState,
        now_unix: i64,
        domain_resolution: DomainResolutionMode,
    ) -> Result<(TunnelOptions, TunnelPlatform), CoreError> {
        let capabilities = self.tunnel.capabilities().await?;
        let packages = self
            .split_tunnel_packages
            .read()
            .map(|packages| packages.clone())
            .unwrap_or_default();
        let active = split_tunnel_active(SplitTunnelContext {
            global_enabled: policy.enabled,
            platform: capabilities.platform,
            android_api_level: capabilities.android_api_level,
            layer,
            route_mode,
        });
        let address_rules_active = capabilities.address_split_tunnel && active;
        let resolved_domains = if address_rules_active {
            let outcome = resolve_policy_domains(policy, state, now_unix, domain_resolution).await;
            self.update_domain_resolution_warning(&outcome).await;
            if outcome.missing_cache {
                return Err(CoreError::SplitTunnel(
                    SplitTunnelPolicyError::DomainResolutionUnavailable
                        .stable_code()
                        .to_string(),
                ));
            }
            outcome.ipv4_cidrs
        } else {
            state.domain_resolutions.clear();
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Dns)
                .await;
            Vec::new()
        };
        EffectiveSplitTunnelPolicy::build_with_resolved_domains(
            policy,
            &packages,
            capabilities,
            layer,
            route_mode,
            &resolved_domains,
        )
        .map(|effective| {
            (
                self.with_dns_servers(effective.options),
                capabilities.platform,
            )
        })
        .map_err(|error| CoreError::SplitTunnel(error.stable_code().to_string()))
    }

    pub(crate) async fn effective_tunnel_options(
        &self,
        policy: &SplitTunnelPolicy,
        layer: Layer,
        route_mode: RouteMode,
        now_unix: i64,
        refresh_domains: bool,
    ) -> Result<(TunnelOptions, TunnelPlatform), CoreError> {
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let result = self
            .effective_tunnel_options_with_state(
                policy,
                layer,
                route_mode,
                &mut state,
                now_unix,
                if refresh_domains {
                    DomainResolutionMode::Refresh
                } else {
                    DomainResolutionMode::ResolveMissing
                },
            )
            .await;
        if self.split_tunnel_store.save(&state).is_err() {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Storage,
                "split_tunnel_state_save_failed",
            )
            .await;
        } else {
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                .await;
        }
        result
    }

    pub async fn connection_intent_tunnel_options(
        &self,
        layer: Layer,
        route_mode: RouteMode,
        now_unix: i64,
    ) -> Result<TunnelOptions, CoreError> {
        match self.cached_policy_for_start()? {
            Some(policy) => {
                self.effective_tunnel_options(&policy, layer, route_mode, now_unix, false)
                    .await
            }
            None => self.fallback_tunnel_options().await,
        }
        .map(|(options, _)| options)
    }

    pub(crate) async fn fallback_tunnel_options(
        &self,
    ) -> Result<(TunnelOptions, TunnelPlatform), CoreError> {
        let platform = self.tunnel.capabilities().await?.platform;
        let windows = platform == TunnelPlatform::Windows;
        // The Windows warning describes a running VPN. Publish it only after
        // Start succeeds (or a running tunnel is restored), not during preflight.
        if !windows {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Sync,
                "split_tunnel_policy_unavailable",
            )
            .await;
        }
        Ok((
            self.with_dns_servers(TunnelOptions {
                exclude_local_networks: windows,
                ..TunnelOptions::default()
            }),
            platform,
        ))
    }

    pub(crate) async fn record_started_split_tunnel_policy(
        &self,
        policy: &SplitTunnelPolicy,
        applied: RunningSplitTunnelOptions,
        applied_physical_network_fingerprint: Option<String>,
        access_token: Option<&mut AccessSnapshot>,
        now_unix: i64,
    ) -> Result<(), CoreError> {
        let options = applied.options.clone();
        *self.split_tunnel_options.lock().await = applied;
        let mut state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        state.applied_physical_network_fingerprint = applied_physical_network_fingerprint;
        if options.policy_hash.is_none() {
            return self
                .split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage);
        }
        remember_previous_working_policy(&mut state);
        record_working_policy(&mut state, policy);
        state
            .pending_apply_results
            .push(applied_policy_result(policy, now_unix)?);
        self.split_tunnel_store
            .save(&state)
            .map_err(|_| CoreError::Storage)?;
        if let Some(access_token) = access_token {
            self.flush_pending_apply_results(access_token, &mut state, &|| true, None)
                .await;
            self.split_tunnel_store
                .save(&state)
                .map_err(|_| CoreError::Storage)?;
        }
        Ok(())
    }

    pub(crate) async fn retry_pending_split_tunnel_results(
        &self,
        allowed: &(impl Fn() -> bool + Sync),
        epoch: StartCancellationEpoch,
    ) {
        let Ok(_guard) = self
            .await_with_start_cancellation(Some(epoch), self.split_tunnel_gate.lock())
            .await
        else {
            return;
        };
        if !allowed() {
            return;
        }
        let Ok(mut state) = self.split_tunnel_store.load() else {
            return;
        };
        if state.pending_apply_results.is_empty() {
            return;
        }
        let Ok(mut access_token) = self.access_snapshot().await else {
            return;
        };
        self.flush_pending_apply_results(&mut access_token, &mut state, allowed, Some(epoch))
            .await;
        let _ = self.split_tunnel_store.save(&state);
    }

    pub(crate) fn cached_policy_for_start(&self) -> Result<Option<SplitTunnelPolicy>, CoreError> {
        let state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        if state
            .cached_policy
            .as_ref()
            .is_some_and(|policy| policy_is_superseded(&state, policy))
        {
            return Ok(None);
        }
        let failed_cached_policy = state
            .cached_policy
            .as_ref()
            .zip(state.failed_policy_hash.as_deref())
            .is_some_and(|(policy, failed_hash)| policy.policy_hash == failed_hash);
        if failed_cached_policy {
            if let Some(policy) = working_policy(&state)
                // A busy apply retires native confirmation, not the previous
                // usable policy. A later failed attempt must still let the next
                // Start prepare that policy rather than repeat the failed cache.
                .or(state.previous_working_policy.as_ref())
                .filter(|policy| validate_split_tunnel_policy(policy).is_ok())
                .cloned()
            {
                return Ok((!policy_is_superseded(&state, &policy)).then_some(policy));
            }
        }
        Ok(state
            .cached_policy
            .as_ref()
            .filter(|policy| validate_split_tunnel_policy(policy).is_ok())
            .or_else(|| {
                state.previous_working_policy.as_ref().filter(|policy| {
                    !policy_is_superseded(&state, policy)
                        && validate_split_tunnel_policy(policy).is_ok()
                })
            })
            .cloned())
    }

    async fn apply_policy_if_connected(
        &self,
        policy: &SplitTunnelPolicy,
        state: &mut StoredSplitTunnelState,
        access_token: &mut AccessSnapshot,
        apply: PolicyApplyContext,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<ConnectedPolicyApplyOutcome, CoreError> {
        let PolicyApplyContext {
            now_unix,
            domain_resolution,
            cancel_epoch,
        } = apply;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        // These observations run under the split writer. Retire the reads
        // on Stop or Logout, but always drain dispatched policy mutations.
        let check = || self.ensure_start_not_cancelled(cancel_epoch);
        let retained_protection = self
            .await_while_current(self.tunnel.retains_protection(), check)
            .await??;
        let current = {
            let current_state = self.state.lock().await;
            can_apply_local_split_policy(current_state.phase, retained_protection)
                .then(|| current_state.connection.clone())
                .flatten()
        };
        #[cfg(not(target_os = "android"))]
        let protected = self
            .await_while_current(self.split_killswitch_may_be_enforced(), check)
            .await?;
        #[cfg(not(target_os = "android"))]
        if protected {
            match self
                .await_while_current(self.tunnel.status(), check)
                .await?
            {
                Ok(TunnelStatus::Stopped) => {
                    return self
                        .apply_blocked_killswitch_policy(
                            policy,
                            state,
                            access_token,
                            apply,
                            allowed,
                            #[cfg(target_os = "macos")]
                            wake_scope,
                        )
                        .await;
                }
                Ok(TunnelStatus::Running) if current.is_some() => (),
                _ => return Ok(ConnectedPolicyApplyOutcome::Deferred),
            }
        }
        if current.is_none() {
            // The retained interface still enforces the previous policy.
            if retained_protection {
                return Err(CoreError::SplitTunnel("split_tunnel_apply_busy".into()));
            }
            return Ok(ConnectedPolicyApplyOutcome::Unchanged);
        }
        let stored = self.load_runtime()?;
        #[cfg(not(target_os = "android"))]
        if let Some(resolution) = match stored.desktop_redundancy.as_ref() {
            Some(_) => match self
                .await_while_current(self.tunnel.capabilities(), check)
                .await??
                .platform
            {
                TunnelPlatform::Macos | TunnelPlatform::Linux => Some(domain_resolution),
                TunnelPlatform::Windows => Some(DomainResolutionMode::Refresh),
                _ => None,
            },
            None => None,
        } {
            let refreshed = self
                .refresh_retained_split_tunnel(
                    state,
                    now_unix,
                    resolve_domain_ipv4,
                    RetainedRefresh::Apply(resolution, cancel_epoch),
                    allowed,
                    #[cfg(target_os = "macos")]
                    wake_scope,
                )
                .await;
            if !allowed() && refreshed.is_err() {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            if refreshed?.is_none() {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            clear_policy_failure(state);
            self.report_or_queue_apply_result(
                access_token,
                state,
                applied_policy_result(policy, now_unix)?,
                allowed,
            )
            .await;
            return Ok(ConnectedPolicyApplyOutcome::AppliedWithoutReconnect);
        }
        let Some(connection) = current else {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        };
        let saved = stored
            .saved_connection
            .as_ref()
            .into_iter()
            .chain(stored.pinned_connection.as_ref())
            .find(|saved| crate::saved_matches_connection(saved, &connection));
        let base_session = saved.is_some_and(|s| {
            matches!(
                s.kind,
                nelomai_client_storage::StoredConnectionKind::SessionOnly(_)
            )
        });
        let configuration = saved.map(|saved| saved.configuration.clone());
        // Plan construction prunes domain addresses. Keep independent input
        // snapshots so the proposed policy cannot consume rollback data; only
        // publish the cache belonging to the plan that is actually applied.
        let mut proposed_state = state.clone();
        let mut previous_state = state.clone();
        let prepared_options = self
            .await_while_current(
                self.effective_tunnel_options_with_state(
                    policy,
                    connection.layer,
                    connection.route_mode,
                    &mut proposed_state,
                    now_unix,
                    domain_resolution,
                ),
                check,
            )
            .await?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        let new_options = match prepared_options {
            Ok((options, _)) => options,
            Err(CoreError::SplitTunnel(code)) => {
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Sync, code.clone())
                    .await;
                mark_policy_failure(state, policy, now_unix);
                return Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code));
            }
            Err(error) => return Err(error),
        };
        let native_owned = (connection.session_id.is_some() && !base_session)
            || self
                .await_while_current(self.tunnel.owns_redundant_session(), check)
                .await??;
        #[cfg(not(target_os = "android"))]
        if !native_owned {
            if self
                .await_while_current(self.tunnel.desktop_live_split_supported(), check)
                .await??
            {
                return self
                    .apply_live_split_policy(
                        policy,
                        state,
                        access_token,
                        LiveSplitPolicy {
                            connection: &connection,
                            apply,
                            options: new_options,
                            domain_resolutions: proposed_state.domain_resolutions,
                        },
                        allowed,
                        #[cfg(target_os = "macos")]
                        wake_scope,
                    )
                    .await;
            }
            if protected {
                // Older helpers have no live mutation. Keep the existing
                // protected tunnel and let the requested policy stay pending.
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
        }
        let previous = self.split_tunnel_options.lock().await.clone();
        let mut previous_options = if previous.is_available_for(&connection.lease_id, cancel_epoch)
        {
            previous.restart_options()
        } else {
            TunnelOptions::default()
        };
        // Owned default options are a real plan too. Only unavailable plans
        // may be reconstructed from persistent working-policy state.
        if !native_owned && !previous.is_available_for(&connection.lease_id, cancel_epoch) {
            if let Some(working_policy) = working_policy(state).cloned() {
                let rollback_options = self
                    .await_while_current(
                        self.effective_tunnel_options_with_state(
                            &working_policy,
                            connection.layer,
                            connection.route_mode,
                            &mut previous_state,
                            now_unix,
                            if domain_resolution == DomainResolutionMode::CachedOnly {
                                DomainResolutionMode::CachedOnly
                            } else {
                                DomainResolutionMode::ResolveMissing
                            },
                        ),
                        check,
                    )
                    .await?;
                if !allowed() {
                    return Ok(ConnectedPolicyApplyOutcome::Deferred);
                }
                previous_options = match rollback_options {
                    Ok((options, _)) => options,
                    Err(CoreError::SplitTunnel(code)) => {
                        // Replacement needs a known rollback plan. Do not
                        // turn a missing domain cache into default routes.
                        self.set_split_tunnel_warning(SplitTunnelWarningKind::Sync, code.clone())
                            .await;
                        mark_policy_failure(state, policy, now_unix);
                        return Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code));
                    }
                    Err(error) => return Err(error),
                };
            }
        }
        let inactive_android_split = new_options
            .has_same_effective_routes(&TunnelOptions::default())
            && matches!(self.await_while_current(self.tunnel.capabilities(), check).await??, capabilities
                if capabilities.platform == TunnelPlatform::Android
                    && capabilities.android_api_level.is_some_and(|level| level <= 32));
        let _connection_guard = self
            .await_while_current(self.connection_gate.lock(), check)
            .await?;
        let connection_is_still_current = {
            let current_state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            can_apply_local_split_policy(current_state.phase, retained_protection)
                && current_state
                    .connection
                    .as_ref()
                    .is_some_and(|current| same_local_recovery_execution(current, &connection))
        };
        if !connection_is_still_current {
            if retained_protection {
                return Err(CoreError::SplitTunnel("split_tunnel_apply_busy".into()));
            }
            return Ok(ConnectedPolicyApplyOutcome::Unchanged);
        }
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        if !native_owned
            && new_options.has_same_effective_routes(&previous_options)
            && (previous.is_confirmed_for(&connection.lease_id, cancel_epoch)
                || inactive_android_split)
        {
            // The native instance still has the dispatched DNS and hash. The
            // confirmed routes can be reused under the equivalent current policy.
            if state.observed_panel_revision.is_some()
                && previous.is_confirmed_for(&connection.lease_id, cancel_epoch)
            {
                self.split_tunnel_options
                    .lock()
                    .await
                    .equivalent_policy_hash = new_options.policy_hash.clone();
            }
            state.domain_resolutions = proposed_state.domain_resolutions;
            record_working_policy(state, policy);
            clear_policy_failure(state);
            if self.split_tunnel_store.save(state).is_err() {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
            } else {
                self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                    .await;
            }
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                .await;
            let result = SplitTunnelApplyResult {
                format_version: policy.format_version,
                revision: policy.revision,
                force_revision: policy.force_revision,
                address_revision: policy.address_revision,
                policy_hash: policy.policy_hash.clone(),
                status: SplitTunnelApplyStatus::Applied,
                error_code: None,
                applied_at: rfc3339(now_unix)?,
            };
            self.report_or_queue_apply_result(access_token, state, result, allowed)
                .await;
            return Ok(ConnectedPolicyApplyOutcome::AppliedWithoutReconnect);
        }

        // A Windows connection started without policy is deliberately local-only.
        // Cache the downloaded policy, but don't recreate a working VPN behind
        // the user's back. The next explicit Start consumes the cache normally.
        if !native_owned
            && previous_options.policy_hash.is_none()
            && previous_options.exclude_local_networks
        {
            // Policy application is still pending even when runtime health is
            // good. Ordinary status polling must not dismiss this warning.
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Operation,
                "split_tunnel_policy_deferred",
            )
            .await;
            return Ok(ConnectedPolicyApplyOutcome::LocalOnly);
        }
        if native_owned {
            let Some(session_id) = connection.session_id.clone() else {
                // An independently owned pair without an exact Core session scope
                // must never fall through to a legacy single-member restart.
                mark_policy_failure(state, policy, now_unix);
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_saved_connection_unavailable",
                )
                .await;
                self.report_policy_apply_outcome(
                    policy,
                    state,
                    access_token,
                    now_unix,
                    (
                        SplitTunnelApplyStatus::Failed,
                        Some("split_tunnel_saved_connection_unavailable".into()),
                    ),
                    allowed,
                )
                .await?;
                return Ok(ConnectedPolicyApplyOutcome::ConfigurationUnavailable);
            };
            self.retire_split_tunnel_confirmation(&connection, cancel_epoch, retained_protection)
                .await?;
            let result = self
                .tunnel
                .apply_owned_redundant_policy(OwnedRedundantPolicyRequest {
                    session_id,
                    connection: local_restart_connection(&connection),
                    options: new_options.clone(),
                })
                .await;
            // Native fences this operation to the captured pair. A late reply
            // must not use legacy/global Stop compensation against a newer owner.
            self.ensure_start_not_cancelled(cancel_epoch)?;
            let (outcome, status) = match result {
                Ok(
                    native_outcome @ (OwnedRedundantPolicyOutcome::Applied
                    | OwnedRedundantPolicyOutcome::Unchanged),
                ) => {
                    self.publish_owned_policy_state(
                        cancel_epoch,
                        &connection,
                        retained_protection,
                        Phase::Connected,
                        Some(RunningSplitTunnelOptions::confirmed(
                            new_options.clone(),
                            &connection.lease_id,
                            cancel_epoch,
                        )),
                    )
                    .await?;
                    // Native owns the pair's network tracking and current TUN.
                    // Do not add a legacy network RPC after its apply reply.
                    state.applied_physical_network_fingerprint = None;
                    state.domain_resolutions = proposed_state.domain_resolutions;
                    record_working_policy(state, policy);
                    clear_policy_failure(state);
                    self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                        .await;
                    self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
                        .await;
                    (
                        if native_outcome == OwnedRedundantPolicyOutcome::Applied {
                            ConnectedPolicyApplyOutcome::Applied
                        } else {
                            ConnectedPolicyApplyOutcome::AppliedWithoutReconnect
                        },
                        SplitTunnelApplyStatus::Applied,
                    )
                }
                Ok(OwnedRedundantPolicyOutcome::RolledBack) => {
                    // Native rolls back its actual recipe, which may predate Core
                    // bootstrap. Do not attest reconstructed cached options as live.
                    self.publish_owned_policy_state(
                        cancel_epoch,
                        &connection,
                        retained_protection,
                        Phase::Connected,
                        Some(RunningSplitTunnelOptions::default()),
                    )
                    .await?;
                    state.domain_resolutions = previous_state.domain_resolutions;
                    mark_policy_failure(state, policy, now_unix);
                    (
                        ConnectedPolicyApplyOutcome::RolledBack,
                        SplitTunnelApplyStatus::RolledBack,
                    )
                }
                Ok(OwnedRedundantPolicyOutcome::Failed) => {
                    self.publish_owned_policy_state(
                        cancel_epoch,
                        &connection,
                        retained_protection,
                        Phase::Stopping,
                        Some(RunningSplitTunnelOptions::default()),
                    )
                    .await?;
                    state.applied_physical_network_fingerprint = None;
                    mark_policy_failure(state, policy, now_unix);
                    (
                        ConnectedPolicyApplyOutcome::Failed,
                        SplitTunnelApplyStatus::Failed,
                    )
                }
                Err(nelomai_client_tunnel::TunnelError::Backend(ref code))
                    if matches!(
                        code.as_str(),
                        "redundant_policy_busy" | "tunnel_operation_in_progress"
                    ) =>
                {
                    // No replacement started. Keep the desired policy cached for the
                    // existing sync path; do not report Applied/Failed or punish busy
                    // recovery with the one-hour failed-policy deadline.
                    let phase = match self
                        .await_while_current(self.tunnel.status(), check)
                        .await?
                    {
                        Ok(nelomai_client_tunnel::TunnelStatus::Running) => Phase::Connected,
                        Ok(nelomai_client_tunnel::TunnelStatus::Starting) => Phase::Connecting,
                        _ => Phase::Stopping,
                    };
                    self.publish_owned_policy_state(
                        cancel_epoch,
                        &connection,
                        retained_protection,
                        phase,
                        None,
                    )
                    .await?;
                    // Equal policy hashes do not attest refreshed domain addresses
                    // or this native instance's options. Existing polling must see
                    // the desired policy as unconfirmed until a real apply succeeds.
                    state.working_policy_hash = None;
                    state.applied_physical_network_fingerprint = None;
                    self.set_split_tunnel_warning(
                        SplitTunnelWarningKind::Operation,
                        "split_tunnel_apply_busy",
                    )
                    .await;
                    self.logger.record(crate::CoreLogEvent {
                        kind: "split_tunnel.apply_deferred",
                        operation_id: None,
                        request_id: None,
                        code: Some("split_tunnel_apply_busy".into()),
                    });
                    return Ok(ConnectedPolicyApplyOutcome::ApplyBusy);
                }
                Err(error) => {
                    let reason = match &error {
                        nelomai_client_tunnel::TunnelError::Backend(code) => {
                            nelomai_client_tunnel::owned_policy_rejection_code(code)
                                .unwrap_or("tunnel_backend_error")
                        }
                        nelomai_client_tunnel::TunnelError::InvalidOptions { code } => code,
                    };
                    self.logger.record(crate::CoreLogEvent {
                        kind: "split_tunnel.native_apply_failed",
                        operation_id: None,
                        request_id: None,
                        code: Some(reason.into()),
                    });
                    // Admission/preparation can fail before any native replacement.
                    // Inspect the real transport instead of treating an intact pair
                    // as a failed rollback or issuing an ordinary Stop/Start.
                    let phase = if matches!(
                        self.await_while_current(self.tunnel.status(), check)
                            .await?,
                        Ok(nelomai_client_tunnel::TunnelStatus::Running)
                    ) {
                        Phase::Connected
                    } else {
                        Phase::Stopping
                    };
                    self.publish_owned_policy_state(
                        cancel_epoch,
                        &connection,
                        retained_protection,
                        phase,
                        None,
                    )
                    .await?;
                    mark_policy_failure(state, policy, now_unix);
                    (
                        ConnectedPolicyApplyOutcome::ApplyFailed,
                        SplitTunnelApplyStatus::Failed,
                    )
                }
            };
            if let Some(code) = outcome.error_code() {
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, code)
                    .await;
                self.logger.record(crate::CoreLogEvent {
                    kind: "split_tunnel.apply_failed",
                    operation_id: None,
                    request_id: None,
                    code: Some(code.into()),
                });
            }
            self.report_policy_apply_outcome(
                policy,
                state,
                access_token,
                now_unix,
                (status, outcome.error_code().map(str::to_owned)),
                allowed,
            )
            .await?;
            return Ok(outcome);
        }
        // An independent native owner may have appeared during policy/DNS I/O.
        // The legacy backend must not replace it even with a matching old lease.
        if self
            .await_while_current(self.tunnel.owns_redundant_session(), check)
            .await??
        {
            return Err(CoreError::StartCancelled);
        }
        let Some(configuration) = configuration else {
            const ERROR_CODE: &str = "split_tunnel_saved_connection_unavailable";
            mark_policy_failure(state, policy, now_unix);
            self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, ERROR_CODE)
                .await;
            self.logger.record(crate::CoreLogEvent {
                kind: "split_tunnel.apply_failed",
                operation_id: None,
                request_id: None,
                code: Some(ERROR_CODE.to_string()),
            });
            let result = SplitTunnelApplyResult {
                format_version: policy.format_version,
                revision: policy.revision,
                force_revision: policy.force_revision,
                address_revision: policy.address_revision,
                policy_hash: policy.policy_hash.clone(),
                status: SplitTunnelApplyStatus::Failed,
                error_code: Some(ERROR_CODE.to_string()),
                applied_at: rfc3339(now_unix)?,
            };
            self.report_or_queue_apply_result(access_token, state, result, allowed)
                .await;
            return Ok(ConnectedPolicyApplyOutcome::ConfigurationUnavailable);
        };
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        let previous_had_policy = previous_options.policy_hash.is_some();
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let rollback_options = restart_options_for_current_split_policy(state, previous_options);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let rollback_options = previous_options;
        #[cfg(target_os = "macos")]
        let report = DeferredPolicyReport {
            requested_hash: policy.policy_hash.clone(),
            applied_options_hash: new_options.policy_hash.clone(),
            previous_had_policy,
            rollback: false,
            proposed_domains: proposed_state.domain_resolutions.clone(),
            rollback_domains: previous_state.domain_resolutions.clone(),
        };
        let route = RouteRestart {
            #[cfg(target_os = "macos")]
            policy: Some(&report),
            #[cfg(target_os = "macos")]
            now_unix,
            #[cfg(target_os = "macos")]
            rollback: false,
            connection: &connection,
            epoch: cancel_epoch,
            configuration: &configuration,
            guard: &_connection_guard,
        };
        #[cfg(target_os = "macos")]
        let _route_restart = self.begin_route_restart();
        let Some(stop_result) = self
            .stop_for_local_restart(
                &connection,
                cancel_epoch,
                retained_protection,
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
            .await?
        else {
            return Ok(ConnectedPolicyApplyOutcome::StopDeferred);
        };
        if stop_result.is_err() {
            let status = self
                .await_while_current(self.tunnel.status(), check)
                .await?;
            #[cfg(target_os = "macos")]
            if !allowed() {
                self.park_route_restart(
                    route,
                    &new_options,
                    Some(&rollback_options),
                    StalledLocalRestartStep::Start {
                        retry_allowed: true,
                    },
                )
                .await?;
                retire_route_facts(state);
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            mark_policy_failure(state, policy, now_unix);
            let phase = match status {
                Ok(
                    nelomai_client_tunnel::TunnelStatus::Stopped
                    | nelomai_client_tunnel::TunnelStatus::Stopping
                    | nelomai_client_tunnel::TunnelStatus::Failed,
                ) => Phase::Stopping,
                Ok(
                    nelomai_client_tunnel::TunnelStatus::Starting
                    | nelomai_client_tunnel::TunnelStatus::Running,
                )
                | Err(_) => Phase::Connected,
            };
            let mut current_state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            *current_state = crate::CoreState {
                phase,
                connection: Some(connection),
            };
            drop(current_state);
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Operation,
                "split_tunnel_stop_failed",
            )
            .await;
            let result = SplitTunnelApplyResult {
                format_version: policy.format_version,
                revision: policy.revision,
                force_revision: policy.force_revision,
                address_revision: policy.address_revision,
                policy_hash: policy.policy_hash.clone(),
                status: SplitTunnelApplyStatus::Failed,
                error_code: Some("split_tunnel_stop_failed".to_string()),
                applied_at: rfc3339(now_unix)?,
            };
            if self.split_tunnel_store.save(state).is_err() {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Storage,
                    "split_tunnel_state_save_failed",
                )
                .await;
            }
            self.report_or_queue_apply_result(access_token, state, result, allowed)
                .await;
            return Ok(ConnectedPolicyApplyOutcome::StopFailed);
        }
        {
            let mut current_state = self.state.lock().await;
            self.ensure_start_not_cancelled(cancel_epoch)?;
            current_state.phase = Phase::Connecting;
        }
        let start = |route, options, fallback| {
            self.start_route_attempt(
                route,
                options,
                fallback,
                allowed,
                #[cfg(target_os = "macos")]
                wake_scope,
            )
        };
        let Some(start_new) = start(route, &new_options, Some(&rollback_options)).await? else {
            retire_route_facts(state);
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        };
        let confirm = |route, options| async move {
            let fingerprint = self.route_fingerprint(options).await;
            let applied = self
                .confirm_route_attempt(route, options, fingerprint.as_deref(), allowed)
                .await?;
            Ok::<_, CoreError>((applied, fingerprint))
        };
        let (outcome, status, error_code) = if start_new.is_ok() {
            let (applied, fingerprint) = confirm(route, &new_options).await?;
            if !applied {
                retire_route_facts(state);
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            state.applied_physical_network_fingerprint = fingerprint;
            state.domain_resolutions = proposed_state.domain_resolutions;
            record_working_policy(state, policy);
            clear_policy_failure(state);
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
                .await;
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Runtime)
                .await;
            (
                ConnectedPolicyApplyOutcome::Applied,
                SplitTunnelApplyStatus::Applied,
                None,
            )
        } else {
            self.ensure_start_not_cancelled(cancel_epoch)?;
            let route = route.for_rollback();
            let Some(rollback) = start(route, &rollback_options, None).await? else {
                retire_route_facts(state);
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            };
            if rollback.is_ok() {
                let (applied, fingerprint) = confirm(route, &rollback_options).await?;
                if !applied {
                    retire_route_facts(state);
                    return Ok(ConnectedPolicyApplyOutcome::Deferred);
                }
                state.applied_physical_network_fingerprint = fingerprint;
                let (outcome, status, error_code) =
                    if previous_had_policy && rollback_options.policy_hash.is_none() {
                        state.working_policy_hash = None;
                        state.working_policy_revision = None;
                        state.previous_working_policy = None;
                        state.domain_resolutions.clear();
                        (
                            ConnectedPolicyApplyOutcome::DefaultRoutesRestored,
                            SplitTunnelApplyStatus::Failed,
                            DEFAULT_ROUTES_RESTORED,
                        )
                    } else {
                        state.domain_resolutions = previous_state.domain_resolutions;
                        (
                            ConnectedPolicyApplyOutcome::RolledBack,
                            SplitTunnelApplyStatus::RolledBack,
                            "split_tunnel_apply_failed",
                        )
                    };
                mark_policy_failure(state, policy, now_unix);
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, error_code)
                    .await;
                (outcome, status, Some(error_code.to_string()))
            } else {
                mark_policy_failure(state, policy, now_unix);
                *self.split_tunnel_options.lock().await = RunningSplitTunnelOptions::default();
                self.physical_network_change.lock().await.reset();
                state.applied_physical_network_fingerprint = None;
                self.publish_local_start_state(cancel_epoch, Phase::Stopping, connection)
                    .await?;
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_rollback_failed",
                )
                .await;
                (
                    ConnectedPolicyApplyOutcome::Failed,
                    SplitTunnelApplyStatus::Failed,
                    Some("split_tunnel_rollback_failed".to_string()),
                )
            }
        };
        self.report_policy_apply_outcome(
            policy,
            state,
            access_token,
            now_unix,
            (status, error_code),
            allowed,
        )
        .await?;
        Ok(outcome)
    }

    #[cfg(not(target_os = "android"))]
    async fn apply_live_split_policy(
        &self,
        policy: &SplitTunnelPolicy,
        state: &mut StoredSplitTunnelState,
        access_token: &mut AccessSnapshot,
        prepared: LiveSplitPolicy<'_>,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<ConnectedPolicyApplyOutcome, CoreError> {
        let LiveSplitPolicy {
            connection,
            apply,
            mut options,
            domain_resolutions,
        } = prepared;
        let epoch = apply.cancel_epoch;
        let guard = self.connection_gate.lock().await;
        self.ensure_start_not_cancelled(epoch)?;
        if !allowed()
            || !matches!(
                self.await_with_start_cancellation(Some(epoch), self.tunnel.status())
                    .await?,
                Ok(TunnelStatus::Running)
            )
        {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        {
            let current = self.state.lock().await;
            let mut running = self.split_tunnel_options.lock().await;
            self.ensure_start_not_cancelled(epoch)?;
            if !allowed()
                || current.phase != Phase::Connected
                || !current
                    .connection
                    .as_ref()
                    .is_some_and(|observed| same_local_recovery_execution(observed, connection))
            {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            if running.is_available_for(&connection.lease_id, epoch) {
                // This mutation changes only routes; keep the DNS recipe of
                // the same native tunnel for subsequent recovery.
                options.dns_servers.clone_from(&running.options.dns_servers);
                options.dns46_dot.clone_from(&running.options.dns46_dot);
                options.dns46_dot_expires_at_unix = running.options.dns46_dot_expires_at_unix;
            }
            self.save_pending_policy_apply(state, policy)?;
            running.native_confirmed = false;
        }
        self.ensure_start_not_cancelled(epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        let request = DesktopTunnelOptions::from_tunnel_options(&options);
        #[cfg(target_os = "macos")]
        let result = if let Some(scope) = wake_scope {
            self.tunnel
                .refresh_live_split_guarded(
                    request,
                    self.stalled_start_guard(epoch, Some(scope))
                        .with_cancellation(self.desktop_epoch_cancelled(epoch)),
                )
                .await
        } else {
            self.tunnel.refresh_live_split(request).await
        };
        #[cfg(not(target_os = "macos"))]
        let result = self.tunnel.refresh_live_split(request).await;

        self.ensure_start_not_cancelled(epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        if let Err(error) = result {
            if matches!(
                &error,
                TunnelError::Backend(code) if matches!(
                    code.as_str(),
                    "desktop_live_split_busy" | "desktop_live_split_unsupported"
                        | nelomai_contracts::dispatcher::DISPATCHER_RECOVERY_PENDING
                )
            ) {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            #[cfg(target_os = "macos")]
            if matches!(&error, TunnelError::Backend(code) if code == WAKE_DISPATCH_DEFERRED) {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            let code = "split_tunnel_refresh_unconfirmed".to_owned();
            self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, code.clone())
                .await;
            mark_policy_failure(state, policy, apply.now_unix);
            return Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code));
        }

        {
            let current = self.state.lock().await;
            let mut running = self.split_tunnel_options.lock().await;
            self.ensure_start_not_cancelled(epoch)?;
            if !allowed()
                || current.phase != Phase::Connected
                || !current
                    .connection
                    .as_ref()
                    .is_some_and(|observed| same_local_recovery_execution(observed, connection))
            {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            // Routing scope changed on the same connection. Retain the
            // physical detector baseline so it can still notice a real move.
            *running = RunningSplitTunnelOptions::confirmed(options, &connection.lease_id, epoch);
        }
        state.domain_resolutions = domain_resolutions;
        let receipt = self.save_live_policy_receipt(state, policy, apply.now_unix)?;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        drop(guard);
        if self
            .send_apply_result(access_token, &receipt, allowed, None)
            .await
            .is_ok()
        {
            state
                .pending_apply_results
                .retain(|result| result != &receipt);
        }
        Ok(ConnectedPolicyApplyOutcome::AppliedWithoutReconnect)
    }

    #[cfg(not(target_os = "android"))]
    async fn split_killswitch_may_be_enforced(&self) -> bool {
        self.killswitch_requested()
            && !matches!(
                self.killswitch_status().await,
                Ok(None | Some(KillSwitchState::Off))
            )
    }

    #[cfg(not(target_os = "android"))]
    async fn apply_blocked_killswitch_policy(
        &self,
        policy: &SplitTunnelPolicy,
        state: &mut StoredSplitTunnelState,
        access_token: &mut AccessSnapshot,
        apply: PolicyApplyContext,
        allowed: &(impl Fn() -> bool + Sync),
        #[cfg(target_os = "macos")] wake_scope: Option<&MacosStartWake>,
    ) -> Result<ConnectedPolicyApplyOutcome, CoreError> {
        let mut proposed_state = state.clone();
        // Desktop address scope is independent of the last lease's layer and
        // routing mode. Compile it even when the previous lease is gone.
        let options = self
            .effective_tunnel_options_with_state(
                policy,
                Layer::Tic,
                RouteMode::Standalone,
                &mut proposed_state,
                apply.now_unix,
                apply.domain_resolution,
            )
            .await;
        self.ensure_start_not_cancelled(apply.cancel_epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        let options = match options {
            Ok((options, _)) => DesktopTunnelOptions::from_tunnel_options(&options),
            Err(CoreError::SplitTunnel(code)) => {
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Sync, code.clone())
                    .await;
                mark_policy_failure(state, policy, apply.now_unix);
                return Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code));
            }
            Err(error) => return Err(error),
        };
        let _connection = self.connection_gate.lock().await;
        self.ensure_start_not_cancelled(apply.cancel_epoch)?;
        if !matches!(
            self.await_with_start_cancellation(Some(apply.cancel_epoch), self.tunnel.status())
                .await?,
            Ok(TunnelStatus::Stopped)
        ) {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        self.ensure_start_not_cancelled(apply.cancel_epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        let previous_failure = (
            state.failed_policy_hash.clone(),
            state.failed_policy_retry_after_unix,
        );
        self.save_pending_policy_apply(state, policy)?;
        self.ensure_start_not_cancelled(apply.cancel_epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        #[cfg(target_os = "macos")]
        let result = if let Some(scope) = wake_scope {
            let guard = self
                .stalled_start_guard(apply.cancel_epoch, Some(scope))
                .with_cancellation(self.desktop_epoch_cancelled(apply.cancel_epoch));
            self.tunnel
                .refresh_blocked_killswitch_split_guarded(options, guard)
                .await
        } else {
            self.tunnel.refresh_blocked_killswitch_split(options).await
        };
        #[cfg(not(target_os = "macos"))]
        let result = self.tunnel.refresh_blocked_killswitch_split(options).await;
        self.ensure_start_not_cancelled(apply.cancel_epoch)?;
        if !allowed() {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        #[cfg(target_os = "macos")]
        if matches!(&result, Err(TunnelError::Backend(code)) if code == WAKE_DISPATCH_DEFERRED) {
            return Ok(ConnectedPolicyApplyOutcome::Deferred);
        }
        match result {
            Ok(KillSwitchState::Off) => {
                // There was no firewall to update. Restore the retry state
                // that existed before this request.
                (
                    state.failed_policy_hash,
                    state.failed_policy_retry_after_unix,
                ) = previous_failure;
                return Ok(ConnectedPolicyApplyOutcome::Unchanged);
            }
            Ok(KillSwitchState::Enforced) => (),
            Err(TunnelError::Backend(code))
                if matches!(
                    code.as_str(),
                    "desktop_killswitch_split_busy" | "desktop_killswitch_unsupported"
                ) =>
            {
                return Ok(ConnectedPolicyApplyOutcome::Deferred);
            }
            Err(_) => {
                let code = "split_tunnel_refresh_unconfirmed".to_owned();
                self.set_split_tunnel_warning(SplitTunnelWarningKind::Operation, code.clone())
                    .await;
                mark_policy_failure(state, policy, apply.now_unix);
                return Ok(ConnectedPolicyApplyOutcome::PreparationFailed(code));
            }
        }
        state.domain_resolutions = proposed_state.domain_resolutions;
        let receipt = self.save_live_policy_receipt(state, policy, apply.now_unix)?;
        self.clear_split_tunnel_warning(SplitTunnelWarningKind::Operation)
            .await;
        drop(_connection);
        if self
            .send_apply_result(access_token, &receipt, allowed, None)
            .await
            .is_ok()
        {
            state
                .pending_apply_results
                .retain(|result| result != &receipt);
        }
        Ok(ConnectedPolicyApplyOutcome::AppliedWithoutReconnect)
    }

    #[cfg(not(target_os = "android"))]
    fn save_pending_policy_apply(
        &self,
        state: &mut StoredSplitTunnelState,
        policy: &SplitTunnelPolicy,
    ) -> Result<(), CoreError> {
        // A lost response can leave changed routes unconfirmed even with the
        // same policy hash. The existing retry marker has no cooldown until a
        // native attempt returns an error.
        state.failed_policy_hash = Some(policy.policy_hash.clone());
        state.failed_policy_retry_after_unix = None;
        self.split_tunnel_store
            .save(state)
            .map_err(|_| CoreError::Storage)
    }

    #[cfg(not(target_os = "android"))]
    fn save_live_policy_receipt(
        &self,
        state: &mut StoredSplitTunnelState,
        policy: &SplitTunnelPolicy,
        now_unix: i64,
    ) -> Result<SplitTunnelApplyResult, CoreError> {
        let receipt = applied_policy_result(policy, now_unix)?;
        record_working_policy(state, policy);
        clear_policy_failure(state);
        state.last_seen_force_revision = state.last_seen_force_revision.max(policy.force_revision);
        state.last_seen_address_revision = state
            .last_seen_address_revision
            .max(policy.address_revision);
        // Keep the native acknowledgement and its panel report in the same
        // write, so an interrupted report can retry without changing routes.
        state
            .pending_apply_results
            .retain(|result| result != &receipt);
        state.pending_apply_results.push(receipt.clone());
        self.split_tunnel_store
            .save(state)
            .map_err(|_| CoreError::Storage)?;
        Ok(receipt)
    }

    async fn publish_owned_policy_state(
        &self,
        cancel_epoch: crate::StartCancellationEpoch,
        connection: &Connection,
        retained_protection: bool,
        phase: Phase,
        options: Option<RunningSplitTunnelOptions>,
    ) -> Result<(), CoreError> {
        let mut current = self.state.lock().await;
        let mut running = self.split_tunnel_options.lock().await;
        let mut detector = self.physical_network_change.lock().await;
        self.ensure_start_not_cancelled(cancel_epoch)?;
        if !(can_apply_local_split_policy(current.phase, retained_protection)
            || current.phase == Phase::Connecting)
            || !current
                .connection
                .as_ref()
                .is_some_and(|observed| same_local_recovery_execution(observed, connection))
        {
            return Err(CoreError::StartCancelled);
        }
        // Validate every fence under the same locks before retiring/confirming
        // a recipe or resetting its detector. Rejected replies leave S2 intact.
        if let Some(options) = options {
            *running = options;
            detector.reset();
        }
        current.phase = phase;
        Ok(())
    }

    async fn report_policy_apply_outcome(
        &self,
        policy: &SplitTunnelPolicy,
        state: &mut StoredSplitTunnelState,
        access_token: &mut AccessSnapshot,
        now_unix: i64,
        (status, error_code): (SplitTunnelApplyStatus, Option<String>),
        allowed: &(impl Fn() -> bool + Sync),
    ) -> Result<(), CoreError> {
        let result = SplitTunnelApplyResult {
            format_version: policy.format_version,
            revision: policy.revision,
            force_revision: policy.force_revision,
            address_revision: policy.address_revision,
            policy_hash: policy.policy_hash.clone(),
            status,
            error_code,
            applied_at: rfc3339(now_unix)?,
        };
        if self.split_tunnel_store.save(state).is_err() {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Storage,
                "split_tunnel_state_save_failed",
            )
            .await;
        } else {
            self.clear_split_tunnel_warning(SplitTunnelWarningKind::Storage)
                .await;
        }
        self.report_or_queue_apply_result(access_token, state, result, allowed)
            .await;
        Ok(())
    }

    async fn request_split_tunnel_revision(
        &self,
        access_token: &mut AccessSnapshot,
        allowed: &(impl Fn() -> bool + Sync),
        epochs: &AddressEditEpochs,
    ) -> Result<SplitTunnelRevision, CoreError> {
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // A normal Stop still needs the latest policy for the next Start.
        // Only retiring this runtime cancels the HTTP wait under the split gate.
        let current = || self.ensure_address_edit_runtime_current(epochs);
        match self
            .await_while_current(self.api.split_tunnel_revision(access_token), current)
            .await?
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) if allowed() => {
                *access_token = self.refresh_access_token(access_token).await?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                self.await_while_current(self.api.split_tunnel_revision(access_token), current)
                    .await?
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn automatic_restart_split_tunnel_options(
        &self,
        options: TunnelOptions,
    ) -> Result<TunnelOptions, CoreError> {
        if options.policy_hash.is_none() {
            return Ok(options);
        }
        let state = self
            .split_tunnel_store
            .load()
            .map_err(|_| CoreError::Storage)?;
        let options = restart_options_for_current_split_policy(&state, options);
        if options.policy_hash.is_none() {
            self.set_split_tunnel_warning(
                SplitTunnelWarningKind::Sync,
                "split_tunnel_policy_unavailable",
            )
            .await;
        }
        Ok(options)
    }

    pub(super) async fn restore_running_split_tunnel_options(
        &self,
        connection: &nelomai_contracts::Connection,
        cancel_epoch: crate::StartCancellationEpoch,
        bootstrap_owner: RestoredSplitOwner,
    ) {
        let owner = self
            .load_runtime()
            .map_or(RestoredSplitOwner::Unknown, |stored| {
                RestoredSplitOwner::from_runtime(&stored, connection)
            });
        // An earlier ownership observation can preserve an in-memory plan if
        // the second read fails. Disk reconstruction still uses the fresh read.
        let live_owner = match &owner {
            RestoredSplitOwner::Unknown => &bootstrap_owner,
            current => current,
        };
        {
            let current_state = self.state.lock().await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err()
                || current_state.phase != crate::Phase::Connected
                || current_state.connection.as_ref() != Some(connection)
            {
                return;
            }
            let mut running = self.split_tunnel_options.lock().await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                return;
            }
            if running.retain_live_recipe_for(connection, cancel_epoch, live_owner) {
                // A repeated bootstrap keeps the live Windows retry base.
                // Refresh revalidates the projected member under its writer.
                return;
            }
            // Unattested options may belong to a retired lease/epoch. Clear
            // them before reconstruction so failure cannot reuse that plan.
            *running = RunningSplitTunnelOptions::default();
        }
        let lease_id = match &owner {
            #[cfg(not(target_os = "android"))]
            RestoredSplitOwner::Pair { lease_id, .. } => lease_id,
            RestoredSplitOwner::Foreign => return,
            _ => &connection.lease_id,
        };
        let Ok(mut state) = self.split_tunnel_store.load() else {
            return;
        };
        // A retained pair can outlive an interrupted native apply/persistence.
        // Its disk recipe does not attest the helper's current routing plan.
        let working = working_policy(&state).cloned();
        let superseded = working
            .as_ref()
            .is_some_and(|policy| policy_is_superseded(&state, policy));
        let restored_is_confirmed = matches!(owner, RestoredSplitOwner::Singleton)
            && !superseded
            && matches!(self.tunnel.capabilities().await,
            Ok(capabilities) if capabilities.platform != TunnelPlatform::Android);
        let options = match working.filter(|_| !superseded) {
            Some(policy) => {
                // Reconstruct from the cached plan already in use. Do not
                // fetch new answers or put a stale store snapshot back while a
                // concurrent sync publishes a newer authoritative revision.
                self.effective_tunnel_options_with_state(
                    &policy,
                    connection.layer,
                    connection.route_mode,
                    &mut state,
                    OffsetDateTime::now_utc().unix_timestamp(),
                    DomainResolutionMode::CachedOnly,
                )
                .await
            }
            None => self.fallback_tunnel_options().await,
        };
        if let Ok((options, _)) = options {
            let current_state = self.state.lock().await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err()
                || current_state.phase != crate::Phase::Connected
                || current_state.connection.as_ref() != Some(connection)
            {
                return;
            }
            {
                let mut current = self.split_tunnel_options.lock().await;
                if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                    return;
                }
                if current.retain_live_recipe_for(connection, cancel_epoch, live_owner) {
                    return;
                }
                *current = if restored_is_confirmed {
                    RunningSplitTunnelOptions::confirmed(options.clone(), lease_id, cancel_epoch)
                } else {
                    RunningSplitTunnelOptions {
                        options: options.clone(),
                        available_to: Some((lease_id.clone(), cancel_epoch)),
                        ..RunningSplitTunnelOptions::default()
                    }
                };
            }
            if options.policy_hash.is_none() && options.exclude_local_networks {
                self.set_split_tunnel_warning(
                    SplitTunnelWarningKind::Operation,
                    "split_tunnel_local_only",
                )
                .await;
            }
            let mut detector = self.physical_network_change.lock().await;
            if self.ensure_start_not_cancelled(cancel_epoch).is_err() {
                return;
            }
            detector.reset();
            if physical_network_tracking_active(&options) {
                if let Some(fingerprint) = state.applied_physical_network_fingerprint {
                    detector.mark_applied(fingerprint);
                } else {
                    detector.require_revalidation();
                }
            }
        }
    }

    async fn request_split_tunnel_policy(
        &self,
        access_token: &mut AccessSnapshot,
        allowed: &(impl Fn() -> bool + Sync),
        epochs: &AddressEditEpochs,
    ) -> Result<SplitTunnelPolicy, CoreError> {
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        let current = || self.ensure_address_edit_runtime_current(epochs);
        match self
            .await_while_current(self.api.split_tunnel_policy(access_token), current)
            .await?
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) if allowed() => {
                *access_token = self.refresh_access_token(access_token).await?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                self.await_while_current(self.api.split_tunnel_policy(access_token), current)
                    .await?
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn request_split_tunnel_settings(
        &self,
        access_token: &mut AccessSnapshot,
        request: &SplitTunnelSettingsUpdate,
    ) -> Result<SplitTunnelPolicy, CoreError> {
        match self
            .api
            .update_split_tunnel_settings(access_token, request)
            .await
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                *access_token = self.refresh_access_token(access_token).await?;
                self.api
                    .update_split_tunnel_settings(access_token, request)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn request_add_split_tunnel_address_rule(
        &self,
        access_token: &mut AccessSnapshot,
        request: &SplitTunnelAddressRuleUpdate,
    ) -> Result<SplitTunnelPolicy, CoreError> {
        match self
            .api
            .add_split_tunnel_address_rule(access_token, request)
            .await
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                *access_token = self.refresh_access_token(access_token).await?;
                self.api
                    .add_split_tunnel_address_rule(access_token, request)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn request_remove_split_tunnel_address_rule(
        &self,
        access_token: &mut AccessSnapshot,
        rule_id: i64,
        scope: SplitTunnelAddressRuleScope,
    ) -> Result<SplitTunnelPolicy, CoreError> {
        match self
            .api
            .remove_split_tunnel_address_rule(access_token, rule_id, scope)
            .await
        {
            Ok(response) => Ok(response),
            Err(CoreApiError::Unauthorized) => {
                *access_token = self.refresh_access_token(access_token).await?;
                self.api
                    .remove_split_tunnel_address_rule(access_token, rule_id, scope)
                    .await
                    .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn send_apply_result(
        &self,
        access_token: &mut AccessSnapshot,
        result: &SplitTunnelApplyResult,
        allowed: &(impl Fn() -> bool + Sync),
        epoch: Option<StartCancellationEpoch>,
    ) -> Result<(), CoreError> {
        let epochs = self.address_edit_epochs();
        if !allowed() {
            return Err(CoreError::RecoveryDeferred);
        }
        // Only the HTTP part of a queued receipt can be interrupted. Owner
        // refresh must finish, and a cancelled receipt stays in the queue.
        let current = || {
            self.ensure_address_edit_runtime_current(&epochs)?;
            if let Some(epoch) = epoch {
                self.ensure_start_not_cancelled(epoch)?;
            }
            Ok(())
        };
        match self
            .await_while_current(
                self.api
                    .report_split_tunnel_apply_result(access_token, result),
                current,
            )
            .await?
        {
            Ok(()) => Ok(()),
            Err(CoreApiError::Unauthorized) if allowed() => {
                *access_token = self.refresh_access_token(access_token).await?;
                if !allowed() {
                    return Err(CoreError::RecoveryDeferred);
                }
                self.await_while_current(
                    self.api
                        .report_split_tunnel_apply_result(access_token, result),
                    current,
                )
                .await?
                .map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn flush_pending_apply_results(
        &self,
        access_token: &mut AccessSnapshot,
        state: &mut StoredSplitTunnelState,
        allowed: &(impl Fn() -> bool + Sync),
        epoch: Option<StartCancellationEpoch>,
    ) {
        let pending = std::mem::take(&mut state.pending_apply_results);
        let epochs = self.address_edit_epochs();
        for result in pending {
            if self.ensure_address_edit_runtime_current(&epochs).is_err()
                || self
                    .send_apply_result(access_token, &result, allowed, epoch)
                    .await
                    .is_err()
            {
                state.pending_apply_results.push(result);
            }
        }
    }

    async fn report_or_queue_apply_result(
        &self,
        access_token: &mut AccessSnapshot,
        state: &mut StoredSplitTunnelState,
        result: SplitTunnelApplyResult,
        allowed: &(impl Fn() -> bool + Sync),
    ) {
        if self
            .send_apply_result(access_token, &result, allowed, None)
            .await
            .is_err()
        {
            state.pending_apply_results.push(result);
        }
    }
}

fn retire_route_facts(state: &mut StoredSplitTunnelState) {
    state.working_policy_hash = None;
    state.working_policy_revision = None;
    state.applied_physical_network_fingerprint = None;
    state.last_revision_check_unix = None;
}

fn physical_network_tracking_active(options: &TunnelOptions) -> bool {
    options.policy_hash.is_some()
        && (options.exclude_local_networks || !options.excluded_ipv4_cidrs.is_empty())
}

fn policy_application_pending(state: &StoredSplitTunnelState, policy: &SplitTunnelPolicy) -> bool {
    let hash = Some(policy.policy_hash.as_str());
    let working_force_revision = state
        .working_policy_revision
        .as_ref()
        .map_or(0, |revision| revision.force_revision);
    state.working_policy_hash.as_deref() != hash
        || state.failed_policy_hash.as_deref() == hash
        || policy.force_revision > working_force_revision
}

fn policy_retry_due(
    state: &StoredSplitTunnelState,
    policy: &SplitTunnelPolicy,
    now_unix: i64,
) -> bool {
    state.failed_policy_hash.as_deref() != Some(policy.policy_hash.as_str())
        || state
            .failed_policy_retry_after_unix
            .is_none_or(|retry_after| now_unix >= retry_after)
}

fn mark_policy_failure(
    state: &mut StoredSplitTunnelState,
    policy: &SplitTunnelPolicy,
    now_unix: i64,
) {
    state.failed_policy_hash = Some(policy.policy_hash.clone());
    state.failed_policy_retry_after_unix =
        Some(now_unix.saturating_add(FAILED_POLICY_RETRY_SECONDS));
}

fn clear_policy_failure(state: &mut StoredSplitTunnelState) {
    state.failed_policy_hash = None;
    state.failed_policy_retry_after_unix = None;
}

fn update_policy_retry(state: &mut StoredSplitTunnelState, policy: &SplitTunnelPolicy) {
    let hash = Some(policy.policy_hash.as_str());
    if state.failed_policy_hash.as_deref() == hash {
        return;
    }
    clear_policy_failure(state);
    // A newer native plan may have taken effect without a receipt. When
    // reverting the cache, the old working hash cannot confirm the rollback.
    #[cfg(not(target_os = "android"))]
    if state.working_policy_hash.as_deref() == hash
        && state
            .cached_policy
            .as_ref()
            .is_some_and(|cached| cached.policy_hash != policy.policy_hash)
    {
        state.failed_policy_hash = Some(policy.policy_hash.clone());
    }
}

fn remember_previous_working_policy(state: &mut StoredSplitTunnelState) {
    if state
        .cached_policy
        .as_ref()
        .zip(state.working_policy_hash.as_ref())
        .is_some_and(|(policy, hash)| &policy.policy_hash == hash)
    {
        state.previous_working_policy = state.cached_policy.clone();
    }
}

fn working_policy(state: &StoredSplitTunnelState) -> Option<&SplitTunnelPolicy> {
    let working_hash = state.working_policy_hash.as_deref()?;
    state
        .cached_policy
        .as_ref()
        .into_iter()
        .chain(state.previous_working_policy.as_ref())
        .find(|policy| policy.policy_hash == working_hash)
}

fn revision_poll_due(state: &StoredSplitTunnelState, now_unix: i64) -> bool {
    state
        .last_revision_check_unix
        .is_none_or(|last| now_unix.saturating_sub(last) >= REVISION_POLL_SECONDS)
}

fn policy_revision(policy: &SplitTunnelPolicy) -> SplitTunnelRevision {
    SplitTunnelRevision {
        enabled: policy.enabled,
        revision: policy.revision,
        force_revision: policy.force_revision,
        address_revision: policy.address_revision,
    }
}

fn observe_panel_revision(
    state: &mut StoredSplitTunnelState,
    revision: &SplitTunnelRevision,
) -> bool {
    let Some(known) = state.observed_panel_revision.as_mut() else {
        state.observed_panel_revision = Some(revision.clone());
        return true;
    };
    let previous = known.clone();
    if revision.revision >= known.revision {
        known.revision = revision.revision;
        known.enabled = revision.enabled;
    }
    known.force_revision = known.force_revision.max(revision.force_revision);
    known.address_revision = known.address_revision.max(revision.address_revision);
    *known != previous
}

fn policy_is_superseded(state: &StoredSplitTunnelState, policy: &SplitTunnelPolicy) -> bool {
    state.observed_panel_revision.as_ref().is_some_and(|known| {
        policy.revision < known.revision
            || policy.force_revision < known.force_revision
            || policy.address_revision < known.address_revision
            || (policy.revision == known.revision && policy.enabled != known.enabled)
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn restart_options_for_current_split_policy(
    state: &StoredSplitTunnelState,
    options: TunnelOptions,
) -> TunnelOptions {
    let Some(hash) = options.policy_hash.as_deref() else {
        return options;
    };
    if state.observed_panel_revision.is_none()
        || state
            .cached_policy
            .iter()
            .chain(state.previous_working_policy.iter())
            .any(|policy| policy.policy_hash == hash && !policy_is_superseded(state, policy))
    {
        return options;
    }
    TunnelOptions {
        dns_servers: options.dns_servers,
        ..TunnelOptions::default()
    }
}

fn record_working_policy(state: &mut StoredSplitTunnelState, policy: &SplitTunnelPolicy) {
    state.working_policy_hash = Some(policy.policy_hash.clone());
    state.working_policy_revision = Some(policy_revision(policy));
}

fn applied_policy_result(
    policy: &SplitTunnelPolicy,
    now_unix: i64,
) -> Result<SplitTunnelApplyResult, CoreError> {
    Ok(SplitTunnelApplyResult {
        format_version: policy.format_version,
        revision: policy.revision,
        force_revision: policy.force_revision,
        address_revision: policy.address_revision,
        policy_hash: policy.policy_hash.clone(),
        status: SplitTunnelApplyStatus::Applied,
        error_code: None,
        applied_at: rfc3339(now_unix)?,
    })
}

fn rfc3339(unix_timestamp: i64) -> Result<String, CoreError> {
    OffsetDateTime::from_unix_timestamp(unix_timestamp)
        .map_err(|_| CoreError::SplitTunnel("split_tunnel_invalid_clock".to_string()))?
        .format(&Rfc3339)
        .map_err(|_| CoreError::SplitTunnel("split_tunnel_invalid_clock".to_string()))
}

fn ordered_available_packages<'a>(
    package_ids: impl Iterator<Item = &'a String>,
    installed_by_id: &HashMap<&str, &SplitTunnelSelectedPackage>,
    excluded: &HashSet<&str>,
) -> Vec<String> {
    let mut seen = HashSet::new();
    package_ids
        .filter(|package_id| installed_by_id.contains_key(package_id.as_str()))
        .filter(|package_id| !excluded.contains(package_id.as_str()))
        .filter(|package_id| seen.insert(package_id.as_str()))
        .cloned()
        .collect()
}

struct InstalledPackageIndex<'a> {
    exact: HashMap<&'a str, &'a SplitTunnelSelectedPackage>,
    folded: HashMap<String, Option<&'a SplitTunnelSelectedPackage>>,
}

impl<'a> InstalledPackageIndex<'a> {
    fn new(installed: &'a [SplitTunnelSelectedPackage]) -> Self {
        let exact = installed
            .iter()
            .map(|package| (package.package_id.as_str(), package))
            .collect();
        let mut folded = HashMap::new();
        for package in installed {
            let key = package.package_id.to_ascii_lowercase();
            folded
                .entry(key)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(package));
        }
        Self { exact, folded }
    }

    fn resolve(&self, package_id: &str) -> Option<&'a SplitTunnelSelectedPackage> {
        self.exact.get(package_id).copied().or_else(|| {
            self.folded
                .get(&package_id.to_ascii_lowercase())
                .copied()
                .flatten()
        })
    }
}

fn canonical_available_packages(
    package_ids: &[String],
    installed: &InstalledPackageIndex<'_>,
) -> Vec<String> {
    package_ids
        .iter()
        .filter_map(|package_id| installed.resolve(package_id))
        .map(|package| package.package_id.clone())
        .collect()
}

fn suggested_packages(
    installed_packages: &[SplitTunnelSelectedPackage],
    fragments: &[String],
    mandatory: &HashSet<&str>,
    selected: &HashSet<&str>,
) -> Vec<SplitTunnelSelectedPackage> {
    let fragments = fragments
        .iter()
        .map(|fragment| fragment.to_lowercase())
        .collect::<Vec<_>>();
    installed_packages
        .iter()
        .filter(|package| !mandatory.contains(package.package_id.as_str()))
        .filter(|package| !selected.contains(package.package_id.as_str()))
        .filter(|package| {
            let display_name = package.display_name.to_lowercase();
            fragments
                .iter()
                .any(|fragment| display_name.contains(fragment))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod domain_resolution_tests {
    use super::*;
    use nelomai_contracts::{SplitTunnelAddressRule, SplitTunnelAddressRuleScope};
    use std::sync::{Arc, Mutex};

    fn domain_policy(domains: &[&str]) -> SplitTunnelPolicy {
        SplitTunnelPolicy {
            format_version: ADDRESS_RULE_FORMAT_VERSION,
            enabled: true,
            revision: 1,
            force_revision: 0,
            address_revision: 1,
            policy_hash: format!("sha256:{}", "a".repeat(64)),
            mode: SplitTunnelMode::ExcludeSelected,
            exclude_local_networks: true,
            mandatory_excluded_packages: Vec::new(),
            suggested_name_fragments: Vec::new(),
            selected_packages: Vec::new(),
            excluded_ipv4_cidrs: Vec::new(),
            address_rules: domains
                .iter()
                .enumerate()
                .map(|(index, domain)| SplitTunnelAddressRule {
                    id: index as i64 + 1,
                    scope: SplitTunnelAddressRuleScope::ThisDevice,
                    kind: SplitTunnelAddressRuleKind::Domain,
                    value: (*domain).to_string(),
                })
                .collect(),
            generated_at: "2026-07-31T12:00:00Z".to_string(),
        }
    }

    #[test]
    fn http_urls_are_reduced_to_their_host_before_the_panel_request() {
        assert_eq!(
            normalize_address_rule_input(" https://Example.COM:8443/catalog/item?q=1#details ")
                .unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_address_rule_input("http://203.0.113.25/status").unwrap(),
            "203.0.113.25"
        );
    }

    #[test]
    fn unsupported_or_malformed_urls_are_rejected_locally() {
        for value in [
            "ftp://example.com/archive",
            "file:///etc/hosts",
            "https://example.com:invalid/path",
        ] {
            assert_eq!(
                normalize_address_rule_input(value),
                Err(SplitTunnelPolicyError::InvalidAddressRule)
            );
        }
    }

    #[tokio::test]
    async fn failed_refresh_keeps_last_good_domain_addresses() {
        let mut state = StoredSplitTunnelState {
            domain_resolutions: vec![StoredSplitTunnelDomainResolution {
                domain: "cached.example".to_string(),
                ipv4_cidrs: vec!["198.51.100.10/32".to_string()],
                resolved_at_unix: 100,
            }],
            ..StoredSplitTunnelState::default()
        };
        let requested = Arc::new(Mutex::new(Vec::new()));
        let resolver = {
            let requested = requested.clone();
            move |domain: String| {
                let requested = requested.clone();
                async move {
                    requested.lock().unwrap().push(domain.clone());
                    (domain == "fresh.example").then(|| vec!["203.0.113.8/32".to_string()])
                }
            }
        };

        let outcome = resolve_policy_domains_with(
            &domain_policy(&["cached.example", "fresh.example"]),
            &mut state,
            200,
            DomainResolutionMode::Refresh,
            resolver,
        )
        .await;

        assert!(outcome.had_failures);
        assert!(!outcome.missing_cache);
        assert_eq!(outcome.ipv4_cidrs, ["198.51.100.10/32", "203.0.113.8/32"]);
        assert_eq!(requested.lock().unwrap().len(), 2);
        assert_eq!(state.domain_resolutions.len(), 2);
        assert_eq!(
            state
                .domain_resolutions
                .iter()
                .find(|item| item.domain == "cached.example")
                .unwrap()
                .resolved_at_unix,
            100
        );
    }

    #[tokio::test]
    async fn cached_domains_skip_lookup_until_a_refresh_is_requested() {
        let mut state = StoredSplitTunnelState {
            domain_resolutions: vec![StoredSplitTunnelDomainResolution {
                domain: "cached.example".to_string(),
                ipv4_cidrs: vec!["198.51.100.10/32".to_string()],
                resolved_at_unix: 100,
            }],
            ..StoredSplitTunnelState::default()
        };
        let calls = Arc::new(Mutex::new(0usize));
        let resolver = {
            let calls = calls.clone();
            move |_domain: String| {
                let calls = calls.clone();
                async move {
                    *calls.lock().unwrap() += 1;
                    None
                }
            }
        };

        let outcome = resolve_policy_domains_with(
            &domain_policy(&["cached.example"]),
            &mut state,
            200,
            DomainResolutionMode::ResolveMissing,
            resolver,
        )
        .await;

        assert!(!outcome.had_failures);
        assert!(!outcome.missing_cache);
        assert_eq!(outcome.ipv4_cidrs, ["198.51.100.10/32"]);
        assert_eq!(*calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn cache_only_reports_missing_domains_without_invoking_the_resolver() {
        let mut state = StoredSplitTunnelState {
            domain_resolutions: vec![StoredSplitTunnelDomainResolution {
                domain: "cached.example".into(),
                ipv4_cidrs: vec!["198.51.100.10/32".into()],
                resolved_at_unix: 100,
            }],
            ..StoredSplitTunnelState::default()
        };
        let outcome = resolve_policy_domains_with(
            &domain_policy(&["cached.example", "missing.example"]),
            &mut state,
            200,
            DomainResolutionMode::CachedOnly,
            |_domain| async { panic!("cache-only mode must not call DNS even on a cache miss") },
        )
        .await;
        assert!(outcome.missing_cache);
        assert!(!outcome.had_failures);
        assert_eq!(outcome.ipv4_cidrs, ["198.51.100.10/32"]);
        assert_eq!(state.domain_resolutions.len(), 1);
        assert_eq!(state.domain_resolutions[0].resolved_at_unix, 100);
    }

    #[tokio::test]
    async fn first_resolution_failure_does_not_silently_drop_a_domain() {
        let mut state = StoredSplitTunnelState::default();
        let outcome = resolve_policy_domains_with(
            &domain_policy(&["missing.example"]),
            &mut state,
            200,
            DomainResolutionMode::Refresh,
            |_domain| async { None },
        )
        .await;

        assert!(outcome.had_failures);
        assert!(outcome.missing_cache);
        assert!(outcome.ipv4_cidrs.is_empty());
    }
}

#[cfg(test)]
mod physical_network_tests {
    use super::*;

    #[test]
    fn network_change_requires_two_matching_observations() {
        let mut detector = PhysicalNetworkChangeDetector::default();

        assert_eq!(
            detector.observe("network-a".to_string(), 1_000),
            PhysicalNetworkObservation::BaselineRecorded
        );
        assert_eq!(
            detector.observe("network-b".to_string(), 1_030),
            PhysicalNetworkObservation::ChangePending
        );
        assert_eq!(
            detector.observe("network-a".to_string(), 1_060),
            PhysicalNetworkObservation::Unchanged
        );
        assert_eq!(
            detector.observe("network-b".to_string(), 1_090),
            PhysicalNetworkObservation::ChangePending
        );
        assert_eq!(
            detector.observe("network-b".to_string(), 1_120),
            PhysicalNetworkObservation::ConfirmedChange("network-b".to_string())
        );
        detector.mark_applied("network-b".to_string());
        assert_eq!(
            detector.observe("network-b".to_string(), 1_150),
            PhysicalNetworkObservation::Unchanged
        );
    }

    #[test]
    fn reset_requires_a_new_baseline() {
        let mut detector = PhysicalNetworkChangeDetector::default();
        detector.observe("network-a".to_string(), 1_000);
        detector.observe("network-b".to_string(), 1_030);
        detector.reset();

        assert_eq!(
            detector.observe("network-b".to_string(), 1_060),
            PhysicalNetworkObservation::BaselineRecorded
        );
    }

    #[test]
    fn repeated_probe_failures_are_reported_once_until_a_success() {
        let mut detector = PhysicalNetworkChangeDetector::default();

        assert!(detector.mark_probe_failed(false));
        assert!(!detector.mark_probe_failed(false));
        detector.observe("network-a".to_string(), 1_000);
        assert!(detector.mark_probe_failed(false));
    }

    #[test]
    fn successful_probe_after_failure_reconnects_even_when_network_is_unchanged() {
        let mut detector = PhysicalNetworkChangeDetector::default();
        detector.observe("network-a".to_string(), 1_000);
        assert!(detector.mark_probe_failed(true));

        assert_eq!(
            detector.observe("network-a".to_string(), 1_030),
            PhysicalNetworkObservation::ConfirmedChange("network-a".to_string())
        );
        detector.defer_retry(1_030);
        assert_eq!(
            detector.observe("network-a".to_string(), 1_329),
            PhysicalNetworkObservation::RetryDeferred
        );
        assert_eq!(
            detector.observe("network-a".to_string(), 1_330),
            PhysicalNetworkObservation::ConfirmedChange("network-a".to_string())
        );
    }

    #[test]
    fn transient_probe_failure_keeps_an_unchanged_network_connected() {
        let mut detector = PhysicalNetworkChangeDetector::default();
        detector.observe("network-a".to_string(), 1_000);
        assert!(detector.mark_probe_failed(false));

        assert_eq!(
            detector.observe("network-a".to_string(), 1_030),
            PhysicalNetworkObservation::Unchanged
        );
    }

    #[test]
    fn only_physical_egress_loss_requires_reconnect_after_probe_recovery() {
        assert!(probe_failure_requires_reconnect(
            &nelomai_client_tunnel::TunnelError::Backend("physical_egress_unavailable".to_string(),)
        ));
        assert!(!probe_failure_requires_reconnect(
            &nelomai_client_tunnel::TunnelError::Backend("tunnel_service_timeout".to_string())
        ));
        assert!(!probe_failure_requires_reconnect(
            &nelomai_client_tunnel::TunnelError::InvalidOptions {
                code: "invalid_options",
            }
        ));
    }

    #[test]
    fn restored_detector_requires_confirmation_when_no_baseline_was_persisted() {
        let mut detector = PhysicalNetworkChangeDetector::default();
        detector.require_revalidation();

        assert_eq!(
            detector.observe("network-a".to_string(), 1_000),
            PhysicalNetworkObservation::ChangePending
        );
        assert_eq!(
            detector.observe("network-a".to_string(), 1_030),
            PhysicalNetworkObservation::ConfirmedChange("network-a".to_string())
        );
    }

    #[test]
    fn failed_reconnect_is_deferred_without_forgetting_the_network_change() {
        let mut detector = PhysicalNetworkChangeDetector::default();
        detector.observe("network-a".to_string(), 1_000);
        detector.observe("network-b".to_string(), 1_030);
        assert!(matches!(
            detector.observe("network-b".to_string(), 1_060),
            PhysicalNetworkObservation::ConfirmedChange(_)
        ));
        detector.defer_retry(1_060);

        assert_eq!(
            detector.observe("network-b".to_string(), 1_359),
            PhysicalNetworkObservation::RetryDeferred
        );
        assert!(matches!(
            detector.observe("network-b".to_string(), 1_360),
            PhysicalNetworkObservation::ConfirmedChange(_)
        ));
    }
}
