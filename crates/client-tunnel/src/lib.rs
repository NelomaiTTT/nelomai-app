use async_trait::async_trait;
use nelomai_contracts::{
    EgressMode, Layer, RedundancyMemberSlot, RedundancyState, RedundantHealthProbe, RouteMode,
    SplitTunnelMode, TicConnectionMode,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use thiserror::Error;
use zeroize::Zeroizing;

pub mod redundancy;
mod routes;

pub use routes::{intersect_route_prefixes, Ipv4RoutePlan, RoutePlanError};

const MAX_PACKAGE_IDS: usize = 512;
const MAX_IPV4_CIDRS: usize = 16_384;
const MAX_POLICY_HASH_LENGTH: usize = 128;

pub struct TunnelConfiguration(Zeroizing<String>);

impl TunnelConfiguration {
    pub fn new(configuration: String) -> Self {
        Self(Zeroizing::new(configuration))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn transport(&self) -> TunnelTransport {
        detect_configuration_transport(self.expose())
    }

    pub fn override_dns(&mut self, servers: &[IpAddr]) -> Result<(), TunnelConfigurationError> {
        if servers.is_empty() {
            return Ok(());
        }

        let newline = if self.0.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let trailing_newline = self.0.ends_with('\n');
        let mut output = Vec::new();
        let mut interface_found = false;
        let mut in_interface = false;
        let mut dns_inserted = false;
        let dns = format!(
            "DNS = {}",
            servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );

        for raw_line in self.0.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            let section = trimmed
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'));
            if let Some(section) = section {
                if in_interface && !dns_inserted {
                    output.push(dns.clone());
                    dns_inserted = true;
                }
                in_interface = section.eq_ignore_ascii_case("Interface");
                interface_found |= in_interface;
            }
            if in_interface
                && trimmed
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("DNS"))
            {
                continue;
            }
            output.push(line.to_string());
        }
        if in_interface && !dns_inserted {
            output.push(dns);
        }
        if !interface_found {
            return Err(TunnelConfigurationError::MissingInterface);
        }

        let mut updated = output.join(newline);
        if trailing_newline {
            updated.push_str(newline);
        }
        self.0 = Zeroizing::new(updated);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TunnelTransport {
    #[default]
    WireGuard,
    AmneziaWg3,
}

pub fn detect_configuration_transport(configuration: &str) -> TunnelTransport {
    let mut in_interface = false;
    let mut header_protection_key = false;
    let mut content_padding_addition = false;

    for raw_line in configuration.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_interface = line.eq_ignore_ascii_case("[Interface]");
            continue;
        }
        if !in_interface {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "headerprotectionkey" => header_protection_key = true,
            "contentpaddingaddition" => content_padding_addition = true,
            _ => {}
        }
    }

    if header_protection_key && content_padding_addition {
        TunnelTransport::AmneziaWg3
    } else {
        TunnelTransport::WireGuard
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TunnelConfigurationError {
    #[error("wireguard interface section is missing")]
    MissingInterface,
}

impl fmt::Debug for TunnelConfiguration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TunnelConfiguration(<redacted>)")
    }
}

pub struct TunnelStartRequest {
    /// Require the native firewall before publishing desktop routes.
    pub protect_start: bool,
    pub configuration: TunnelConfiguration,
    pub options: TunnelOptions,
    pub quick_reconnect: QuickReconnect,
    pub quick_connection: Option<QuickConnection>,
    pub redundancy: Option<RedundantTunnelStart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundantTunnelMemberStart {
    pub slot: RedundancyMemberSlot,
    pub lease_id: String,
    pub health_probe: Option<RedundantHealthProbe>,
}

pub struct RedundantTunnelStandbyStart {
    pub member: RedundantTunnelMemberStart,
    pub configuration: TunnelConfiguration,
}

impl fmt::Debug for RedundantTunnelStandbyStart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedundantTunnelStandbyStart")
            .field("member", &self.member)
            .field("configuration", &"<redacted>")
            .finish()
    }
}

#[derive(Debug)]
pub struct RedundantTunnelStart {
    pub warm_stop_v1: bool,
    pub async_stop_v1: bool,
    pub session_id: String,
    pub state: RedundancyState,
    pub operation_id: String,
    pub request_fingerprint: String,
    pub reserve_enabled: bool,
    pub virtual_address_v4: String,
    pub standby_desired: bool,
    pub active_lease_id: String,
    pub local_active_lease_id: String,
    pub role_generation: u64,
    pub membership_generation: u64,
    pub primary: RedundantTunnelMemberStart,
    pub standby: Option<RedundantTunnelStandbyStart>,
}

impl TunnelStartRequest {
    pub fn full_tunnel(configuration: TunnelConfiguration) -> Self {
        Self {
            protect_start: false,
            configuration,
            options: TunnelOptions::default(),
            quick_reconnect: QuickReconnect::Disabled,
            quick_connection: None,
            redundancy: None,
        }
    }
}

impl TunnelStartRequest {
    pub fn desktop_options(&self) -> DesktopTunnelOptions {
        DesktopTunnelOptions {
            protect_start: self.protect_start,
            ..DesktopTunnelOptions::from_tunnel_options(&self.options)
        }
    }
}

impl fmt::Debug for TunnelStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TunnelStartRequest")
            .field("configuration", &"<redacted>")
            .field("options", &self.options)
            .field("quick_reconnect", &self.quick_reconnect)
            .field("quick_connection", &self.quick_connection)
            .field("redundancy", &self.redundancy)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnection {
    pub lease_id: String,
    pub layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    pub egress_mode: EgressMode,
    pub allow_alternate: bool,
}

/// Non-secret scope for a local policy replacement owned by the native v2 session.
/// The lease identifies a CURRENT member, not necessarily the active member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedRedundantPolicyRequest {
    pub session_id: String,
    pub connection: QuickConnection,
    pub options: TunnelOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedRedundantPolicyOutcome {
    Applied,
    Unchanged,
    RolledBack,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuickReconnect {
    #[default]
    Disabled,
    Persistent,
    Until(i64),
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct TunnelOptions {
    pub application_mode: Option<SplitTunnelMode>,
    pub package_ids: Vec<String>,
    pub excluded_ipv4_cidrs: Vec<String>,
    pub exclude_local_networks: bool,
    pub policy_hash: Option<String>,
    pub dns_servers: Vec<IpAddr>,
    pub dns46_dot: Option<nelomai_contracts::Dns46DotCapability>,
    pub dns46_dot_expires_at_unix: i64,
}

impl fmt::Debug for TunnelOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TunnelOptions")
            .field("application_mode", &self.application_mode)
            .field("package_ids_count", &self.package_ids.len())
            .field("excluded_ipv4_cidrs_count", &self.excluded_ipv4_cidrs.len())
            .field("exclude_local_networks", &self.exclude_local_networks)
            .field("policy_hash", &self.policy_hash)
            .field("dns_servers_count", &self.dns_servers.len())
            .finish()
    }
}

impl TunnelOptions {
    pub fn has_same_effective_routes(&self, other: &Self) -> bool {
        self.application_mode == other.application_mode
            && self.package_ids == other.package_ids
            && self.excluded_ipv4_cidrs == other.excluded_ipv4_cidrs
            && self.exclude_local_networks == other.exclude_local_networks
    }

    pub fn validate(&self) -> Result<(), TunnelOptionsError> {
        if self.package_ids.len() > MAX_PACKAGE_IDS {
            return Err(TunnelOptionsError::new(
                "split_tunnel_selected_packages_limit",
            ));
        }
        if self.excluded_ipv4_cidrs.len() > MAX_IPV4_CIDRS {
            return Err(TunnelOptionsError::new("split_tunnel_cidrs_limit"));
        }
        if self.application_mode.is_none() && !self.package_ids.is_empty() {
            return Err(TunnelOptionsError::new(
                "split_tunnel_application_mode_missing",
            ));
        }
        if self
            .package_ids
            .iter()
            .any(|value| !valid_package_id(value))
        {
            return Err(TunnelOptionsError::new("split_tunnel_invalid_package_id"));
        }
        if self
            .package_ids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != self.package_ids.len()
        {
            return Err(TunnelOptionsError::new("split_tunnel_duplicate_package_id"));
        }
        if self
            .excluded_ipv4_cidrs
            .iter()
            .any(|value| !valid_ipv4_cidr(value))
        {
            return Err(TunnelOptionsError::new("split_tunnel_invalid_ipv4_cidr"));
        }
        Ok(())
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopTunnelOptions {
    /// Ephemeral Start requirement. Never inferred from split-tunnel settings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protect_start: bool,
    pub excluded_ipv4_cidrs: Vec<String>,
    pub exclude_local_networks: bool,
    pub policy_hash: Option<String>,
}

impl DesktopTunnelOptions {
    pub fn from_tunnel_options(options: &TunnelOptions) -> Self {
        if options.policy_hash.is_none() {
            return Self {
                exclude_local_networks: options.exclude_local_networks,
                ..Self::default()
            };
        }
        Self {
            protect_start: false,
            excluded_ipv4_cidrs: options.excluded_ipv4_cidrs.clone(),
            exclude_local_networks: options.exclude_local_networks,
            policy_hash: options.policy_hash.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), TunnelOptionsError> {
        if self.excluded_ipv4_cidrs.len() > MAX_IPV4_CIDRS {
            return Err(TunnelOptionsError::new("split_tunnel_cidrs_limit"));
        }
        // Local LAN bypass is also used by the no-policy Windows fallback.
        // Custom exclusions still require an authenticated policy identity.
        if self.policy_hash.is_none() && !self.excluded_ipv4_cidrs.is_empty() {
            return Err(TunnelOptionsError::new("split_tunnel_inactive_options"));
        }
        if self.policy_hash.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > MAX_POLICY_HASH_LENGTH || !value.is_ascii()
        }) {
            return Err(TunnelOptionsError::new("split_tunnel_invalid_policy_hash"));
        }
        let mut normalized = std::collections::HashSet::new();
        for value in &self.excluded_ipv4_cidrs {
            let network = value
                .parse::<ipnet::Ipv4Net>()
                .map_err(|_| TunnelOptionsError::new("split_tunnel_invalid_ipv4_cidr"))?;
            if network.addr() != network.network() || network.to_string() != *value {
                return Err(TunnelOptionsError::new(
                    "split_tunnel_noncanonical_ipv4_cidr",
                ));
            }
            if !normalized.insert(network) {
                return Err(TunnelOptionsError::new("split_tunnel_duplicate_ipv4_cidr"));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for DesktopTunnelOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DesktopTunnelOptions")
            .field("excluded_ipv4_cidrs_count", &self.excluded_ipv4_cidrs.len())
            .field("exclude_local_networks", &self.exclude_local_networks)
            .field("policy_hash_present", &self.policy_hash.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("{code}")]
pub struct TunnelOptionsError {
    code: &'static str,
}

impl TunnelOptionsError {
    fn new(code: &'static str) -> Self {
        Self { code }
    }

    pub fn stable_code(self) -> &'static str {
        self.code
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TunnelPlatform {
    Android,
    Windows,
    Linux,
    Macos,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelCapabilities {
    pub platform: TunnelPlatform,
    pub android_api_level: Option<u32>,
    pub address_split_tunnel: bool,
    pub application_split_tunnel: bool,
}

/// Additive commands on the authenticated local service channel.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchAction {
    Status,
    Arm,
    Release,
}

/// Native enforcement receipt. Application readiness is tracked separately.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchState {
    Off,
    Enforced,
}

/// Authenticated Linux status found an owned legacy policy that Start can repair.
pub const LEGACY_LINUX_OIF_POLICY: &str = "legacy_linux_oif_policy_unconfirmed";
pub const LEGACY_LINUX_LAN_POLICY: &str = "legacy_linux_lan_policy_unconfirmed";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TunnelStatus {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelMetrics {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    #[serde(default)]
    pub latest_handshake_epoch_millis: Option<u64>,
    pub probe_target: Option<String>,
}

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("tunnel backend rejected the operation: {0}")]
    Backend(String),
    #[error("tunnel options are invalid: {code}")]
    InvalidOptions { code: &'static str },
}

/// Stable native admission/IPC reasons only. Never log a free-form backend
/// message: it may contain configuration, keys or endpoints.
pub fn owned_policy_rejection_code(code: &str) -> Option<&str> {
    match code {
        "redundant_policy_busy"
        | "tunnel_operation_in_progress"
        | "redundant_policy_preflight_rejected"
        | "invalid_tunnel_request"
        | "tunnel_service_timeout"
        | "android_service_dispatch_unavailable"
        | "tunnel_backend_error" => Some(code),
        _ => None,
    }
}

/// The queued recovery command was rejected before native dispatch.
#[cfg(target_os = "macos")]
pub const WAKE_DISPATCH_DEFERRED: &str = "wake_dispatch_deferred";

#[cfg(target_os = "macos")]
pub type DispatchCancellation = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

#[cfg(target_os = "macos")]
/// Admission for a queued native recovery operation in this macOS wake.
pub struct WakeDispatchGuard {
    cancellation: Option<DispatchCancellation>,
    uptime_deadline: Option<std::time::Duration>,
    wake_stamp: Option<i64>,
    can_dispatch: Box<dyn Fn() -> bool + Send>,
}

#[cfg(target_os = "macos")]
impl WakeDispatchGuard {
    pub fn new(wake_stamp: Option<i64>, can_dispatch: impl Fn() -> bool + Send + 'static) -> Self {
        Self {
            cancellation: None,
            uptime_deadline: None,
            wake_stamp,
            can_dispatch: Box::new(can_dispatch),
        }
    }

    /// Revoke an unsent mutation while preserving the reply of one already dispatched.
    pub fn with_cancellation(
        mut self,
        revoked: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Self {
        self.cancellation = Some(Box::pin(revoked));
        self
    }

    pub fn take_cancellation(&mut self) -> Option<DispatchCancellation> {
        self.cancellation.take()
    }

    /// Absolute CLOCK_MONOTONIC_RAW deadline, shared by Runtime and Common.
    pub fn with_uptime_deadline(mut self, deadline: Option<std::time::Duration>) -> Self {
        self.uptime_deadline = deadline;
        self
    }

    pub fn uptime_deadline(&self) -> Option<std::time::Duration> {
        self.uptime_deadline
    }

    pub fn wake_stamp(&self) -> Option<i64> {
        self.wake_stamp
    }

    pub fn is_current(&self) -> bool {
        (self.can_dispatch)()
    }
}

/// Authority to dispatch one ordinary macOS stall rebind before its deadline.
#[cfg(target_os = "macos")]
pub struct StallRebindGuard {
    wake: Option<WakeDispatchGuard>,
    deadline: std::time::Instant,
    can_dispatch: Box<dyn Fn() -> bool + Send>,
}

#[cfg(target_os = "macos")]
impl StallRebindGuard {
    pub fn new(
        deadline: std::time::Instant,
        can_dispatch: impl Fn() -> bool + Send + 'static,
    ) -> Self {
        Self {
            wake: None,
            deadline,
            can_dispatch: Box::new(can_dispatch),
        }
    }

    pub fn with_wake(mut self, wake: WakeDispatchGuard) -> Self {
        self.wake = Some(wake);
        self
    }

    pub fn wake(&self) -> Option<&WakeDispatchGuard> {
        self.wake.as_ref()
    }

    pub fn deadline(&self) -> std::time::Instant {
        self.deadline
    }

    pub fn is_current(&self) -> bool {
        (self.can_dispatch)()
            && std::time::Instant::now() < self.deadline
            && self.wake.as_ref().is_none_or(WakeDispatchGuard::is_current)
    }
}

/// Read-only local route lookup executed off the async runtime, without
/// occupying the command channel used for Start and Stop.
pub type ProbeNetworkReader = Box<dyn FnOnce() -> Option<String> + Send>;

#[async_trait]
pub trait TunnelController: Send + Sync {
    /// Capability negotiated with the authenticated, selected native owner.
    async fn desktop_killswitch_supported(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    async fn desktop_killswitch(
        &self,
        _: KillSwitchAction,
    ) -> Result<KillSwitchState, TunnelError> {
        Err(TunnelError::Backend(
            "desktop_killswitch_unsupported".into(),
        ))
    }
    /// Release protection after the native owner verifies all its tunnel transports stopped.
    async fn release_stopped_killswitch(&self) -> Result<(), TunnelError> {
        Err(TunnelError::Backend(
            "desktop_killswitch_unsupported".into(),
        ))
    }
    async fn refresh_blocked_killswitch_split(
        &self,
        _: DesktopTunnelOptions,
    ) -> Result<KillSwitchState, TunnelError> {
        Err(TunnelError::Backend(
            "desktop_killswitch_unsupported".into(),
        ))
    }
    /// Capability of the selected native owner to replace a running
    /// ordinary tunnel's split policy in place.
    async fn desktop_live_split_supported(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    async fn refresh_live_split(&self, _: DesktopTunnelOptions) -> Result<(), TunnelError> {
        Err(TunnelError::Backend(
            "desktop_live_split_unsupported".into(),
        ))
    }
    #[cfg(target_os = "macos")]
    async fn refresh_live_split_guarded(
        &self,
        options: DesktopTunnelOptions,
        guard: WakeDispatchGuard,
    ) -> Result<(), TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.refresh_live_split(options).await
    }
    #[cfg(target_os = "macos")]
    async fn refresh_blocked_killswitch_split_guarded(
        &self,
        options: DesktopTunnelOptions,
        guard: WakeDispatchGuard,
    ) -> Result<KillSwitchState, TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.refresh_blocked_killswitch_split(options).await
    }
    /// Positive, authenticated proof that desktop cleanup left no pair and the
    /// helper is stopped. Unknown/unsupported is never absence or Stop authority.
    async fn desktop_redundancy_absent(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    /// Private desktop protocol support, separate from public split-tunnel capabilities.
    async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    async fn desktop_redundancy_command(
        &self,
        _command: redundancy::protocol::Command,
    ) -> Result<redundancy::protocol::Snapshot, TunnelError> {
        Err(TunnelError::Backend(
            "desktop_redundancy_unsupported".into(),
        ))
    }
    #[cfg(target_os = "macos")]
    async fn desktop_redundancy_command_guarded(
        &self,
        command: redundancy::protocol::Command,
        guard: WakeDispatchGuard,
    ) -> Result<redundancy::protocol::Snapshot, TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.desktop_redundancy_command(command).await
    }
    async fn start(&self, request: TunnelStartRequest) -> Result<(), TunnelError>;
    /// Associate a foreground Start with Core's existing unique operation ID.
    async fn start_for_attempt(
        &self,
        request: TunnelStartRequest,
        _operation_id: &str,
    ) -> Result<(), TunnelError> {
        self.start(request).await
    }
    async fn stop(&self) -> Result<(), TunnelError>;
    /// A separately supervised native VPN may verify a replacement owner.
    async fn stop_on_owner_eof(&self) -> Result<(), TunnelError> {
        self.stop().await
    }
    /// Prepare a same-lease local restart, not a user cancellation. Android
    /// replaces the transport at Start so its durable intent stays armed.
    async fn stop_for_restart(&self) -> Result<(), TunnelError> {
        self.stop().await
    }
    async fn start_for_restart(&self, request: TunnelStartRequest) -> Result<(), TunnelError> {
        self.start(request).await
    }
    /// Restart the ordinary macOS tunnel while the recovery still has dispatch authority.
    #[cfg(target_os = "macos")]
    async fn start_guarded(
        &self,
        request: TunnelStartRequest,
        guard: WakeDispatchGuard,
    ) -> Result<(), TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.start_for_restart(request).await
    }
    /// Core cleanup must not cancel an independent native session. Native
    /// owners enforce this at command execution, not just at a prior status read.
    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        self.stop().await
    }
    #[cfg(target_os = "macos")]
    async fn stop_if_unowned_guarded(&self, guard: WakeDispatchGuard) -> Result<(), TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend(WAKE_DISPATCH_DEFERRED.into()));
        }
        self.stop_if_unowned().await
    }
    /// Compensate a rejected Start without disarming protection that predates it.
    /// Platforms without retained enforcement keep the existing scoped cleanup.
    async fn stop_failed_start(&self, _operation_id: &str) -> Result<(), TunnelError> {
        if !matches!(self.status().await, Ok(TunnelStatus::Stopped)) {
            self.stop_if_unowned().await?;
        }
        Ok(())
    }
    /// Rebind the client UDP socket without replacing the panel lease.
    ///
    /// Returns `true` when the active backend performed a rebind and `false`
    /// when the platform does not support the operation.
    async fn rebind_udp(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    /// Rebind the ordinary macOS tunnel without a preliminary status query.
    #[cfg(target_os = "macos")]
    async fn rebind_udp_for_stall(&self, guard: StallRebindGuard) -> Result<bool, TunnelError> {
        if !guard.is_current() {
            return Err(TunnelError::Backend("udp_rebind_cancelled".into()));
        }
        self.rebind_udp().await
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError>;

    /// One observation. A running service still owns its tunnel while its
    /// adapter is down or the source address is undergoing duplicate detection.
    async fn status_with_readiness(&self) -> Result<(TunnelStatus, bool), TunnelError> {
        let status = self.status().await?;
        Ok((status, status == TunnelStatus::Running))
    }
    /// A retained interface still has an effective policy even after transport
    /// loss. Saved preferences alone must never count as its successful apply.
    async fn retains_protection(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    /// A native owner manages the whole v2 session, including its configurations.
    /// UI bootstrap must not recover it through the legacy single-lease API.
    async fn owns_redundant_session(&self) -> Result<bool, TunnelError> {
        Ok(false)
    }
    /// Replace only the current native-owned pair's policy. Never issue a new
    /// lease or pass the pair through the legacy single-tunnel restart path.
    async fn apply_owned_redundant_policy(
        &self,
        _request: OwnedRedundantPolicyRequest,
    ) -> Result<OwnedRedundantPolicyOutcome, TunnelError> {
        Err(TunnelError::InvalidOptions {
            code: "split_tunnel_native_policy_unsupported",
        })
    }
    async fn metrics(&self, _probe: bool) -> Result<Option<TunnelMetrics>, TunnelError> {
        Ok(None)
    }
    async fn physical_network_fingerprint(&self) -> Result<Option<String>, TunnelError> {
        Ok(None)
    }
    fn probe_network_reader(&self) -> Option<ProbeNetworkReader> {
        None
    }
    async fn capabilities(&self) -> Result<TunnelCapabilities, TunnelError> {
        Ok(TunnelCapabilities::default())
    }
}

fn valid_package_id(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    let mut segments = value.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let Some(second) = segments.next() else {
        return false;
    };
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|character| character.is_ascii_alphanumeric() || character == b'_')
    };
    first
        .bytes()
        .next()
        .is_some_and(|character| character.is_ascii_alphabetic())
        && valid_segment(first)
        && valid_segment(second)
        && segments.all(valid_segment)
}

fn valid_ipv4_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    address.parse::<Ipv4Addr>().is_ok()
        && prefix
            .parse::<u8>()
            .is_ok_and(|prefix_length| prefix_length <= 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_debug_never_contains_wireguard_material() {
        let configuration =
            TunnelConfiguration::new("[Interface]\nPrivateKey = never-log-this\n".to_string());
        let debug = format!("{configuration:?}");
        assert!(!debug.contains("never-log-this"));
        assert_eq!(debug, "TunnelConfiguration(<redacted>)");
    }

    #[test]
    fn configuration_can_be_consumed_once_by_a_tunnel_backend() {
        let configuration = TunnelConfiguration::new("config".to_string());
        assert_eq!(configuration.expose(), "config");
    }

    #[test]
    fn configuration_transport_requires_both_awg3_markers_in_interface() {
        let awg3 = TunnelConfiguration::new(
            "[Interface]\nHeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nContentPaddingAddition = 0-64\n\n[Peer]\nPublicKey = peer\n"
                .to_string(),
        );
        assert_eq!(awg3.transport(), TunnelTransport::AmneziaWg3);

        assert_eq!(
            detect_configuration_transport(
                "[Interface]\nHeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            ),
            TunnelTransport::WireGuard
        );
        assert_eq!(
            detect_configuration_transport(
                "[Interface]\nPrivateKey = secret\n[Peer]\nHeaderProtectionKey = value\nContentPaddingAddition = 0-64\n"
            ),
            TunnelTransport::WireGuard
        );
    }

    #[test]
    fn configuration_dns_override_replaces_interface_dns_only() {
        let mut configuration = TunnelConfiguration::new(
            "[Interface]\r\nPrivateKey = secret\r\nDNS = 1.1.1.1\r\n\r\n[Peer]\r\n# DNS = peer-comment\r\nPublicKey = peer\r\n"
                .to_string(),
        );

        configuration
            .override_dns(&[
                "9.9.9.9".parse().unwrap(),
                "149.112.112.112".parse().unwrap(),
            ])
            .unwrap();

        assert_eq!(
            configuration.expose(),
            "[Interface]\r\nPrivateKey = secret\r\n\r\nDNS = 9.9.9.9, 149.112.112.112\r\n[Peer]\r\n# DNS = peer-comment\r\nPublicKey = peer\r\n"
        );
    }

    #[test]
    fn configuration_dns_override_requires_interface() {
        let mut configuration = TunnelConfiguration::new("[Peer]\nPublicKey = peer\n".to_string());
        assert_eq!(
            configuration.override_dns(&["8.8.8.8".parse().unwrap()]),
            Err(TunnelConfigurationError::MissingInterface)
        );
    }

    #[test]
    fn tunnel_start_request_debug_redacts_configuration_packages_and_cidrs() {
        let request = TunnelStartRequest {
            protect_start: false,
            configuration: TunnelConfiguration::new(
                "[Interface]\nPrivateKey = never-log-this\n".to_string(),
            ),
            options: TunnelOptions {
                dns46_dot: None,
                dns46_dot_expires_at_unix: 0,
                application_mode: Some(SplitTunnelMode::ExcludeSelected),
                package_ids: vec!["com.example.secret".to_string()],
                excluded_ipv4_cidrs: vec!["203.0.113.0/24".to_string()],
                exclude_local_networks: true,
                policy_hash: Some("sha256:test".to_string()),
                dns_servers: vec!["8.8.8.8".parse().unwrap()],
            },
            quick_reconnect: QuickReconnect::Persistent,
            quick_connection: None,
            redundancy: Some(RedundantTunnelStart {
                warm_stop_v1: false,
                async_stop_v1: false,
                session_id: "session-1".to_string(),
                state: RedundancyState::Ready,
                operation_id: "operation-1".to_string(),
                request_fingerprint: "f".repeat(64),
                reserve_enabled: true,
                virtual_address_v4: "10.200.0.2/32".to_string(),
                standby_desired: true,
                active_lease_id: "lease-a".to_string(),
                local_active_lease_id: "lease-a".to_string(),
                role_generation: 0,
                membership_generation: 0,
                primary: RedundantTunnelMemberStart {
                    slot: nelomai_contracts::RedundancyMemberSlot::A,
                    lease_id: "lease-a".to_string(),
                    health_probe: Some(nelomai_contracts::RedundantHealthProbe {
                        kind: nelomai_contracts::HealthProbeKind::DnsA,
                        target_ipv4: "8.8.8.8".parse().unwrap(),
                        query_name: "nelomai.ru".to_string(),
                        timeout_ms: 4000,
                    }),
                },
                standby: Some(RedundantTunnelStandbyStart {
                    member: RedundantTunnelMemberStart {
                        slot: nelomai_contracts::RedundancyMemberSlot::B,
                        lease_id: "lease-b".to_string(),
                        health_probe: Some(nelomai_contracts::RedundantHealthProbe {
                            kind: nelomai_contracts::HealthProbeKind::DnsA,
                            target_ipv4: "8.8.8.8".parse().unwrap(),
                            query_name: "nelomai.ru".to_string(),
                            timeout_ms: 4000,
                        }),
                    },
                    configuration: TunnelConfiguration::new(
                        "[Interface]\nPrivateKey = standby-never-log-this\n".to_string(),
                    ),
                }),
            }),
        };

        let debug = format!("{request:?}");
        assert!(!debug.contains("never-log-this"));
        assert!(!debug.contains("com.example.secret"));
        assert!(!debug.contains("203.0.113.0/24"));
        assert!(!debug.contains("standby-never-log-this"));
        assert!(debug.contains("package_ids_count"));
    }

    #[test]
    fn tunnel_options_validate_packages_and_ipv4_cidrs() {
        let valid = TunnelOptions {
            dns46_dot: None,
            dns46_dot_expires_at_unix: 0,
            application_mode: Some(SplitTunnelMode::ExcludeSelected),
            package_ids: vec!["com.example.app_1".to_string()],
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".to_string()],
            exclude_local_networks: true,
            policy_hash: Some("sha256:test".to_string()),
            dns_servers: vec!["8.8.8.8".parse().unwrap()],
        };
        assert!(valid.validate().is_ok());

        let invalid_package = TunnelOptions {
            package_ids: vec!["com.example.bad package".to_string()],
            ..valid.clone()
        };
        assert_eq!(
            invalid_package.validate().unwrap_err().stable_code(),
            "split_tunnel_invalid_package_id"
        );

        let invalid_cidr = TunnelOptions {
            excluded_ipv4_cidrs: vec!["2001:db8::/32".to_string()],
            ..valid
        };
        assert_eq!(
            invalid_cidr.validate().unwrap_err().stable_code(),
            "split_tunnel_invalid_ipv4_cidr"
        );
    }

    #[test]
    fn policy_hash_does_not_change_effective_routes() {
        let first = TunnelOptions {
            dns46_dot: None,
            dns46_dot_expires_at_unix: 0,
            application_mode: Some(SplitTunnelMode::ExcludeSelected),
            package_ids: vec!["com.example.app".to_string()],
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".to_string()],
            exclude_local_networks: true,
            policy_hash: Some("sha256:first".to_string()),
            dns_servers: vec!["8.8.8.8".parse().unwrap()],
        };
        let second = TunnelOptions {
            policy_hash: Some("sha256:second".to_string()),
            ..first.clone()
        };
        let changed_route = TunnelOptions {
            excluded_ipv4_cidrs: vec!["198.51.100.0/24".to_string()],
            ..second.clone()
        };

        assert!(first.has_same_effective_routes(&second));
        assert!(!first.has_same_effective_routes(&changed_route));
    }

    #[test]
    fn desktop_options_are_redacted_and_require_canonical_unique_cidrs() {
        let options = DesktopTunnelOptions {
            protect_start: false,
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".to_string()],
            exclude_local_networks: true,
            policy_hash: Some("sha256:secret-policy".to_string()),
        };
        assert!(options.validate().is_ok());
        let debug = format!("{options:?}");
        assert!(!debug.contains("203.0.113.0"));
        assert!(!debug.contains("secret-policy"));

        let noncanonical = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["203.0.113.1/24".to_string()],
            ..options.clone()
        };
        assert_eq!(
            noncanonical.validate().unwrap_err().stable_code(),
            "split_tunnel_noncanonical_ipv4_cidr"
        );

        let duplicate = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".to_string(), "203.0.113.0/24".to_string()],
            ..options
        };
        assert_eq!(
            duplicate.validate().unwrap_err().stable_code(),
            "split_tunnel_duplicate_ipv4_cidr"
        );
    }
}
