use serde::{Deserialize, Serialize};
use std::{fmt, net::Ipv4Addr, num::NonZeroU64};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const MAX_CANDIDATES_OR_PROBES: usize = 20;

mod bounded_connection_items {
    use super::MAX_CANDIDATES_OR_PROBES;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T, S>(items: &[T], serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        if items.len() > MAX_CANDIDATES_OR_PROBES {
            return Err(<S::Error as serde::ser::Error>::custom(
                "connection item count exceeds 20",
            ));
        }
        items.serialize(serializer)
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Vec<T>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let items = Vec::<T>::deserialize(deserializer)?;
        if items.len() > MAX_CANDIDATES_OR_PROBES {
            return Err(<D::Error as serde::de::Error>::custom(
                "connection item count exceeds 20",
            ));
        }
        Ok(items)
    }
}

pub mod dispatcher;
mod runtime;
mod split_tunnel;

pub use runtime::{
    verify_container_manifest, verify_runtime_artifact_manifest,
    verify_runtime_release_set_manifest, ContainerManifestV1, RuntimeArtifactManifestV1,
    RuntimeFileRole, RuntimeFileV1, RuntimeIdentity, RuntimeManifestError,
    RuntimeReleaseArtifactV1, RuntimeReleaseSetManifestV1, RuntimeSlot, RuntimeSlotManifestV1,
    VerifiedContainerManifest, VerifiedRuntimeArtifactManifest, VerifiedRuntimeReleaseSetManifest,
    COMPILED_RUNTIME_CONTRACT_VERSION, CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
    RUNTIME_MANIFEST_SIGNATURE_DOMAIN, RUNTIME_RELEASE_SET_SIGNATURE_DOMAIN,
};

pub use split_tunnel::{
    SplitTunnelAddressRule, SplitTunnelAddressRuleKind, SplitTunnelAddressRuleScope,
    SplitTunnelAddressRuleUpdate, SplitTunnelApplyResult, SplitTunnelApplyStatus, SplitTunnelMode,
    SplitTunnelPolicy, SplitTunnelRevision, SplitTunnelSelectedPackage, SplitTunnelSettingsUpdate,
    SplitTunnelTimestampError, SplitTunnelTimestampField,
};

pub const API_PREFIX: &str = "/api/client/v1";
pub const CONTRACT_VERSION: &str = "1";
/// Approved numeric recovery address for the panel's TLS origins.
pub const PANEL_BACKUP_ADDRESS: Ipv4Addr = Ipv4Addr::new(45, 144, 221, 68);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum ApiVersion {
    #[serde(rename = "1")]
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessState {
    Active,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Tic,
    Stray,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    #[default]
    Wireguard,
    #[serde(rename = "amneziawg_3")]
    Amneziawg3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TicConnectionMode {
    Personal,
    Dynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    Standalone,
    ViaTak,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    #[default]
    Ipv4,
    PreferIpv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Android,
    Windows,
    Macos,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    Allocating,
    Issued,
    Connected,
    Warm,
    Released,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Access {
    pub state: AccessState,
    pub can_login: bool,
    pub can_connect: bool,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub platform: Platform,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PeerOption {
    pub id: String,
    pub interface_id: String,
    pub interface_name: String,
    pub slot: u32,
    pub name: String,
    pub comment: Option<String>,
    pub last_handshake_at: Option<String>,
    pub bound_to_app: bool,
    pub bound_to_this_device: bool,
    pub selectable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PeerOptions {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub peers: Vec<PeerOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AppNotification {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub url: Option<String>,
    pub created_at: String,
    pub read_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AppNotificationList {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub notifications: Vec<AppNotification>,
    pub unread_count: u32,
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AppNotificationReadResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub updated: u32,
    pub unread_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PushRegistrationRequest {
    pub provider: String,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PushRegistrationResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BindPeerRequest {
    pub peer_id: String,
    /// Automatic preference changes may only update this exact active binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_binding_id: Option<String>,
    /// Compare the preference state inside the active binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_preference_revision: Option<NonZeroU64>,
    pub preferred_layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    #[serde(default)]
    pub egress_mode: EgressMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PeerBinding {
    pub id: String,
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference_revision: Option<NonZeroU64>,
    pub interface_id: String,
    pub interface_name: String,
    pub slot: u32,
    pub preferred_layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    #[serde(default)]
    pub egress_mode: EgressMode,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PeerBindingResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub binding: Option<PeerBinding>,
    pub configuration: Option<String>,
}

impl fmt::Debug for PeerBindingResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerBindingResponse")
            .field("api_version", &self.api_version)
            .field("request_id", &self.request_id)
            .field("binding", &self.binding)
            .field(
                "configuration",
                &self.configuration.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerCandidate {
    pub candidate_id: String,
    pub layer: Layer,
    pub region_label: String,
    pub probe_url: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerCandidatesResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    #[serde(with = "bounded_connection_items")]
    pub candidates: Vec<ServerCandidate>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFailureCode {
    InvalidUrl,
    UnsupportedScheme,
    Timeout,
    NetworkError,
    HttpError,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub candidate_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<ProbeFailureCode>,
    pub measured_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResults {
    pub layer: Layer,
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(with = "bounded_connection_items")]
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerSelectionRequest {
    pub layer: Layer,
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(with = "bounded_connection_items")]
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerSelectionResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub candidate_id: String,
    pub layer: Layer,
    pub region_label: String,
    pub probe_url: String,
    pub selection_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Connection {
    pub lease_id: String,
    /// Present while the lease still requires whole-session Stop/cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The current runtime may hand this session's Stop cleanup to the panel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub async_stop_v1: bool,
    #[serde(default)]
    pub pool_id: Option<String>,
    pub layer: Layer,
    #[serde(default, skip_serializing_if = "is_wireguard_transport")]
    pub transport_protocol: TransportProtocol,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(default)]
    pub probe_url: Option<String>,
    pub status: LeaseStatus,
    pub pinned: bool,
    pub stopped_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BootstrapDefaults {
    pub layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateState {
    pub current_version: Option<String>,
    pub minimum_version: Option<String>,
    pub update_available: bool,
    pub required: bool,
    pub release_notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateManifest {
    pub version: String,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
    pub url: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Dns46DotWire")]
pub struct Dns46DotCapability {
    pub ready: bool,
    pub hostname: String,
    pub endpoint_ipv4s: Vec<String>,
}

#[derive(Deserialize)]
struct Dns46DotWire {
    ready: bool,
    hostname: String,
    endpoint_ipv4s: Vec<String>,
}

impl TryFrom<Dns46DotWire> for Dns46DotCapability {
    type Error = &'static str;
    fn try_from(value: Dns46DotWire) -> Result<Self, Self::Error> {
        let hostname = &value.hostname;
        let valid_name = hostname.is_ascii()
            && hostname.len() <= 253
            && hostname.split('.').count() >= 2
            && hostname.parse::<std::net::IpAddr>().is_err()
            && hostname.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            });
        let valid_address = |text: &String| {
            text.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                let [a, b, _, _] = ip.octets();
                ip.to_string() == *text
                    && !ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
                    && !ip.is_documentation()
                    && !ip.is_unspecified()
                    && a < 240
                    && a != 0
                    && !(a == 100 && (64..=127).contains(&b))
                    && !(a == 198 && (b == 18 || b == 19))
            })
        };
        if !value.ready
            || !valid_name
            || value.endpoint_ipv4s.is_empty()
            || value.endpoint_ipv4s.len() > 16
            || !value.endpoint_ipv4s.iter().all(valid_address)
            || value
                .endpoint_ipv4s
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != value.endpoint_ipv4s.len()
        {
            return Err("invalid DNS46 DoT capability");
        }
        Ok(Self {
            ready: true,
            hostname: value.hostname,
            endpoint_ipv4s: value.endpoint_ipv4s,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Bootstrap {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub access: Access,
    pub device: Device,
    pub binding: Option<PeerBinding>,
    pub connection: Option<Connection>,
    pub pinned_stray: Option<Connection>,
    pub defaults: BootstrapDefaults,
    pub update: UpdateState,
    #[serde(default)]
    pub capabilities: Option<ConnectionIntentCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConnectionIntentCapability {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns46_dot: Option<Dns46DotCapability>,
    pub revision: i64,
    pub expires_at: String,
    pub connection_intent_recovery_v1: bool,
}

impl ConnectionIntentCapability {
    pub fn expires_at_unix(&self) -> Option<i64> {
        OffsetDateTime::parse(&self.expires_at, &Rfc3339)
            .ok()
            .map(|expires_at| expires_at.unix_timestamp())
    }

    pub fn is_recovery_enabled_at(&self, now_unix: i64) -> bool {
        self.revision > 0
            && self.connection_intent_recovery_v1
            && self
                .expires_at_unix()
                .is_some_and(|expires_at| expires_at > now_unix)
    }
}

pub fn allows_new_connection_intent_operation(
    capability: Option<&ConnectionIntentCapability>,
    now_unix: i64,
) -> bool {
    capability.is_some_and(|capability| capability.is_recovery_enabled_at(now_unix))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConnectionIntentCapabilityResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    #[serde(flatten)]
    pub capability: ConnectionIntentCapability,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionStartRequest {
    pub operation_id: String,
    pub layer: Layer,
    pub tic_connection_mode: TicConnectionMode,
    pub route_mode: RouteMode,
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(with = "bounded_connection_items")]
    pub probes: Vec<ProbeResult>,
    pub allow_alternate: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_measured_selection: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_contract_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundancy_contract_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundancyState {
    Warming,
    Ready,
    Degraded,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundancyMemberHealth {
    Warming,
    Ready,
    Suspect,
    Unhealthy,
    Recovering,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthProbeKind {
    DnsA,
}

fn deserialize_health_query_name<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    let valid = !value.is_empty()
        && value.len() <= 253
        && value.is_ascii()
        && value == value.to_ascii_lowercase()
        && !value.ends_with('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|character| character.is_ascii_alphanumeric() || character == b'-')
        });
    if !valid {
        return Err(serde::de::Error::custom(
            "health probe query_name must be a canonical ASCII DNS name",
        ));
    }
    Ok(value)
}

fn deserialize_health_probe_timeout<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    if !(1000..=8000).contains(&value) {
        return Err(serde::de::Error::custom(
            "health probe timeout_ms must be between 1000 and 8000",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantHealthProbe {
    pub kind: HealthProbeKind,
    pub target_ipv4: Ipv4Addr,
    #[serde(deserialize_with = "deserialize_health_query_name")]
    pub query_name: String,
    #[serde(deserialize_with = "deserialize_health_probe_timeout")]
    pub timeout_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundancyMember {
    pub health: RedundancyMemberHealth,
    pub connection: Connection,
    pub configuration: String,
    pub health_probe: RedundantHealthProbe,
}

impl fmt::Debug for RedundancyMember {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedundancyMember")
            .field("health", &self.health)
            .field("connection", &self.connection)
            .field("configuration", &"<redacted>")
            .field("health_probe", &self.health_probe)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundancySession {
    #[serde(default)]
    pub async_stop_v1: bool,
    #[serde(default)]
    pub warm_stop_v1: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_lease_ids: Option<Vec<String>>,
    pub session_id: String,
    pub state: RedundancyState,
    pub role_generation: u64,
    pub membership_generation: u64,
    pub virtual_address_v4: String,
    pub standby_desired: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub standby: Option<RedundancyMember>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConnectionStartResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub connection: Connection,
    pub configuration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_probe: Option<RedundantHealthProbe>,
    pub reused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundancy: Option<RedundancySession>,
}

impl fmt::Debug for ConnectionStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionStartResponse")
            .field("api_version", &self.api_version)
            .field("request_id", &self.request_id)
            .field("connection", &self.connection)
            .field("configuration", &"<redacted>")
            .field("health_probe", &self.health_probe)
            .field("reused", &self.reused)
            .field("redundancy", &self.redundancy)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum RedundancyMemberSlot {
    #[serde(rename = "A")]
    A,
    #[serde(rename = "B")]
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundantSessionState {
    Allocating,
    Connected,
    Degraded,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantSessionView {
    pub session_id: String,
    pub state: RedundantSessionState,
    pub active_lease_id: Option<String>,
    pub slot_a_lease_id: Option<String>,
    pub slot_b_lease_id: Option<String>,
    pub standby_desired: bool,
    pub role_generation: u64,
    pub membership_generation: u64,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantRoleRequest {
    pub session_id: String,
    pub active_lease_id: String,
    pub expected_role_generation: u64,
    pub expected_membership_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundantRoleAction {
    Accepted,
    Acknowledged,
    Rebase,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantRoleResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub action: RedundantRoleAction,
    pub local_active_lease_id: String,
    pub session: RedundantSessionView,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantStandbyReleaseRequest {
    pub session_id: String,
    pub inactive_lease_id: String,
    pub expected_role_generation: u64,
    pub expected_membership_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedundantStandbyAcquireRequest {
    pub operation_id: String,
    pub session_id: String,
    pub expected_role_generation: u64,
    pub expected_membership_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_lease_id: Option<String>,
    #[serde(with = "bounded_connection_items")]
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantCandidateCommitRequest {
    pub session_id: String,
    pub candidate_lease_id: String,
    pub expected_active_lease_id: String,
    pub expected_role_generation: u64,
    pub expected_membership_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantSessionResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub session: RedundantSessionView,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantStandbyAcquireResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub session: RedundantSessionView,
    pub candidate_lease_id: String,
    pub candidate_slot: RedundancyMemberSlot,
    pub connection: Connection,
    pub configuration: String,
    pub health_probe: RedundantHealthProbe,
    pub reused: bool,
}

impl fmt::Debug for RedundantStandbyAcquireResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedundantStandbyAcquireResponse")
            .field("api_version", &self.api_version)
            .field("request_id", &self.request_id)
            .field("session", &self.session)
            .field("candidate_lease_id", &self.candidate_lease_id)
            .field("candidate_slot", &self.candidate_slot)
            .field("connection", &self.connection)
            .field("configuration", &"<redacted>")
            .field("health_probe", &self.health_probe)
            .field("reused", &self.reused)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryContractV2;

impl Serialize for RecoveryContractV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u32(2)
    }
}

impl<'de> Deserialize<'de> for RecoveryContractV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match u32::deserialize(deserializer)? {
            2 => Ok(Self),
            _ => Err(<D::Error as serde::de::Error>::custom(
                "redundant stop requires recovery contract version 2",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RedundantStopRequest {
    #[serde(default, skip_serializing_if = "is_false")]
    pub background_cleanup: bool,
    pub operation_id: String,
    pub lease_id: String,
    pub recovery_contract_version: RecoveryContractV2,
    pub session_id: String,
    /// Send only after negotiating warm_stop_v1 and confirming the last local
    /// active role. Absence preserves the full-release contract of old clients.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retain_active_peer: bool,
}

impl RedundantStopRequest {
    pub fn request_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut value = serde_json::json!({"kind": "redundant_stop", "operation_id": self.operation_id,
            "session_id": self.session_id, "lease_id": self.lease_id});
        if self.retain_active_peer {
            value["retain_active_peer"] = true.into();
        }
        if self.background_cleanup {
            value["background_cleanup"] = true.into();
        }
        format!("{:x}", Sha256::digest(value.to_string().as_bytes()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConnectionOperationRequest {
    /// Pin changes of a V2 base peer must not outlive their owning session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub operation_id: String,
    pub lease_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StopAcceptance {
    pub operation_id: String,
    pub session_id: String,
    pub lease_id: String,
    #[serde(deserialize_with = "deserialize_true")]
    pub accepted: bool,
    pub cleanup_pending: bool,
}

impl StopAcceptance {
    pub fn matches_request(&self, request: &RedundantStopRequest) -> bool {
        request.background_cleanup
            && self.accepted
            && self.operation_id == request.operation_id
            && self.session_id == request.session_id
            && self.lease_id == request.lease_id
    }
}

fn deserialize_true<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(<D::Error as serde::de::Error>::custom(
            "Stop acceptance must be true",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConnectionOperationResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_acceptance: Option<StopAcceptance>,
    pub api_version: ApiVersion,
    pub request_id: String,
    pub connection: Connection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Start,
    RedundantStart,
    RedundantStop,
    StalledStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    NotFound,
    Pending,
    Applying,
    Compensating,
    Applied,
    Terminal,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OperationReconcileRequest {
    pub operation_id: String,
    pub kind: OperationKind,
    #[serde(default = "default_recovery_contract_version")]
    pub contract_version: u32,
    pub request_fingerprint: String,
    #[serde(default)]
    pub cancel_if_absent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OperationReconcileResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_acceptance: Option<StopAcceptance>,
    pub api_version: ApiVersion,
    pub request_id: String,
    pub state: OperationState,
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_lease_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub previous_warm_releases_unknown: bool,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub lease_status: Option<LeaseStatus>,
    #[serde(default)]
    pub retry_count: u32,
    #[serde(default)]
    pub next_attempt_at: Option<String>,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

const fn is_wireguard_transport(value: &TransportProtocol) -> bool {
    matches!(value, TransportProtocol::Wireguard)
}

const fn default_recovery_contract_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub request_id: String,
    pub code: String,
    pub message: String,
}
