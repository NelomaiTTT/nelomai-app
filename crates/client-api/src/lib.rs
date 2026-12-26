#[cfg(any(target_os = "android", all(test, unix)))]
mod android_probe;
mod blocking;
mod panel_dns;
pub use panel_dns::{
    execute_panel_request, panel_backup_url, panel_http_client_builder, resolve_panel_addresses,
};

use futures_util::StreamExt;
use nelomai_contracts::{
    Access, ApiVersion, AppNotificationList, AppNotificationReadResponse, BindPeerRequest,
    Bootstrap, ConnectionIntentCapabilityResponse, ConnectionOperationRequest,
    ConnectionOperationResponse, ConnectionStartRequest, ConnectionStartResponse, EgressMode,
    ErrorPayload, Layer, OperationReconcileRequest, OperationReconcileResponse,
    PeerBindingResponse, PeerOptions, Platform, ProbeFailureCode, PushRegistrationRequest,
    PushRegistrationResponse, RedundantCandidateCommitRequest, RedundantRoleRequest,
    RedundantRoleResponse, RedundantSessionResponse, RedundantStandbyAcquireRequest,
    RedundantStandbyAcquireResponse, RedundantStandbyReleaseRequest, RedundantStopRequest,
    ServerCandidatesResponse, ServerSelectionRequest, ServerSelectionResponse,
    SplitTunnelAddressRuleScope, SplitTunnelAddressRuleUpdate, SplitTunnelApplyResult,
    SplitTunnelPolicy, SplitTunnelRevision, SplitTunnelSettingsUpdate, API_PREFIX,
};
use nelomai_contracts::{RuntimeIdentity, RuntimeSlot};
use reqwest::{
    header::{HeaderValue, InvalidHeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER},
    Client as HttpClient, RequestBuilder, Response, StatusCode, Url,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod control_transport;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub use control_transport::UpdateTransport;

/// Advisory headers on an otherwise unchanged V2 session Stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStopHint {
    HandshakeTimeout,
    DataPlaneStalled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseHistoryEntry {
    pub version: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseHistory {
    pub api_version: ApiVersion,
    pub platform: Platform,
    pub entries: Vec<ReleaseHistoryEntry>,
}

/// Exact panel target DTO: a target never assigns a server generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeTarget {
    pub container_version: String,
    pub runtime_version: String,
    pub runtime_contract_version: u32,
    pub runtime_slot: RuntimeSlot,
}

impl RuntimeTarget {
    pub fn from_identity(identity: &RuntimeIdentity) -> Self {
        Self {
            container_version: identity.container_version.clone(),
            runtime_version: identity.runtime_version.clone(),
            runtime_contract_version: identity.runtime_contract_version,
            runtime_slot: identity.slot,
        }
    }

    pub fn identity(&self, generation: Option<u64>) -> Result<RuntimeIdentity, ClientApiError> {
        let identity = RuntimeIdentity {
            container_version: self.container_version.clone(),
            runtime_version: self.runtime_version.clone(),
            runtime_contract_version: self.runtime_contract_version,
            slot: self.runtime_slot,
            session_generation: generation,
        };
        identity
            .validate()
            .map_err(|_| ClientApiError::InvalidPayload {
                code: "invalid_runtime_identity",
            })?;
        Ok(identity)
    }
}

/// Runtime password ingress. The trusted owner supplies platform and target
/// identity, and reads install identity from protected storage.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLogin {
    pub login: String,
    pub password: String,
    pub device_name: String,
}
impl fmt::Debug for RuntimeLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeLogin")
            .field("credentials", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAuthState {
    Active,
    RecoveryRequired,
    LogoutPending,
    LoggedOut,
    AuthenticationOutcomeUnknown,
}

/// One broker-issued credential/identity pair. Runtime transport may carry this
/// access-only record, never the protected auth store or refresh token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AccessSnapshotWire", into = "AccessSnapshotWire")]
pub struct AccessSnapshot {
    access_token: String,
    identity: RuntimeIdentity,
    auth_epoch: u64,
    family: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessSnapshotWire {
    access_token: String,
    identity: RuntimeIdentity,
    auth_epoch: u64,
    family: String,
}
impl TryFrom<AccessSnapshotWire> for AccessSnapshot {
    type Error = ClientApiError;
    fn try_from(wire: AccessSnapshotWire) -> Result<Self, Self::Error> {
        Self::new(
            wire.access_token,
            wire.identity,
            wire.auth_epoch,
            wire.family,
        )
    }
}
impl From<AccessSnapshot> for AccessSnapshotWire {
    fn from(value: AccessSnapshot) -> Self {
        Self {
            access_token: value.access_token,
            identity: value.identity,
            auth_epoch: value.auth_epoch,
            family: value.family,
        }
    }
}
impl AccessSnapshot {
    pub fn new(
        access_token: String,
        identity: RuntimeIdentity,
        auth_epoch: u64,
        family: String,
    ) -> Result<Self, ClientApiError> {
        identity
            .validate()
            .map_err(|_| ClientApiError::InvalidPayload {
                code: "invalid_runtime_identity",
            })?;
        if identity.session_generation.is_none() || access_token.is_empty() || family.is_empty() {
            return Err(ClientApiError::InvalidPayload {
                code: "unenrolled_runtime_access",
            });
        }
        Ok(Self {
            access_token,
            identity,
            auth_epoch,
            family,
        })
    }
    pub fn access_token(&self) -> &str {
        &self.access_token
    }
    pub fn identity(&self) -> &RuntimeIdentity {
        &self.identity
    }
    /// Complete immutable Bearer/header pair for owner-authorized transports
    /// such as the native updater. Never log or persist the returned headers.
    pub fn bearer_headers(&self) -> [(&'static str, String); 7] {
        [
            ("authorization", format!("Bearer {}", self.access_token)),
            (
                "x-nelomai-app-version",
                self.identity.container_version.clone(),
            ),
            (
                "x-nelomai-container-version",
                self.identity.container_version.clone(),
            ),
            (
                "x-nelomai-runtime-version",
                self.identity.runtime_version.clone(),
            ),
            (
                "x-nelomai-runtime-contract-version",
                self.identity.runtime_contract_version.to_string(),
            ),
            (
                "x-nelomai-runtime-slot",
                match self.identity.slot {
                    RuntimeSlot::Latest => "latest",
                    RuntimeSlot::Stable => "stable",
                }
                .into(),
            ),
            (
                "x-nelomai-session-generation",
                self.identity
                    .session_generation
                    .expect("validated access snapshot has enrolled identity")
                    .to_string(),
            ),
        ]
    }
    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }
    pub fn family(&self) -> &str {
        &self.family
    }
}
impl fmt::Debug for AccessSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessSnapshot")
            .field("access_token", &"<redacted>")
            .field("identity", &self.identity)
            .field("auth_epoch", &self.auth_epoch)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeResumeRequest {
    pub refresh_token: String,
    pub operation_id: String,
    pub expected_session_generation: Option<u64>,
    pub target_identity: RuntimeTarget,
    pub reconcile_operation_id: String,
    pub decision: String,
}
impl fmt::Debug for RuntimeResumeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeResumeRequest")
            .field("refresh_token", &"<redacted>")
            .field("operation_id", &self.operation_id)
            .field("target_identity", &self.target_identity)
            .finish()
    }
}

/// The panel calls this field runtime_slot, unlike the internal identity DTO.
#[derive(Serialize, Deserialize)]
struct RuntimeIdentityWire {
    #[serde(flatten)]
    target: RuntimeTarget,
    session_generation: Option<u64>,
}
fn serialize_identity<S: serde::Serializer>(
    identity: &RuntimeIdentity,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    RuntimeIdentityWire {
        target: RuntimeTarget::from_identity(identity),
        session_generation: identity.session_generation,
    }
    .serialize(serializer)
}
fn deserialize_identity<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<RuntimeIdentity, D::Error> {
    let wire = RuntimeIdentityWire::deserialize(de)?;
    let identity = wire
        .target
        .identity(wire.session_generation)
        .map_err(serde::de::Error::custom)?;
    if identity.session_generation.is_none() {
        return Err(serde::de::Error::custom("missing confirmed generation"));
    }
    Ok(identity)
}

#[derive(Clone, Deserialize)]
pub struct RuntimeResumeResponse {
    #[serde(deserialize_with = "deserialize_identity")]
    pub identity: RuntimeIdentity,
    pub access_token: String,
    pub token_type: String,
    pub access_expires_in: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSwitchState {
    Clean,
    Retry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSwitchReconcileRequest {
    pub operation_id: String,
    pub source_identity: Option<RuntimeIdentity>,
    pub target_identity: RuntimeTarget,
    pub expected_session_generation: Option<u64>,
    pub cleanup_contract_version: u32,
    pub lease_ids: Vec<String>,
    pub redundant_session_ids: Vec<String>,
    pub client_operation_ids: Vec<String>,
}

#[derive(Serialize)]
struct RuntimeIdentityRequestWire<'a> {
    container_version: &'a str,
    runtime_version: &'a str,
    runtime_contract_version: u32,
    runtime_slot: RuntimeSlot,
    session_generation: Option<u64>,
}

impl Serialize for RuntimeSwitchReconcileRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            operation_id: &'a str,
            source_identity: Option<RuntimeIdentityRequestWire<'a>>,
            target_identity: &'a RuntimeTarget,
            expected_session_generation: Option<u64>,
            cleanup_contract_version: u32,
            lease_ids: &'a [String],
            redundant_session_ids: &'a [String],
            client_operation_ids: &'a [String],
        }
        let source_identity =
            self.source_identity
                .as_ref()
                .map(|identity| RuntimeIdentityRequestWire {
                    container_version: &identity.container_version,
                    runtime_version: &identity.runtime_version,
                    runtime_contract_version: identity.runtime_contract_version,
                    runtime_slot: identity.slot,
                    session_generation: identity.session_generation,
                });
        Wire {
            operation_id: &self.operation_id,
            source_identity,
            target_identity: &self.target_identity,
            expected_session_generation: self.expected_session_generation,
            cleanup_contract_version: self.cleanup_contract_version,
            lease_ids: &self.lease_ids,
            redundant_session_ids: &self.redundant_session_ids,
            client_operation_ids: &self.client_operation_ids,
        }
        .serialize(serializer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSwitchReconcileResponse {
    pub state: RuntimeSwitchState,
    pub operation_id: String,
    pub retired_lease_ids: Vec<String>,
    pub retired_session_ids: Vec<String>,
    pub retired_operation_ids: Vec<String>,
    pub retry_after_seconds: Option<u32>,
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupersedeRequest {
    pub refresh_token: String,
    pub operation_id: String,
    pub superseded_reconcile_operation_id: String,
    pub expected_session_generation: Option<u64>,
    pub target_identity: RuntimeTarget,
}
impl fmt::Debug for RuntimeSupersedeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeSupersedeRequest")
            .field("operation_id", &self.operation_id)
            .field(
                "superseded_reconcile_operation_id",
                &self.superseded_reconcile_operation_id,
            )
            .field("target_identity", &self.target_identity)
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupersedeResponse {
    pub state: RuntimeSwitchState,
    pub reconcile_operation_id: String,
    pub retry_after_seconds: Option<u32>,
}

fn canonical_operation_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value)
}

fn valid_switch_ids(values: &[String]) -> bool {
    values.len() <= RUNTIME_SWITCH_IDS_LIMIT
        && values.iter().all(|value| {
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
        })
        && values.iter().collect::<HashSet<_>>().len() == values.len()
}

fn validate_runtime_switch_request(
    request: &RuntimeSwitchReconcileRequest,
) -> Result<(), ClientApiError> {
    request.target_identity.identity(None)?;
    let source_valid = match &request.source_identity {
        Some(identity) => {
            identity.validate().is_ok()
                && identity.session_generation.is_some()
                && identity.session_generation == request.expected_session_generation
        }
        None => request.expected_session_generation.is_none(),
    };
    if !canonical_operation_id(&request.operation_id)
        || !source_valid
        || request.cleanup_contract_version != 1
        || !valid_switch_ids(&request.lease_ids)
        || !valid_switch_ids(&request.redundant_session_ids)
        || !valid_switch_ids(&request.client_operation_ids)
    {
        return Err(ClientApiError::InvalidPayload {
            code: "invalid_runtime_switch_request",
        });
    }
    Ok(())
}

fn validate_runtime_switch_response(
    request: &RuntimeSwitchReconcileRequest,
    response: &RuntimeSwitchReconcileResponse,
) -> Result<(), ClientApiError> {
    if response.operation_id != request.operation_id
        || !valid_switch_ids(&response.retired_lease_ids)
        || !valid_switch_ids(&response.retired_session_ids)
        || !valid_switch_ids(&response.retired_operation_ids)
        || response
            .retry_after_seconds
            .is_some_and(|seconds| !(1..=30).contains(&seconds))
    {
        return Err(ClientApiError::InvalidPayload {
            code: "invalid_runtime_switch_response",
        });
    }
    Ok(())
}
impl fmt::Debug for RuntimeResumeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeResumeResponse")
            .field("identity", &self.identity)
            .field("access_token", &"<redacted>")
            .finish()
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLogoutRequest {
    pub operation_id: String,
    pub refresh_token: String,
}
impl fmt::Debug for RuntimeLogoutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeLogoutRequest")
            .field("operation_id", &self.operation_id)
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}
#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeLogoutResponse {
    pub code: String,
    pub cleanup_reconcile_operation_id: Option<String>,
}

const SPLIT_TUNNEL_POLICY_RESPONSE_LIMIT: usize = 1024 * 1024;
const SPLIT_TUNNEL_SETTINGS_REQUEST_LIMIT: usize = 256 * 1024;
const SPLIT_TUNNEL_SELECTED_PACKAGES_LIMIT: usize = 512;
const RUNTIME_SWITCH_IDS_LIMIT: usize = 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct LoginRequest {
    pub login: String,
    pub password: String,
    pub install_secret: String,
    pub device_name: String,
    pub platform: Platform,
    pub platform_version: Option<String>,
    pub architecture: String,
    pub app_version: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginRequest")
            .field("login", &self.login)
            .field("password", &"<redacted>")
            .field("install_secret", &"<redacted>")
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .field("platform_version", &self.platform_version)
            .field("architecture", &self.architecture)
            .field("app_version", &self.app_version)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshModeV1 {
    Refresh,
    RecoverLegacyPending,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct RecoverableRefreshRequest {
    pub contract_version: u32,
    pub operation_id: String,
    pub device_id: String,
    #[serde(serialize_with = "serialize_identity")]
    pub source_identity: RuntimeIdentity,
    pub mode: RefreshModeV1,
    pub refresh_token: String,
    pub install_secret: String,
}
impl fmt::Debug for RecoverableRefreshRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverableRefreshRequest")
            .field("operation_id", &self.operation_id)
            .field("mode", &self.mode)
            .field("credentials", &"<redacted>")
            .finish()
    }
}
impl ClientApi {
    pub async fn refresh_for_runtime_switch(
        &self,
        request: &RecoverableRefreshRequest,
    ) -> Result<TokenResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("auth/refresh-recoverable/runtime-switch")?)
                .json(request),
        )
        .await
    }

    pub async fn recover_legacy_refresh_for_reconcile(
        &self,
        request: &RecoverableRefreshRequest,
        reconcile_operation_id: &str,
    ) -> Result<TokenResponse, ClientApiError> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(flatten)]
            refresh: &'a RecoverableRefreshRequest,
            reconcile_operation_id: &'a str,
        }
        self.send_json(
            self.http
                .post(self.endpoint("auth/refresh-recoverable/runtime-switch")?)
                .json(&Wire {
                    refresh: request,
                    reconcile_operation_id,
                }),
        )
        .await
    }

    /// Only native updater requests can borrow the physical connector. URLs are
    /// constrained to the configured panel's update routes and exact origins.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub fn update_transport(
        &self,
        url: &Url,
    ) -> Result<control_transport::UpdateTransport, ClientApiError> {
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !(url.path().starts_with("/api/client/v1/updates/manifest/")
                || url.path().starts_with("/api/client/v1/updates/artifacts/"))
        {
            return Err(ClientApiError::InvalidPayload {
                code: "invalid_update_endpoint",
            });
        }
        self.http
            .control
            .as_ref()
            .ok_or(ClientApiError::ControlTransportUnavailable)?
            .update_transport(url)
    }

    /// Best-effort desktop dial failure diagnostics: allowlisted codes and
    /// elapsed time only, with no request data or authentication material.
    /// Runs outside async workers; events may be dropped if log jobs saturate.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub fn with_control_diagnostics(
        self,
        observe: impl Fn(&'static str, u64) + Send + Sync + 'static,
    ) -> Self {
        if let Some(control) = &self.http.control {
            control.set_observer(Arc::new(observe));
        }
        self
    }
    pub async fn refresh_recoverable(
        &self,
        request: &RecoverableRefreshRequest,
    ) -> Result<TokenResponse, ClientApiError> {
        let response = self
            .send_request(
                self.http
                    .post(self.endpoint("auth/refresh-recoverable")?)
                    .json(request),
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            // The refresh broker only needs the status and retry delay.
            // Reading the error body could exhaust the IPC deadline.
            let retry_after_seconds =
                parse_retry_after_seconds(response.headers().get(RETRY_AFTER));
            if retry_after_seconds.is_some() {
                return Err(ClientApiError::InvalidErrorResponse {
                    status,
                    retry_after_seconds,
                });
            }
        }
        Self::json_response(response).await
    }
}

impl fmt::Debug for RefreshRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshRequest")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthDevice {
    pub id: String,
    pub name: String,
    pub platform: Platform,
    pub container_version: Option<String>,
    pub runtime_version: Option<String>,
    pub runtime_contract_version: Option<u32>,
    pub runtime_slot: Option<RuntimeSlot>,
    pub session_generation: Option<u64>,
}

impl AuthDevice {
    pub fn confirmed_identity(&self) -> Result<RuntimeIdentity, ClientApiError> {
        let missing = || ClientApiError::InvalidPayload {
            code: "unenrolled_runtime_identity",
        };
        RuntimeTarget {
            container_version: self.container_version.clone().ok_or_else(missing)?,
            runtime_version: self.runtime_version.clone().ok_or_else(missing)?,
            runtime_contract_version: self.runtime_contract_version.ok_or_else(missing)?,
            runtime_slot: self.runtime_slot.ok_or_else(missing)?,
        }
        .identity(Some(self.session_generation.ok_or_else(missing)?))
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct TokenResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub token_type: String,
    pub access_token: String,
    pub access_expires_in: u64,
    pub refresh_token: String,
    pub refresh_expires_in: u64,
    pub access: Access,
    pub device: AuthDevice,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct BackgroundTokenResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub token: String,
    pub expires_in: u64,
}

impl fmt::Debug for BackgroundTokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BackgroundTokenResponse")
            .field("api_version", &self.api_version)
            .field("request_id", &self.request_id)
            .field("token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenResponse")
            .field("api_version", &self.api_version)
            .field("request_id", &self.request_id)
            .field("token_type", &self.token_type)
            .field("access_token", &"<redacted>")
            .field("access_expires_in", &self.access_expires_in)
            .field("refresh_token", &"<redacted>")
            .field("refresh_expires_in", &self.refresh_expires_in)
            .field("access", &self.access)
            .field("device", &self.device)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SuccessResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub ok: bool,
}

/// Report-time identity only. Absent fields stay absent on legacy queue replay.
#[derive(Debug, Default, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DiagnosticRuntimeIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_slot: Option<RuntimeSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_contract_version: Option<u32>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DiagnosticUploadRequest {
    #[serde(flatten)]
    pub runtime_identity: DiagnosticRuntimeIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    pub trigger: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_started_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_ended_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_lease_id: Option<String>,
    pub generated_at_unix: i64,
    pub app_version: String,
    pub platform_version: Option<String>,
    pub architecture: String,
    pub application_log: String,
    pub helper_log: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logcat_log: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_incidents: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<DiagnosticResourceUsage>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DiagnosticResourceUsage {
    pub measurement_mode: String,
    pub session_duration_ms: u64,
    pub components: Vec<DiagnosticResourceComponent>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DiagnosticResourceComponent {
    pub component: String,
    pub source: String,
    pub process_id: Option<u64>,
    pub process_name: Option<String>,
    pub cpu_user_ms: Option<u64>,
    pub cpu_system_ms: Option<u64>,
    pub cpu_average_basis_points: Option<u64>,
    pub current_resident_memory_bytes: Option<u64>,
    pub peak_resident_memory_bytes: Option<u64>,
    pub current_proportional_memory_bytes: Option<u64>,
    pub current_private_dirty_memory_bytes: Option<u64>,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    pub page_faults: Option<u64>,
    pub minor_page_faults: Option<u64>,
    pub major_page_faults: Option<u64>,
    pub voluntary_context_switches: Option<u64>,
    pub involuntary_context_switches: Option<u64>,
    pub network_rx_bytes: Option<u64>,
    pub network_tx_bytes: Option<u64>,
    pub cpu_charge_milliamp_milliseconds: Option<u64>,
    pub mobile_charge_milliamp_milliseconds: Option<u64>,
    pub wifi_charge_milliamp_milliseconds: Option<u64>,
}

impl fmt::Debug for DiagnosticUploadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DiagnosticUploadRequest")
            .field("report_id", &self.report_id)
            .field("trigger", &self.trigger)
            .field("tunnel_session_id", &self.tunnel_session_id)
            .field("sequence", &self.sequence)
            .field("connection_lease_id", &self.connection_lease_id)
            .field("generated_at_unix", &self.generated_at_unix)
            .field("app_version", &self.app_version)
            .field("platform_version", &self.platform_version)
            .field("architecture", &self.architecture)
            .field("application_log", &"<redacted>")
            .field(
                "helper_log",
                &self.helper_log.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "network_incidents",
                &self.network_incidents.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "logcat_log",
                &self.logcat_log.as_ref().map(|_| "<redacted>"),
            )
            .field("resource_usage", &self.resource_usage)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticUploadResponse {
    pub api_version: ApiVersion,
    pub request_id: String,
    pub report_id: String,
    pub received_bytes: u64,
}

#[derive(Debug, Error)]
pub enum ClientApiError {
    #[error("invalid panel URL: {0}")]
    InvalidBaseUrl(String),
    #[error("request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("physical control transport unavailable")]
    ControlTransportUnavailable,
    #[error("invalid application version header")]
    InvalidAppVersion(#[from] InvalidHeaderValue),
    #[error("{code}: {message}")]
    Api {
        status: StatusCode,
        request_id: String,
        code: String,
        message: String,
        retry_after_seconds: Option<u64>,
    },
    #[error("panel returned an invalid error response ({status})")]
    InvalidErrorResponse {
        status: StatusCode,
        retry_after_seconds: Option<u64>,
    },
    #[error("{code}")]
    InvalidPayload { code: &'static str },
    #[error("{code}: payload exceeds the {limit_bytes}-byte limit")]
    PayloadTooLarge {
        code: &'static str,
        limit_bytes: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateBootstrapFailure {
    Temporary,
    Definite,
}

impl UpdateBootstrapFailure {
    fn classify(error: ClientApiError) -> Self {
        let temporary = match error {
            ClientApiError::Transport(error) => {
                error.is_timeout() || is_transient_http_io_failure(&error)
            }
            ClientApiError::ControlTransportUnavailable => true,
            ClientApiError::Api { status, .. }
            | ClientApiError::InvalidErrorResponse { status, .. } => status.is_server_error(),
            _ => false,
        };
        if temporary {
            Self::Temporary
        } else {
            Self::Definite
        }
    }
}

/// Identifies an interrupted HTTP exchange or unavailable network path.
/// An interruption does not prove that the request is safe to replay.
pub fn is_transient_http_io_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::{Error, ErrorKind};

    let mut cause = Some(error);
    while let Some(error) = cause {
        let io_error = error.downcast_ref::<Error>();
        if error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
            || io_error.is_some_and(|error| {
                matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::BrokenPipe
                        | ErrorKind::UnexpectedEof
                )
            })
        {
            return true;
        }
        // Some connectors wrap the concrete I/O error in ErrorKind::Other.
        // io::Error::source can skip the wrapper's inner I/O error itself.
        cause = io_error
            .and_then(Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| error.source());
    }
    false
}

/// Definitive password-login refusals: the panel issued no session for this
/// attempt. Only these fixed codes may cross private auth IPC, never panel text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginRejection {
    InvalidCredentials,
    AppAccessUnavailable,
    DeviceLimitReached,
    LoginRateLimited,
    InvalidRequest,
}

impl LoginRejection {
    pub fn from_error(error: &ClientApiError) -> Option<Self> {
        let ClientApiError::Api { status, code, .. } = error else {
            return None;
        };
        match (status.as_u16(), code.as_str()) {
            (401, "invalid_credentials") => Some(Self::InvalidCredentials),
            (403, "app_access_unavailable") => Some(Self::AppAccessUnavailable),
            (409, "device_limit_reached") => Some(Self::DeviceLimitReached),
            (429, "login_rate_limited") => Some(Self::LoginRateLimited),
            (422, "invalid_request") => Some(Self::InvalidRequest),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::AppAccessUnavailable => "app_access_unavailable",
            Self::DeviceLimitReached => "device_limit_reached",
            Self::LoginRateLimited => "login_rate_limited",
            Self::InvalidRequest => "invalid_request",
        }
    }
}

impl ClientApiError {
    pub fn stable_code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code),
            Self::InvalidPayload { code } | Self::PayloadTooLarge { code, .. } => Some(code),
            _ => None,
        }
    }

    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::Api {
                retry_after_seconds,
                ..
            }
            | Self::InvalidErrorResponse {
                retry_after_seconds,
                ..
            } => *retry_after_seconds,
            _ => None,
        }
    }

    pub fn disables_new_connection_intent_operations(&self) -> bool {
        matches!(
            self,
            Self::Api { status, .. } | Self::InvalidErrorResponse { status, .. }
                if *status == StatusCode::NOT_FOUND
        ) || matches!(
            self.stable_code(),
            Some("recovery_contract_unavailable" | "recovery_contract_unsupported")
        )
    }
}

/// Endpoint metadata kept in memory only, never included in the panel payload.
#[derive(Clone, Copy)]
pub struct ProbePath {
    pub local: IpAddr,
    pub remote: SocketAddr,
}

#[derive(Clone)]
pub struct ClientApi {
    http: ResettableHttpClient,
    api_base: Url,
    app_version: Option<HeaderValue>,
    runtime_identity: Option<RuntimeIdentity>,
    scoped_access: Option<AccessSnapshot>,
}

#[derive(Clone)]
struct ResettableHttpClient {
    current: Arc<RwLock<HttpClient>>,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    control: Option<Arc<control_transport::Slot>>,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    killswitch_recovery: Arc<std::sync::atomic::AtomicBool>,
}

impl ResettableHttpClient {
    fn new() -> Result<Self, ClientApiError> {
        Ok(Self {
            current: Arc::new(RwLock::new(Self::build()?)),
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            control: None,
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            killswitch_recovery: Arc::default(),
        })
    }

    fn for_panel(origin: &Url) -> Result<Self, ClientApiError> {
        let client = Self::new()?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let client = {
            let mut client = client;
            // Shipping API origins require HTTPS. Debug HTTP fixtures retain
            // their local transport; Android keeps its existing VpnService
            // package exclusion and never creates a desktop relay.
            if origin.scheme() == "https" {
                client.control = Some(Arc::new(control_transport::Slot::new(
                    origin.clone(),
                    Arc::new(control_transport::SystemDialer {
                        killswitch_recovery: client.killswitch_recovery.clone(),
                    }),
                )));
            }
            client
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let _ = origin;
        Ok(client)
    }

    fn build() -> Result<HttpClient, ClientApiError> {
        Ok(panel_http_client_builder()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .build()?)
    }

    fn reset(&self) -> Result<(), ClientApiError> {
        let replacement = Self::build()?;
        let mut current = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = replacement;
        drop(current);
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(control) = &self.control {
            control.reset();
        }
        Ok(())
    }

    async fn execute(
        &self,
        request: reqwest::Request,
        primary_temporary: Option<&mut bool>,
    ) -> Result<Response, ClientApiError> {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(control) = &self.control {
            return control
                .execute_with_primary(request, primary_temporary)
                .await;
        }
        let _ = primary_temporary;
        Ok(execute_panel_request(&self.client(), request, HTTP_REQUEST_TIMEOUT).await?)
    }

    fn client(&self) -> HttpClient {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn get(&self, endpoint: Url) -> RequestBuilder {
        self.client().get(endpoint)
    }

    fn post(&self, endpoint: Url) -> RequestBuilder {
        self.client().post(endpoint)
    }

    fn put(&self, endpoint: Url) -> RequestBuilder {
        self.client().put(endpoint)
    }

    fn delete(&self, endpoint: Url) -> RequestBuilder {
        self.client().delete(endpoint)
    }
}

impl ClientApi {
    pub fn new(panel_base: &str) -> Result<Self, ClientApiError> {
        let mut base = Url::parse(panel_base)
            .map_err(|error| ClientApiError::InvalidBaseUrl(error.to_string()))?;
        let scheme_allowed =
            base.scheme() == "https" || (cfg!(debug_assertions) && base.scheme() == "http");
        if !scheme_allowed {
            return Err(ClientApiError::InvalidBaseUrl(
                "HTTPS is required outside debug builds".to_string(),
            ));
        }
        base.set_query(None);
        base.set_fragment(None);
        let api_base = base
            .join(&format!("{API_PREFIX}/"))
            .map_err(|error| ClientApiError::InvalidBaseUrl(error.to_string()))?;
        Ok(Self {
            // Reqwest has no cookie jar unless its optional `cookies` feature is enabled.
            http: ResettableHttpClient::for_panel(&base)?,
            api_base,
            app_version: None,
            runtime_identity: None,
            scoped_access: None,
        })
    }

    pub fn set_killswitch_recovery(&self, enabled: bool) {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if self
            .http
            .killswitch_recovery
            .swap(enabled, std::sync::atomic::Ordering::AcqRel)
            != enabled
        {
            if let Some(control) = &self.http.control {
                control.reset();
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let _ = enabled;
    }

    /// Only for measuring candidates. The panel and its relay keep their own connections.
    #[cfg(any(windows, test))]
    pub fn isolated_probe_client(&self) -> Result<Self, ClientApiError> {
        Ok(Self {
            http: ResettableHttpClient::new()?,
            ..self.clone()
        })
    }

    pub fn reset_transport(&self) -> Result<(), ClientApiError> {
        self.http.reset()
    }

    /// A bounded check of the desktop control path, without reading auth or
    /// using the tunnel's data-plane probe client.
    #[cfg(any(target_os = "macos", all(test, any(target_os = "linux", windows))))]
    pub async fn probe_wake_control_network(&self) -> bool {
        let Some(control) = &self.http.control else {
            return false;
        };
        control.probe_wake_health().await
    }

    /// Public release metadata is independent of login, refresh and runtime admission.
    pub async fn release_history(
        &self,
        platform: Platform,
    ) -> Result<ReleaseHistory, ClientApiError> {
        // Error descriptions are not displayed here; discard non-success bodies
        // instead of passing potentially huge HTML/JSON errors to api_error.
        let response = self
            .send_request(
                self.http
                    .get(self.endpoint("releases/changelog")?)
                    .query(&[("platform", platform)])
                    .timeout(Duration::from_secs(8)),
            )
            .await?
            .error_for_status()?;
        let history: ReleaseHistory = Self::read_limited_json(
            response,
            4 * 1024 * 1024,
            "release_history_too_large",
            "invalid_release_history",
        )
        .await?;
        let mut versions = HashSet::new();
        if history.platform != platform
            || history.entries.len() > 50
            || history.entries.iter().any(|entry| {
                entry.version.trim().is_empty()
                    || entry.version.chars().count() > 64
                    || entry.notes.chars().count() > 20_000
                    || !versions.insert(&entry.version)
            })
        {
            return Err(ClientApiError::InvalidPayload {
                code: "invalid_release_history",
            });
        }
        Ok(history)
    }

    pub fn with_app_version(mut self, app_version: &str) -> Result<Self, ClientApiError> {
        if self
            .runtime_identity
            .as_ref()
            .is_some_and(|i| i.container_version != app_version)
        {
            return Err(ClientApiError::InvalidPayload {
                code: "runtime_identity_mismatch",
            });
        }
        self.app_version = Some(HeaderValue::from_str(app_version)?);
        Ok(self)
    }

    pub fn with_runtime_identity(
        mut self,
        identity: RuntimeIdentity,
    ) -> Result<Self, ClientApiError> {
        identity
            .validate()
            .map_err(|_| ClientApiError::InvalidPayload {
                code: "invalid_runtime_identity",
            })?;
        if identity.session_generation.is_none() {
            return Err(ClientApiError::InvalidPayload {
                code: "unenrolled_runtime_identity",
            });
        }
        if self
            .scoped_access
            .as_ref()
            .is_some_and(|s| s.identity != identity)
        {
            return Err(ClientApiError::InvalidPayload {
                code: "runtime_identity_mismatch",
            });
        }
        self.app_version = Some(HeaderValue::from_str(&identity.container_version)?);
        self.runtime_identity = Some(identity);
        Ok(self)
    }

    /// Bind a clone for a single captured credential. Never mutate shared headers
    /// when the broker changes generation; old clones retain the source pair.
    pub fn with_access_snapshot(
        mut self,
        snapshot: &AccessSnapshot,
    ) -> Result<Self, ClientApiError> {
        if self.scoped_access.as_ref().is_some_and(|s| s != snapshot) {
            return Err(ClientApiError::InvalidPayload {
                code: "runtime_access_mismatch",
            });
        }
        self = self.with_runtime_identity(snapshot.identity.clone())?;
        self.scoped_access = Some(snapshot.clone());
        Ok(self)
    }

    /// Bind an immutable obsolete source without inheriting the selected
    /// target's app/runtime headers from the base client.
    pub fn with_captured_source(
        mut self,
        snapshot: &AccessSnapshot,
    ) -> Result<Self, ClientApiError> {
        self.app_version = None;
        self.runtime_identity = None;
        self.scoped_access = None;
        self.with_access_snapshot(snapshot)
    }

    pub async fn login_runtime(
        &self,
        request: &LoginRequest,
        target: &RuntimeTarget,
    ) -> Result<TokenResponse, ClientApiError> {
        target.identity(None)?;
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(flatten)]
            login: &'a LoginRequest,
            #[serde(flatten)]
            target: &'a RuntimeTarget,
        }
        let mut login = request.clone();
        login.app_version = target.container_version.clone();
        self.send_json(self.http.post(self.endpoint("auth/login")?).json(&Request {
            login: &login,
            target,
        }))
        .await
    }

    pub async fn resume_runtime(
        &self,
        request: &RuntimeResumeRequest,
    ) -> Result<RuntimeResumeResponse, ClientApiError> {
        request
            .target_identity
            .identity(request.expected_session_generation)?;
        self.send_json(
            self.http
                .post(self.endpoint("auth/runtime/resume")?)
                .json(request),
        )
        .await
    }

    pub async fn supersede_runtime(
        &self,
        request: &RuntimeSupersedeRequest,
    ) -> Result<RuntimeSupersedeResponse, ClientApiError> {
        request.target_identity.identity(None)?;
        if !canonical_operation_id(&request.operation_id)
            || !canonical_operation_id(&request.superseded_reconcile_operation_id)
            || request
                .expected_session_generation
                .is_some_and(|generation| generation == 0 || generation > i64::MAX as u64)
        {
            return Err(ClientApiError::InvalidPayload {
                code: "invalid_runtime_supersede_request",
            });
        }
        let response: RuntimeSupersedeResponse = self
            .without_identity_context()
            .send_json(
                self.http
                    .post(self.endpoint("auth/runtime/supersede")?)
                    .json(request),
            )
            .await?;
        if !canonical_operation_id(&response.reconcile_operation_id)
            || response
                .retry_after_seconds
                .is_some_and(|seconds| !(1..=30).contains(&seconds))
        {
            return Err(ClientApiError::InvalidPayload {
                code: "invalid_runtime_supersede_response",
            });
        }
        Ok(response)
    }

    pub async fn logout_runtime(
        &self,
        request: &RuntimeLogoutRequest,
    ) -> Result<RuntimeLogoutResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("auth/logout-runtime")?)
                .json(request),
        )
        .await
    }

    pub async fn login(&self, request: &LoginRequest) -> Result<TokenResponse, ClientApiError> {
        self.send_json(self.http.post(self.endpoint("auth/login")?).json(request))
            .await
    }

    pub async fn refresh(
        &self,
        refresh_token: impl Into<String>,
    ) -> Result<TokenResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("auth/refresh")?)
                .json(&RefreshRequest {
                    refresh_token: refresh_token.into(),
                }),
        )
        .await
    }

    pub async fn logout(&self, access_token: &str) -> Result<SuccessResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("auth/logout")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn logout_all(&self, access_token: &str) -> Result<SuccessResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("auth/logout-all")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn background_token(
        &self,
        access_token: &str,
    ) -> Result<BackgroundTokenResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("background/token")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn peer_options(&self, access_token: &str) -> Result<PeerOptions, ClientApiError> {
        self.send_json(
            self.http
                .get(self.endpoint("peer-options")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn notifications(
        &self,
        access_token: &str,
        cursor: Option<i64>,
        limit: u32,
    ) -> Result<AppNotificationList, ClientApiError> {
        let mut endpoint = self.endpoint("notifications")?;
        {
            let mut query = endpoint.query_pairs_mut();
            query.append_pair("limit", &limit.clamp(1, 100).to_string());
            if let Some(cursor) = cursor {
                query.append_pair("cursor", &cursor.to_string());
            }
        }
        self.send_json(self.http.get(endpoint).bearer_auth(access_token))
            .await
    }

    pub async fn mark_notification_read(
        &self,
        access_token: &str,
        message_id: i64,
    ) -> Result<AppNotificationReadResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint(&format!("notifications/{message_id}/read"))?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn mark_all_notifications_read(
        &self,
        access_token: &str,
    ) -> Result<AppNotificationReadResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("notifications/read-all")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn register_push_token(
        &self,
        access_token: &str,
        token: &str,
    ) -> Result<PushRegistrationResponse, ClientApiError> {
        self.send_json(
            self.http
                .put(self.endpoint("push-registration")?)
                .bearer_auth(access_token)
                .json(&PushRegistrationRequest {
                    provider: "fcm".to_string(),
                    token: token.to_string(),
                }),
        )
        .await
    }

    pub async fn unregister_push_token(
        &self,
        access_token: &str,
    ) -> Result<PushRegistrationResponse, ClientApiError> {
        self.send_json(
            self.http
                .delete(self.endpoint("push-registration")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn upload_diagnostics(
        &self,
        access_token: &str,
        request: &DiagnosticUploadRequest,
    ) -> Result<DiagnosticUploadResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("diagnostics")?)
                .bearer_auth(access_token)
                .json(request),
        )
        .await
    }

    /// Replaying a validated Stop must keep the original platform-specific
    /// fields (including Android memory samples and redundant runtime stats).
    pub async fn upload_sealed_diagnostics(
        &self,
        access_token: &str,
        json: Vec<u8>,
    ) -> Result<DiagnosticUploadResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("diagnostics")?)
                .bearer_auth(access_token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(json),
        )
        .await
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub async fn upload_support_diagnostics(
        &self,
        report_bytes: &[u8],
        support_code: Option<&str>,
    ) -> Result<DiagnosticUploadResponse, ClientApiError> {
        const REQUEST_LIMIT: usize = 384 * 1024;
        if report_bytes.is_empty() {
            return Err(ClientApiError::InvalidPayload {
                code: "support_report_invalid",
            });
        }
        if report_bytes.len() > REQUEST_LIMIT {
            return Err(ClientApiError::PayloadTooLarge {
                code: "support_report_too_large",
                limit_bytes: REQUEST_LIMIT,
            });
        }

        let mut request = self
            .http
            .post(self.endpoint("diagnostics/support")?)
            .header(CONTENT_TYPE, "application/json")
            .body(report_bytes.to_vec());
        if let Some(code) = support_code {
            let valid = code.strip_prefix("nld_").is_some_and(|suffix| {
                suffix.len() == 43
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            });
            let mut header = HeaderValue::from_str(code).ok().filter(|_| valid).ok_or(
                ClientApiError::InvalidPayload {
                    code: "support_code_invalid",
                },
            )?;
            header.set_sensitive(true);
            request = request.header("X-Nelomai-Diagnostics-Code", header);
        }

        let response = self.send_request(request).await?;
        let status = response.status();
        if !status.is_success() {
            return Err(ClientApiError::InvalidErrorResponse {
                status,
                retry_after_seconds: parse_retry_after_seconds(response.headers().get(RETRY_AFTER)),
            });
        }
        Self::read_limited_json(
            response,
            16 * 1024,
            "support_receipt_too_large",
            "support_receipt_invalid",
        )
        .await
    }

    pub async fn split_tunnel_revision(
        &self,
        access_token: &str,
    ) -> Result<SplitTunnelRevision, ClientApiError> {
        self.send_json(
            self.http
                .get(self.endpoint("split-tunnel/revision")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn split_tunnel_policy(
        &self,
        access_token: &str,
    ) -> Result<SplitTunnelPolicy, ClientApiError> {
        self.send_limited_json(
            self.http
                .get(self.endpoint("split-tunnel/policy")?)
                .bearer_auth(access_token),
            SPLIT_TUNNEL_POLICY_RESPONSE_LIMIT,
            "split_tunnel_policy_too_large",
            "split_tunnel_policy_invalid",
        )
        .await
    }

    pub async fn update_split_tunnel_settings(
        &self,
        access_token: &str,
        settings: &SplitTunnelSettingsUpdate,
    ) -> Result<SplitTunnelPolicy, ClientApiError> {
        if settings.selected_packages.len() > SPLIT_TUNNEL_SELECTED_PACKAGES_LIMIT {
            return Err(ClientApiError::InvalidPayload {
                code: "split_tunnel_selected_packages_limit",
            });
        }
        let body = serde_json::to_vec(settings).map_err(|_| ClientApiError::InvalidPayload {
            code: "split_tunnel_settings_invalid",
        })?;
        if body.len() > SPLIT_TUNNEL_SETTINGS_REQUEST_LIMIT {
            return Err(ClientApiError::PayloadTooLarge {
                code: "split_tunnel_settings_too_large",
                limit_bytes: SPLIT_TUNNEL_SETTINGS_REQUEST_LIMIT,
            });
        }

        self.send_limited_json(
            self.http
                .put(self.endpoint("split-tunnel/settings")?)
                .bearer_auth(access_token)
                .header(CONTENT_TYPE, "application/json")
                .body(body),
            SPLIT_TUNNEL_POLICY_RESPONSE_LIMIT,
            "split_tunnel_policy_too_large",
            "split_tunnel_policy_invalid",
        )
        .await
    }

    pub async fn add_split_tunnel_address_rule(
        &self,
        access_token: &str,
        rule: &SplitTunnelAddressRuleUpdate,
    ) -> Result<SplitTunnelPolicy, ClientApiError> {
        self.send_limited_json(
            self.http
                .post(self.endpoint("split-tunnel/address-rules")?)
                .bearer_auth(access_token)
                .json(rule),
            SPLIT_TUNNEL_POLICY_RESPONSE_LIMIT,
            "split_tunnel_policy_too_large",
            "split_tunnel_policy_invalid",
        )
        .await
    }

    pub async fn remove_split_tunnel_address_rule(
        &self,
        access_token: &str,
        rule_id: i64,
        scope: SplitTunnelAddressRuleScope,
    ) -> Result<SplitTunnelPolicy, ClientApiError> {
        let scope = match scope {
            SplitTunnelAddressRuleScope::ThisDevice => "this_device",
            SplitTunnelAddressRuleScope::AllDevices => "all_devices",
        };
        self.send_limited_json(
            self.http
                .delete(self.endpoint(&format!("split-tunnel/address-rules/{rule_id}"))?)
                .bearer_auth(access_token)
                .query(&[("scope", scope)]),
            SPLIT_TUNNEL_POLICY_RESPONSE_LIMIT,
            "split_tunnel_policy_too_large",
            "split_tunnel_policy_invalid",
        )
        .await
    }

    pub async fn report_split_tunnel_apply_result(
        &self,
        access_token: &str,
        result: &SplitTunnelApplyResult,
    ) -> Result<SuccessResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("split-tunnel/apply-result")?)
                .bearer_auth(access_token)
                .json(result),
        )
        .await
    }

    pub async fn bind_peer(
        &self,
        access_token: &str,
        request: &BindPeerRequest,
    ) -> Result<PeerBindingResponse, ClientApiError> {
        self.bind_peer_observing_retry_after(access_token, request, None)
            .await
    }

    pub async fn bind_peer_observing_retry_after(
        &self,
        access_token: &str,
        request: &BindPeerRequest,
        retry_at: Option<&std::sync::Mutex<Option<tokio::time::Instant>>>,
    ) -> Result<PeerBindingResponse, ClientApiError> {
        let response = self
            .send_request(
                self.http
                    .post(self.endpoint("device/bind-peer")?)
                    .bearer_auth(access_token)
                    .json(request),
            )
            .await?;
        if let Some(retry_at) = retry_at {
            *retry_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                retry_after_deadline(&response);
        }
        Self::json_response(response).await
    }

    pub async fn unbind_peer(
        &self,
        access_token: &str,
    ) -> Result<PeerBindingResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("device/unbind-peer")?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn bootstrap(&self, access_token: &str) -> Result<Bootstrap, ClientApiError> {
        self.send_json(self.bootstrap_request(access_token)?).await
    }

    pub async fn bootstrap_observing_status(
        &self,
        access_token: &str,
        status: &std::sync::atomic::AtomicU16,
    ) -> Result<Bootstrap, ClientApiError> {
        let response = self
            .send_request(self.bootstrap_request(access_token)?)
            .await?;
        status.store(
            response.status().as_u16(),
            std::sync::atomic::Ordering::Relaxed,
        );
        Self::json_response(response).await
    }

    pub async fn bootstrap_for_update(
        &self,
        access_token: &str,
    ) -> Result<Bootstrap, UpdateBootstrapFailure> {
        let mut primary_temporary = true;
        let result = async {
            let request = self.scoped_request(self.bootstrap_request(access_token)?)?;
            let response = self
                .http
                .execute(request, Some(&mut primary_temporary))
                .await?;
            Self::json_response(response).await
        }
        .await;
        result.map_err(|error| {
            if primary_temporary {
                UpdateBootstrapFailure::classify(error)
            } else {
                UpdateBootstrapFailure::Definite
            }
        })
    }

    /// Owner-only legacy observation. This deliberately strips every app and
    /// runtime binding carried by the base client.
    pub async fn legacy_bootstrap_device(
        &self,
        access_token: &str,
    ) -> Result<AuthDevice, ClientApiError> {
        #[derive(Deserialize)]
        struct Response {
            device: AuthDevice,
        }
        let bare = self.without_identity_context();
        bare.send_json(
            bare.http
                .get(bare.endpoint("bootstrap")?)
                .bearer_auth(access_token),
        )
        .await
        .map(|response: Response| response.device)
    }

    /// Owner-only legacy rotation. Unlike ordinary refresh it cannot inherit
    /// selected-target identity headers.
    pub async fn legacy_refresh(
        &self,
        refresh_token: impl Into<String>,
    ) -> Result<TokenResponse, ClientApiError> {
        let bare = self.without_identity_context();
        bare.send_json(
            bare.http
                .post(bare.endpoint("auth/refresh")?)
                .json(&RefreshRequest {
                    refresh_token: refresh_token.into(),
                }),
        )
        .await
    }

    pub async fn reconcile_runtime_switch(
        &self,
        access_token: &str,
        request: &RuntimeSwitchReconcileRequest,
    ) -> Result<RuntimeSwitchReconcileResponse, ClientApiError> {
        validate_runtime_switch_request(request)?;
        let client = if request.source_identity.is_none() {
            self.without_identity_context()
        } else {
            if self.runtime_identity.as_ref() != request.source_identity.as_ref()
                || self
                    .scoped_access
                    .as_ref()
                    .is_none_or(|snapshot| snapshot.access_token() != access_token)
            {
                return Err(ClientApiError::InvalidPayload {
                    code: "runtime_access_mismatch",
                });
            }
            self.clone()
        };
        let response: RuntimeSwitchReconcileResponse = client
            .send_json(
                client
                    .http
                    .post(client.endpoint("connections/runtime-switch/reconcile")?)
                    .bearer_auth(access_token)
                    .json(request),
            )
            .await?;
        validate_runtime_switch_response(request, &response)?;
        Ok(response)
    }

    /// Reconcile the same operation using a current, non-rotating refresh proof.
    pub async fn recover_runtime_switch(
        &self,
        refresh_token: &str,
        request: &RuntimeSwitchReconcileRequest,
    ) -> Result<RuntimeSwitchReconcileResponse, ClientApiError> {
        validate_runtime_switch_request(request)?;
        let client = self.without_identity_context();
        let mut proof = HeaderValue::from_str(&format!("Refresh {refresh_token}"))?;
        proof.set_sensitive(true);
        let response = client
            .send_json(
                client
                    .http
                    .post(client.endpoint("connections/runtime-switch/reconcile")?)
                    .header(AUTHORIZATION, proof)
                    .json(request),
            )
            .await?;
        validate_runtime_switch_response(request, &response)?;
        Ok(response)
    }

    pub async fn server_candidates(
        &self,
        access_token: &str,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, ClientApiError> {
        self.send_json(
            self.http
                .get(self.server_candidates_endpoint(layer, egress_mode)?)
                .bearer_auth(access_token),
        )
        .await
    }

    pub async fn background_capabilities(
        &self,
        background_token: &str,
    ) -> Result<ConnectionIntentCapabilityResponse, ClientApiError> {
        self.send_json(self.device_request(
            self.http.get(self.endpoint("background/capabilities")?),
            background_token,
        ))
        .await
    }

    pub async fn background_candidates(
        &self,
        background_token: &str,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<ServerCandidatesResponse, ClientApiError> {
        self.send_json(
            self.device_request(
                self.http
                    .get(self.background_candidates_endpoint(layer, egress_mode)?),
                background_token,
            ),
        )
        .await
    }

    pub async fn reconcile_operation(
        &self,
        access_token: &str,
        request: &OperationReconcileRequest,
        accept_detached_cleanup: bool,
    ) -> Result<OperationReconcileResponse, ClientApiError> {
        let mut request = self
            .http
            .post(self.endpoint("operations/reconcile")?)
            .bearer_auth(access_token)
            .json(request);
        if accept_detached_cleanup {
            request = request.header("X-Nelomai-Cancel-Acceptance", "1");
        }
        self.send_json(request).await
    }

    pub async fn reconcile_background_operation(
        &self,
        background_token: &str,
        request: &OperationReconcileRequest,
    ) -> Result<OperationReconcileResponse, ClientApiError> {
        self.send_json(
            self.device_request(
                self.http
                    .post(self.endpoint("background/operations/reconcile")?),
                background_token,
            )
            .json(request),
        )
        .await
    }

    pub async fn select_server(
        &self,
        access_token: &str,
        request: &ServerSelectionRequest,
    ) -> Result<ServerSelectionResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint("server-selection")?)
                .bearer_auth(access_token)
                .json(request),
        )
        .await
    }

    pub async fn probe_candidate_latency_ms(
        &self,
        probe_url: &str,
    ) -> Result<f64, ProbeFailureCode> {
        self.probe_candidate_sample(probe_url)
            .await
            .map(|(ms, _)| ms)
    }

    pub async fn probe_candidate_sample(
        &self,
        probe_url: &str,
    ) -> Result<(f64, Option<ProbePath>), ProbeFailureCode> {
        let endpoint = Url::parse(probe_url).map_err(|_| ProbeFailureCode::InvalidUrl)?;
        let scheme_allowed =
            endpoint.scheme() == "https" || (cfg!(debug_assertions) && endpoint.scheme() == "http");
        if !scheme_allowed {
            return Err(ProbeFailureCode::UnsupportedScheme);
        }

        let started = Instant::now();
        #[cfg(target_os = "android")]
        let response = if let Some(host) = android_probe::split_dns_host(&endpoint) {
            android_probe::probe(&endpoint, host).await?
        } else {
            self.send_candidate_probe(endpoint).await?
        };
        #[cfg(not(target_os = "android"))]
        let response = self.send_candidate_probe(endpoint).await?;
        if !response.status().is_success() {
            return Err(ProbeFailureCode::HttpError);
        }
        let latency = started.elapsed().as_secs_f64() * 1_000.0;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let path = response
            .extensions()
            .get::<hyper_util::client::legacy::connect::HttpInfo>()
            .map(|info| ProbePath {
                local: info.local_addr().ip(),
                remote: info.remote_addr(),
            });
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let path = None;
        Ok((latency, path))
    }

    async fn send_candidate_probe(&self, endpoint: Url) -> Result<Response, ProbeFailureCode> {
        self.http
            .get(endpoint)
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    ProbeFailureCode::Timeout
                } else {
                    ProbeFailureCode::NetworkError
                }
            })
    }

    fn fresh_probe_request(
        endpoint: Url,
        resolved_ip: Option<IpAddr>,
    ) -> Result<RequestBuilder, ProbeFailureCode> {
        let mut client = panel_http_client_builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(3))
            .http1_only()
            .pool_max_idle_per_host(0);
        if let Some(resolved_ip) = resolved_ip {
            let host = endpoint
                .host_str()
                .ok_or(ProbeFailureCode::InvalidUrl)?
                .to_string();
            let port = endpoint
                .port_or_known_default()
                .ok_or(ProbeFailureCode::InvalidUrl)?;
            client = client.resolve(&host, SocketAddr::new(resolved_ip, port));
        }
        let client = client.build().map_err(|_| ProbeFailureCode::NetworkError)?;
        Ok(client
            .get(endpoint)
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .header(reqwest::header::CONNECTION, "close"))
    }

    pub async fn probe_fresh_latency_ms(&self, probe_url: &str) -> Option<f64> {
        let endpoint = Url::parse(probe_url).ok()?;
        let scheme_allowed =
            endpoint.scheme() == "https" || (cfg!(debug_assertions) && endpoint.scheme() == "http");
        if !scheme_allowed {
            return None;
        }
        let started = Instant::now();
        let response = Self::fresh_probe_request(endpoint, None)
            .ok()?
            .send()
            .await
            .ok()?;
        response
            .status()
            .is_success()
            .then(|| started.elapsed().as_secs_f64() * 1_000.0)
    }

    pub async fn probe_fresh_latency_ms_resolved(
        &self,
        probe_url: &str,
        resolved_ip: IpAddr,
    ) -> Option<f64> {
        let endpoint = Url::parse(probe_url).ok()?;
        let scheme_allowed =
            endpoint.scheme() == "https" || (cfg!(debug_assertions) && endpoint.scheme() == "http");
        if !scheme_allowed {
            return None;
        }
        let started = Instant::now();
        let response = Self::fresh_probe_request(endpoint, Some(resolved_ip))
            .ok()?
            .send()
            .await
            .ok()?;
        response
            .status()
            .is_success()
            .then(|| started.elapsed().as_secs_f64() * 1_000.0)
    }

    pub async fn probe_latency_ms(&self, probe_url: &str) -> Option<f64> {
        self.probe_candidate_latency_ms(probe_url).await.ok()
    }

    pub async fn start_connection(
        &self,
        access_token: &str,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, ClientApiError> {
        self.start_connection_observing_retry_after(access_token, request, None)
            .await
    }

    pub async fn start_connection_observing_retry_after(
        &self,
        access_token: &str,
        request: &ConnectionStartRequest,
        retry_at: Option<&mut Option<tokio::time::Instant>>,
    ) -> Result<ConnectionStartResponse, ClientApiError> {
        let response = self
            .send_request(
                self.http
                    .post(self.endpoint("connections/start")?)
                    .bearer_auth(access_token)
                    .json(request),
            )
            .await?;
        if let Some(retry_at) = retry_at {
            *retry_at = retry_after_deadline(&response);
        }
        Self::json_response(response).await
    }

    pub async fn report_redundant_role(
        &self,
        access_token: &str,
        request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, ClientApiError> {
        self.redundant_operation(access_token, "connections/role", request)
            .await
    }

    pub async fn release_redundant_standby(
        &self,
        access_token: &str,
        request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, ClientApiError> {
        self.redundant_operation(access_token, "connections/standby/release", request)
            .await
    }

    pub async fn acquire_redundant_standby(
        &self,
        access_token: &str,
        request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, ClientApiError> {
        self.redundant_operation(access_token, "connections/standby/acquire", request)
            .await
    }

    pub async fn commit_redundant_candidate(
        &self,
        access_token: &str,
        request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, ClientApiError> {
        self.redundant_operation(access_token, "connections/standby/commit", request)
            .await
    }

    pub async fn stop_redundant_connection(
        &self,
        access_token: &str,
        request: &RedundantStopRequest,
        hint: Option<SessionStopHint>,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        let stop = self
            .http
            .post(self.endpoint("connections/stop")?)
            .bearer_auth(access_token)
            .json(request);
        let stop = match hint {
            Some(SessionStopHint::HandshakeTimeout) => {
                stop.header("X-Nelomai-Handshake-Timeout", "1")
            }
            Some(SessionStopHint::DataPlaneStalled) => {
                stop.header("X-Nelomai-Data-Plane-Stalled", "1")
            }
            None => stop,
        };
        let response: ConnectionOperationResponse = self.send_json(stop).await?;
        if response
            .stop_acceptance
            .as_ref()
            .is_some_and(|acceptance| !acceptance.matches_request(request))
        {
            return Err(ClientApiError::InvalidPayload {
                code: "stop_acceptance_scope_conflict",
            });
        }
        Ok(response)
    }

    async fn redundant_operation<Request, ResponseBody>(
        &self,
        access_token: &str,
        path: &str,
        request: &Request,
    ) -> Result<ResponseBody, ClientApiError>
    where
        Request: Serialize + ?Sized,
        ResponseBody: for<'de> Deserialize<'de>,
    {
        self.send_json(
            self.http
                .post(self.endpoint(path)?)
                .bearer_auth(access_token)
                .json(request),
        )
        .await
    }

    pub async fn background_report_redundant_role(
        &self,
        background_token: &str,
        request: &RedundantRoleRequest,
    ) -> Result<RedundantRoleResponse, ClientApiError> {
        self.background_redundant_operation(
            background_token,
            "background/connections/role",
            request,
        )
        .await
    }

    pub async fn background_start_connection(
        &self,
        background_token: &str,
        request: &ConnectionStartRequest,
    ) -> Result<ConnectionStartResponse, ClientApiError> {
        self.background_redundant_operation(
            background_token,
            "background/connections/start",
            request,
        )
        .await
    }

    pub async fn background_release_redundant_standby(
        &self,
        background_token: &str,
        request: &RedundantStandbyReleaseRequest,
    ) -> Result<RedundantSessionResponse, ClientApiError> {
        self.background_redundant_operation(
            background_token,
            "background/connections/standby/release",
            request,
        )
        .await
    }

    pub async fn background_acquire_redundant_standby(
        &self,
        background_token: &str,
        request: &RedundantStandbyAcquireRequest,
    ) -> Result<RedundantStandbyAcquireResponse, ClientApiError> {
        self.background_redundant_operation(
            background_token,
            "background/connections/standby/acquire",
            request,
        )
        .await
    }

    pub async fn background_commit_redundant_candidate(
        &self,
        background_token: &str,
        request: &RedundantCandidateCommitRequest,
    ) -> Result<RedundantSessionResponse, ClientApiError> {
        self.background_redundant_operation(
            background_token,
            "background/connections/standby/commit",
            request,
        )
        .await
    }

    pub async fn background_stop_redundant_connection(
        &self,
        background_token: &str,
        request: &RedundantStopRequest,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        let response: ConnectionOperationResponse = self
            .background_redundant_operation(
                background_token,
                "background/connections/stop",
                request,
            )
            .await?;
        if response
            .stop_acceptance
            .as_ref()
            .is_some_and(|acceptance| !acceptance.matches_request(request))
        {
            return Err(ClientApiError::InvalidPayload {
                code: "stop_acceptance_scope_conflict",
            });
        }
        Ok(response)
    }

    async fn background_redundant_operation<Request, ResponseBody>(
        &self,
        background_token: &str,
        path: &str,
        request: &Request,
    ) -> Result<ResponseBody, ClientApiError>
    where
        Request: Serialize + ?Sized,
        ResponseBody: for<'de> Deserialize<'de>,
    {
        self.send_json(
            self.device_request(self.http.post(self.endpoint(path)?), background_token)
                .json(request),
        )
        .await
    }

    pub async fn stop_connection(
        &self,
        access_token: &str,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        self.connection_operation(access_token, "connections/stop", request)
            .await
    }

    pub async fn pin_stray(
        &self,
        access_token: &str,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        self.connection_operation(access_token, "connections/pin-stray", request)
            .await
    }

    pub async fn unpin_stray(
        &self,
        access_token: &str,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        self.connection_operation(access_token, "connections/unpin-stray", request)
            .await
    }

    async fn connection_operation(
        &self,
        access_token: &str,
        path: &str,
        request: &ConnectionOperationRequest,
    ) -> Result<ConnectionOperationResponse, ClientApiError> {
        self.send_json(
            self.http
                .post(self.endpoint(path)?)
                .bearer_auth(access_token)
                .json(request),
        )
        .await
    }

    fn server_candidates_endpoint(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<Url, ClientApiError> {
        self.candidates_endpoint("server-candidates", layer, egress_mode)
    }

    fn background_candidates_endpoint(
        &self,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<Url, ClientApiError> {
        self.candidates_endpoint("background/server-candidates", layer, egress_mode)
    }

    fn candidates_endpoint(
        &self,
        path: &str,
        layer: Layer,
        egress_mode: EgressMode,
    ) -> Result<Url, ClientApiError> {
        let mut endpoint = self.endpoint(path)?;
        endpoint.query_pairs_mut().append_pair(
            "layer",
            match layer {
                Layer::Tic => "tic",
                Layer::Stray => "stray",
            },
        );
        endpoint.query_pairs_mut().append_pair(
            "egress_mode",
            match egress_mode {
                EgressMode::Ipv4 => "ipv4",
                EgressMode::PreferIpv6 => "prefer_ipv6",
            },
        );
        Ok(endpoint)
    }

    fn device_request(&self, request: RequestBuilder, background_token: &str) -> RequestBuilder {
        request.header(AUTHORIZATION, format!("Device {background_token}"))
    }

    fn without_identity_context(&self) -> Self {
        let mut bare = self.clone();
        bare.app_version = None;
        bare.runtime_identity = None;
        bare.scoped_access = None;
        bare
    }

    fn endpoint(&self, path: &str) -> Result<Url, ClientApiError> {
        self.api_base
            .join(path)
            .map_err(|error| ClientApiError::InvalidBaseUrl(error.to_string()))
    }

    fn bootstrap_request(&self, access_token: &str) -> Result<RequestBuilder, ClientApiError> {
        let request = self
            .http
            .get(self.endpoint("bootstrap")?)
            .bearer_auth(access_token);
        Ok(match &self.app_version {
            Some(app_version) => request.header("X-Nelomai-App-Version", app_version),
            None => request,
        })
    }

    fn scoped_request(&self, builder: RequestBuilder) -> Result<reqwest::Request, ClientApiError> {
        let mut request = builder.build()?;
        if let Some(token) = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            if self
                .scoped_access
                .as_ref()
                .is_some_and(|s| s.access_token != token)
            {
                return Err(ClientApiError::InvalidPayload {
                    code: "runtime_access_mismatch",
                });
            }
            if let Some(identity) = &self.runtime_identity {
                let headers = request.headers_mut();
                for (name, value) in [
                    ("x-nelomai-app-version", identity.container_version.clone()),
                    (
                        "x-nelomai-container-version",
                        identity.container_version.clone(),
                    ),
                    (
                        "x-nelomai-runtime-version",
                        identity.runtime_version.clone(),
                    ),
                    (
                        "x-nelomai-runtime-contract-version",
                        identity.runtime_contract_version.to_string(),
                    ),
                    (
                        "x-nelomai-runtime-slot",
                        match identity.slot {
                            RuntimeSlot::Latest => "latest",
                            RuntimeSlot::Stable => "stable",
                        }
                        .into(),
                    ),
                    (
                        "x-nelomai-session-generation",
                        identity
                            .session_generation
                            .ok_or(ClientApiError::InvalidPayload {
                                code: "unenrolled_runtime_identity",
                            })?
                            .to_string(),
                    ),
                ] {
                    headers.insert(name, HeaderValue::from_str(&value)?);
                }
            }
        }
        Ok(request)
    }

    async fn send_request(&self, builder: RequestBuilder) -> Result<Response, ClientApiError> {
        self.http.execute(self.scoped_request(builder)?, None).await
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, ClientApiError> {
        Self::json_response(self.send_request(request).await?).await
    }

    async fn json_response<T: for<'de> Deserialize<'de>>(
        response: Response,
    ) -> Result<T, ClientApiError> {
        let status = response.status();
        if status.is_success() {
            return Ok(response.json().await?);
        }
        Err(Self::api_error(response, status).await)
    }

    async fn send_limited_json<T: for<'de> Deserialize<'de>>(
        &self,
        request: RequestBuilder,
        limit_bytes: usize,
        limit_code: &'static str,
        invalid_code: &'static str,
    ) -> Result<T, ClientApiError> {
        let response = self.send_request(request).await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Self::api_error(response, status).await);
        }
        Self::read_limited_json(response, limit_bytes, limit_code, invalid_code).await
    }

    async fn read_limited_json<T: for<'de> Deserialize<'de>>(
        response: Response,
        limit_bytes: usize,
        limit_code: &'static str,
        invalid_code: &'static str,
    ) -> Result<T, ClientApiError> {
        if response
            .content_length()
            .is_some_and(|length| length > limit_bytes as u64)
        {
            return Err(ClientApiError::PayloadTooLarge {
                code: limit_code,
                limit_bytes,
            });
        }

        let mut body = Vec::with_capacity(
            response
                .content_length()
                .unwrap_or_default()
                .min(limit_bytes as u64) as usize,
        );
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body.len().saturating_add(chunk.len()) > limit_bytes {
                return Err(ClientApiError::PayloadTooLarge {
                    code: limit_code,
                    limit_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }

        serde_json::from_slice(&body)
            .map_err(|_| ClientApiError::InvalidPayload { code: invalid_code })
    }

    async fn api_error(response: Response, status: StatusCode) -> ClientApiError {
        let retry_after_seconds = parse_retry_after_seconds(response.headers().get(RETRY_AFTER));
        match response.json::<ErrorPayload>().await {
            Ok(payload) => ClientApiError::Api {
                status,
                request_id: payload.request_id,
                code: payload.code,
                message: payload.message,
                retry_after_seconds,
            },
            Err(_) => ClientApiError::InvalidErrorResponse {
                status,
                retry_after_seconds,
            },
        }
    }
}

// A handoff can drop the response before its body arrives. Use acknowledged
// protocol backpressure as soon as the reqwest response exposes its headers.
fn retry_after_deadline(response: &Response) -> Option<tokio::time::Instant> {
    if matches!(
        response.status(),
        StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) {
        parse_retry_after_seconds(response.headers().get(RETRY_AFTER))
            .map(|seconds| tokio::time::Instant::now() + Duration::from_secs(seconds))
    } else {
        None
    }
}

fn parse_retry_after_seconds(value: Option<&HeaderValue>) -> Option<u64> {
    value
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| (1..=900).contains(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nelomai_contracts::{
        ConnectionOperationRequest, ConnectionStartRequest, Layer, RouteMode, TicConnectionMode,
    };
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::thread;

    #[test]
    fn builds_versioned_endpoint_without_browser_cookie_state() {
        let client = ClientApi::new("https://nelomai.ru").unwrap();
        assert_eq!(
            client.endpoint("auth/login").unwrap().as_str(),
            "https://nelomai.ru/api/client/v1/auth/login"
        );
    }

    #[test]
    fn fresh_probe_closes_its_dedicated_http_connection() {
        let request =
            ClientApi::fresh_probe_request(Url::parse("https://nelomai.ru/health").unwrap(), None)
                .unwrap()
                .build()
                .unwrap();

        assert_eq!(
            request
                .headers()
                .get(reqwest::header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close"),
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[tokio::test]
    async fn standby_probes_open_new_sockets_without_resetting_the_original_pool() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn respond(stream: &mut tokio::net::TcpStream) {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/probe", listener.local_addr().unwrap());
        let client = ClientApi::new("https://nelomai.ru").unwrap();
        let server = async {
            let (mut original, _) = listener.accept().await.unwrap();
            respond(&mut original).await;
            let (mut isolated, _) = listener.accept().await.unwrap();
            respond(&mut isolated).await;
            respond(&mut original).await;
        };
        let requests = async {
            client.probe_candidate_sample(&url).await.unwrap();
            let batch = client.isolated_probe_client().unwrap();
            let (_, path) = batch.probe_candidate_sample(&url).await.unwrap();
            assert_eq!(path.unwrap().remote, listener.local_addr().unwrap());
            client.probe_candidate_sample(&url).await.unwrap();
        };
        tokio::join!(server, requests);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[tokio::test]
    async fn candidate_sample_observes_the_actual_source_and_destination() {
        for host in ["127.0.0.1", "::1"] {
            let listener = TcpListener::bind((host, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, source) = listener.accept().unwrap();
                let mut request = [0; 1024];
                assert!(stream.read(&mut request).unwrap() > 0);
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
                source.ip()
            });
            let client = ClientApi::new("https://nelomai.ru").unwrap();
            let (_, path) = client
                .probe_candidate_sample(&format!("http://{address}/probe"))
                .await
                .unwrap();
            let source = server.join().unwrap();
            let path = path.expect("successful HTTP probe must expose local routing context");
            assert_eq!(path.remote, address);
            assert_eq!(path.local, source);
        }
    }

    #[tokio::test]
    async fn fresh_probe_can_pin_hostname_to_known_endpoint_ip() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let received = stream.read(&mut request).unwrap();
            assert!(
                String::from_utf8_lossy(&request[..received]).starts_with("GET /probe HTTP/1.1")
            );
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        let client = ClientApi::new("https://nelomai.ru").unwrap();

        let latency = client
            .probe_fresh_latency_ms_resolved(
                &format!("http://unresolvable.invalid:{port}/probe"),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .await;

        assert!(latency.is_some());
        server.join().unwrap();
    }

    #[test]
    fn bootstrap_reports_the_running_application_version() {
        let client = ClientApi::new("https://nelomai.ru")
            .unwrap()
            .with_app_version("0.1.4")
            .unwrap();
        let request = client
            .bootstrap_request("access-secret")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            request
                .headers()
                .get("X-Nelomai-App-Version")
                .and_then(|value| value.to_str().ok()),
            Some("0.1.4")
        );
        assert_eq!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer access-secret")
        );
    }

    #[test]
    fn background_redundancy_requests_use_device_authorization() {
        let client = ClientApi::new("https://nelomai.ru").unwrap();
        let request = client
            .device_request(
                client
                    .http
                    .post(client.endpoint("background/connections/role").unwrap()),
                "background-secret",
            )
            .build()
            .unwrap();

        assert_eq!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Device background-secret")
        );
    }

    #[test]
    fn rejects_non_http_urls() {
        assert!(ClientApi::new("not a URL").is_err());
    }

    #[test]
    fn builds_every_connection_endpoint_from_the_v1_base() {
        let client = ClientApi::new("https://nelomai.ru").unwrap();
        assert_eq!(
            client.endpoint("bootstrap").unwrap().path(),
            "/api/client/v1/bootstrap"
        );
        assert_eq!(
            client
                .server_candidates_endpoint(Layer::Tic, nelomai_contracts::EgressMode::PreferIpv6,)
                .unwrap()
                .as_str(),
            "https://nelomai.ru/api/client/v1/server-candidates?layer=tic&egress_mode=prefer_ipv6"
        );
        for path in [
            "server-selection",
            "connections/start",
            "connections/role",
            "connections/standby/release",
            "connections/standby/acquire",
            "connections/standby/commit",
            "connections/stop",
            "connections/pin-stray",
            "connections/unpin-stray",
            "background/connections/role",
            "background/connections/start",
            "background/connections/standby/release",
            "background/connections/standby/acquire",
            "background/connections/standby/commit",
            "background/connections/stop",
        ] {
            assert_eq!(
                client.endpoint(path).unwrap().path(),
                format!("/api/client/v1/{path}")
            );
        }
    }

    #[test]
    fn serializes_start_and_operation_requests_exactly_as_the_panel_contract() {
        let start = ConnectionStartRequest {
            operation_id: "11111111-1111-4111-8111-111111111111".to_string(),
            layer: Layer::Stray,
            tic_connection_mode: TicConnectionMode::Dynamic,
            route_mode: RouteMode::Standalone,
            egress_mode: EgressMode::Ipv4,
            probes: Vec::new(),
            allow_alternate: false,
            require_measured_selection: false,
            recovery_contract_version: None,
            redundancy_contract_version: None,
            reserve_enabled: None,
            request_fingerprint: None,
        };
        let value = serde_json::to_value(&start).unwrap();
        assert_eq!(value["tic_connection_mode"], "dynamic");
        assert!(value.get("mode").is_none());
        assert!(value.get("api_version").is_none());
        assert!(value.get("require_measured_selection").is_none());
        assert!(value.get("recovery_contract_version").is_none());
        assert!(value.get("redundancy_contract_version").is_none());
        assert!(value.get("reserve_enabled").is_none());
        assert!(value.get("request_fingerprint").is_none());

        let recovery_start = ConnectionStartRequest {
            require_measured_selection: true,
            recovery_contract_version: Some(1),
            request_fingerprint: Some("a".repeat(64)),
            ..start.clone()
        };
        let recovery_value = serde_json::to_value(recovery_start).unwrap();
        assert_eq!(recovery_value["require_measured_selection"], true);
        assert_eq!(recovery_value["recovery_contract_version"], 1);
        assert_eq!(recovery_value["request_fingerprint"], "a".repeat(64));

        let recovery_v2_start = ConnectionStartRequest {
            recovery_contract_version: Some(2),
            redundancy_contract_version: Some(1),
            reserve_enabled: Some(true),
            request_fingerprint: Some("b".repeat(64)),
            ..start
        };
        let recovery_v2_value = serde_json::to_value(recovery_v2_start).unwrap();
        assert_eq!(recovery_v2_value["recovery_contract_version"], 2);
        assert_eq!(recovery_v2_value["redundancy_contract_version"], 1);
        assert_eq!(recovery_v2_value["reserve_enabled"], true);
        assert_eq!(recovery_v2_value["request_fingerprint"], "b".repeat(64));

        let operation = ConnectionOperationRequest {
            session_id: None,
            operation_id: "11111111-1111-4111-8111-111111111111".to_string(),
            lease_id: "22222222-2222-4222-8222-222222222222".to_string(),
            failure_code: None,
        };
        assert_eq!(
            serde_json::to_value(operation).unwrap(),
            serde_json::json!({
                "operation_id": "11111111-1111-4111-8111-111111111111",
                "lease_id": "22222222-2222-4222-8222-222222222222"
            })
        );

        let failed_operation = ConnectionOperationRequest {
            session_id: None,
            operation_id: "33333333-3333-4333-8333-333333333333".to_string(),
            lease_id: "22222222-2222-4222-8222-222222222222".to_string(),
            failure_code: Some("tunnel_handshake_timeout".to_string()),
        };
        assert_eq!(
            serde_json::to_value(failed_operation).unwrap(),
            serde_json::json!({
                "operation_id": "33333333-3333-4333-8333-333333333333",
                "lease_id": "22222222-2222-4222-8222-222222222222",
                "failure_code": "tunnel_handshake_timeout"
            })
        );

        let stalled_operation = ConnectionOperationRequest {
            session_id: None,
            operation_id: "44444444-4444-4444-8444-444444444444".to_string(),
            lease_id: "22222222-2222-4222-8222-222222222222".to_string(),
            failure_code: Some("tunnel_data_plane_stalled".to_string()),
        };
        assert_eq!(
            serde_json::to_value(stalled_operation).unwrap()["failure_code"],
            "tunnel_data_plane_stalled"
        );

        let redundant_stop = RedundantStopRequest {
            retain_active_peer: false,
            background_cleanup: false,
            operation_id: "55555555-5555-4555-8555-555555555555".to_string(),
            lease_id: "22222222-2222-4222-8222-222222222222".to_string(),
            recovery_contract_version: nelomai_contracts::RecoveryContractV2,
            session_id: "66666666-6666-4666-8666-666666666666".to_string(),
        };
        assert_eq!(
            serde_json::to_value(redundant_stop).unwrap(),
            serde_json::json!({
                "operation_id": "55555555-5555-4555-8555-555555555555",
                "lease_id": "22222222-2222-4222-8222-222222222222",
                "recovery_contract_version": 2,
                "session_id": "66666666-6666-4666-8666-666666666666"
            })
        );
    }

    #[test]
    fn connection_intent_capability_absence_and_unsupported_errors_disable_only_new_work() {
        let missing = ClientApiError::Api {
            status: StatusCode::NOT_FOUND,
            request_id: "req-missing".to_string(),
            code: "not_found".to_string(),
            message: "Not found".to_string(),
            retry_after_seconds: None,
        };
        assert!(missing.disables_new_connection_intent_operations());

        let unsupported = ClientApiError::Api {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            request_id: "req-unsupported".to_string(),
            code: "recovery_contract_unsupported".to_string(),
            message: "Unsupported".to_string(),
            retry_after_seconds: None,
        };
        assert!(unsupported.disables_new_connection_intent_operations());

        let malformed_missing = ClientApiError::InvalidErrorResponse {
            status: StatusCode::NOT_FOUND,
            retry_after_seconds: None,
        };
        assert!(malformed_missing.disables_new_connection_intent_operations());

        let transport = ClientApiError::InvalidBaseUrl("offline".to_string());
        assert!(!transport.disables_new_connection_intent_operations());
    }

    #[test]
    fn retry_after_accepts_only_the_bounded_delta_seconds_contract() {
        assert_eq!(
            parse_retry_after_seconds(Some(&HeaderValue::from_static("120"))),
            Some(120),
        );
        assert_eq!(
            parse_retry_after_seconds(Some(&HeaderValue::from_static("0"))),
            None,
        );
        assert_eq!(
            parse_retry_after_seconds(Some(&HeaderValue::from_static("901"))),
            None,
        );
        assert_eq!(
            parse_retry_after_seconds(Some(&HeaderValue::from_static("invalid"))),
            None,
        );
    }

    #[test]
    fn auth_debug_output_redacts_password_install_secret_and_tokens() {
        let login = LoginRequest {
            login: "user".to_string(),
            password: "password-secret".to_string(),
            install_secret: "install-secret".to_string(),
            device_name: "Mac".to_string(),
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".to_string(),
            app_version: "0.1.0".to_string(),
        };
        let refresh = RefreshRequest {
            refresh_token: "refresh-secret".to_string(),
        };
        let response = TokenResponse {
            api_version: ApiVersion::V1,
            request_id: "req-auth".to_string(),
            token_type: "bearer".to_string(),
            access_token: "access-secret".to_string(),
            access_expires_in: 900,
            refresh_token: "response-refresh-secret".to_string(),
            refresh_expires_in: 7_776_000,
            access: Access {
                state: nelomai_contracts::AccessState::Active,
                can_login: true,
                can_connect: true,
                expires_at: None,
            },
            device: AuthDevice {
                id: "device".to_string(),
                name: "Mac".to_string(),
                platform: Platform::Macos,
                container_version: None,
                runtime_version: None,
                runtime_contract_version: None,
                runtime_slot: None,
                session_generation: None,
            },
        };

        let debug = format!("{login:?} {refresh:?} {response:?}");
        for secret in [
            "password-secret",
            "install-secret",
            "refresh-secret",
            "access-secret",
            "response-refresh-secret",
        ] {
            assert!(!debug.contains(secret));
        }
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn diagnostics_runtime_identity_round_trips_without_inventing_legacy_fields() {
        let legacy = serde_json::json!({
            "trigger":"manual", "generated_at_unix":1, "app_version":"0.3.3",
            "platform_version":null, "architecture":"aarch64",
            "application_log":"", "helper_log":null
        });
        let mut known = legacy.clone();
        for (field, value) in [
            ("container_version", serde_json::json!("0.3.3")),
            ("runtime_version", serde_json::json!("0.2.20")),
            ("runtime_slot", serde_json::json!("stable")),
            ("runtime_contract_version", serde_json::json!(1)),
        ] {
            known[field] = value;
        }
        let request: DiagnosticUploadRequest = serde_json::from_value(known.clone()).unwrap();
        let encoded = serde_json::to_value(request).unwrap();
        for field in [
            "container_version",
            "runtime_version",
            "runtime_slot",
            "runtime_contract_version",
        ] {
            assert_eq!(encoded.get(field), known.get(field), "{field}");
        }
        let old: DiagnosticUploadRequest = serde_json::from_value(legacy).unwrap();
        let encoded = serde_json::to_value(old).unwrap();
        for field in [
            "container_version",
            "runtime_version",
            "runtime_slot",
            "runtime_contract_version",
            "session_generation",
        ] {
            assert!(encoded.get(field).is_none(), "{field}");
        }
    }

    #[test]
    fn diagnostics_optional_logcat_round_trips_and_is_redacted() {
        let old_payload = serde_json::json!({
            "trigger": "manual", "generated_at_unix": 1, "app_version": "0.2.16",
            "platform_version": null, "architecture": "aarch64",
            "application_log": "application", "helper_log": null
        });
        let old: DiagnosticUploadRequest = serde_json::from_value(old_payload.clone()).unwrap();
        assert!(serde_json::to_value(&old)
            .unwrap()
            .get("logcat_log")
            .is_none());
        let mut payload = old_payload;
        payload["logcat_log"] = serde_json::json!("logcat-secret\n🦀");
        let request: DiagnosticUploadRequest = serde_json::from_value(payload).unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap()["logcat_log"],
            "logcat-secret\n🦀"
        );
        assert!(!format!("{request:?}").contains("logcat-secret"));
    }

    #[test]
    fn diagnostics_debug_output_redacts_both_logs() {
        let request = DiagnosticUploadRequest {
            runtime_identity: DiagnosticRuntimeIdentity::default(),
            report_id: None,
            trigger: "manual".to_string(),
            tunnel_session_id: None,
            sequence: None,
            interval_started_at_unix: None,
            interval_ended_at_unix: None,
            tunnel_running: None,
            connection_lease_id: None,
            generated_at_unix: 1,
            app_version: "0.1.0".to_string(),
            platform_version: Some("test".to_string()),
            architecture: "x86_64".to_string(),
            application_log: "application-secret".to_string(),
            helper_log: Some("helper-secret".to_string()),
            logcat_log: None,
            network_incidents: Some("incident-secret".to_string()),
            resource_usage: None,
        };

        let debug = format!("{request:?}");

        assert!(!debug.contains("application-secret"));
        assert!(!debug.contains("helper-secret"));
        assert!(!debug.contains("incident-secret"));
        assert!(debug.contains("<redacted>"));
        let serialized = serde_json::to_value(&request).unwrap();
        assert!(serialized.get("resource_usage").is_none());
    }
}
