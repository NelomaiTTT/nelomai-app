//! Single protected credential owner. The launcher must hold the cross-process
//! single-instance lock and finish migration before construction. Never retain
//! a writable RuntimeStorageSession compatibility projection beside this owner.
use async_trait::async_trait;
use nelomai_client_api::{
    AccessSnapshot, ClientApi, ClientApiError, LoginRequest, RuntimeLogoutRequest,
    RuntimeResumeRequest, RuntimeSupersedeRequest, RuntimeSupersedeResponse,
    RuntimeSwitchReconcileRequest, RuntimeSwitchReconcileResponse, RuntimeSwitchState,
    RuntimeTarget, TokenResponse,
};
use nelomai_client_storage::{
    AuthStore, AuthStoreV1, BrokerMetadataV1, BrokerRequestKind, BrokerRequestV1,
    CompletedResumeV1, CompletedRuntimeLogoutV1, LogoutState, PendingLogoutV1,
    PendingRuntimeSupersedeV1, RuntimeLogoutSourceV1, StorageError, StoredResumeArgumentsV1,
    TransitionAuthorityV1, TransitionReconcileReceiptV1, TransitionResumeEvidenceV1,
    MAX_TRANSITION_AUTHORITIES,
};
use nelomai_client_storage::{RecoveryTicketV1, TransitionDispatchStateV1};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{timeout_at, Instant},
};
use uuid::Uuid;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Only a trusted container/native adapter receives this request, never runtime IPC.
pub struct NativeAuthRequest {
    pub ticket: RecoveryTicketV1,
    pub access: AccessSnapshot,
    pub install_secret: String,
    pub expires_at_unix_ms: u64,
    provision_predecessor: Option<NativeProvisionPredecessor>,
}

/// Exact source of a completed owner-controlled runtime transition. This is
/// native-only authority, never accepted from runtime IPC or used for recovery.
#[derive(serde::Serialize)]
struct NativeProvisionPredecessor {
    auth_epoch: u64,
    family: String,
    device_id: String,
    identity: nelomai_contracts::RuntimeIdentity,
    reconcile_operation_id: String,
    resume_operation_id: String,
    decision: String,
}

impl NativeProvisionPredecessor {
    #[cfg(target_os = "android")]
    fn for_stable_reentry(auth: &AuthStoreV1) -> Option<Self> {
        let target = auth.confirmed_identity.as_ref()?;
        if target.slot != nelomai_contracts::RuntimeSlot::Stable {
            return None;
        }
        let predecessor = Self::from_completed_transition(auth)?;
        let returns_to_stable = predecessor.identity.slot == nelomai_contracts::RuntimeSlot::Latest;
        let cancels_stable = predecessor.decision == "cancel"
            && RuntimeTarget::from_identity(&predecessor.identity)
                == RuntimeTarget::from_identity(target);
        ((returns_to_stable || cancels_stable)
            && predecessor.identity.session_generation?.checked_add(1)?
                == target.session_generation?)
            .then_some(predecessor)
    }

    fn from_completed_transition(auth: &AuthStoreV1) -> Option<Self> {
        let meta = auth.broker.as_ref()?;
        let done = meta.completed_resume.as_ref()?;
        let resume = done.request.resume.as_ref()?;
        let authority = meta
            .transition_authorities
            .iter()
            .find(|entry| entry.reconcile_operation_id == resume.reconcile_operation_id)?;
        let source = authority.source_identity.as_ref()?;
        let receipt = authority.reconcile_receipt.as_ref()?;
        let evidence = authority.resume_evidence.as_ref()?;
        // All records were validated by the protected store. Additionally bind
        // the retained receipt to this current login, device and exact resume.
        if done.request.auth_epoch != auth.auth_epoch
            || authority.source_auth_epoch != auth.auth_epoch
            || meta.confirmed_device_id.as_deref() != Some(authority.source_device_id.as_str())
            || auth.confirmed_identity.as_ref() != Some(&done.identity)
            || authority.resume_ticket.as_ref() != Some(&done.request)
            || evidence.identity != done.identity
            || evidence.operation_id != done.request.operation_id
            || evidence.reconcile_operation_id != authority.reconcile_operation_id
            || receipt.state != "clean"
            || receipt.operation_id != authority.reconcile_operation_id
            || authority.superseded_by.is_some()
            || source.session_generation? >= done.identity.session_generation?
        {
            return None;
        }
        Some(Self {
            auth_epoch: authority.source_auth_epoch,
            family: authority.source_family.clone(),
            device_id: authority.source_device_id.clone(),
            identity: source.clone(),
            // Native-only proof that normal credentials and staged issuance
            // were revoked by this completed server resume, not a local toggle.
            reconcile_operation_id: receipt.operation_id.clone(),
            resume_operation_id: evidence.operation_id.clone(),
            decision: evidence.decision.clone(),
        })
    }
}
impl std::fmt::Debug for NativeAuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeAuthRequest")
            .field("ticket", &self.ticket)
            .field("credentials", &"<redacted>")
            .finish()
    }
}
impl NativeAuthRequest {
    pub fn operation_json(&self) -> Result<String, BrokerError> {
        let mut operation = serde_json::json!({"ticket": self.ticket, "expires_at_unix_ms": self.expires_at_unix_ms});
        if let Some(predecessor) = &self.provision_predecessor {
            operation["provision_predecessor"] =
                serde_json::to_value(predecessor).map_err(|_| BrokerError::RecoveryRequired)?;
        }
        serde_json::to_string(&operation).map_err(|_| BrokerError::RecoveryRequired)
    }
}
#[derive(Debug)]
pub enum NativeAuthFailure {
    /// Exact native/server rejection before auth issuance; no native state is erased.
    NotIssued,
    AccessUnavailable,
    /// Transport failure is retryable, without proving the auth outcome absent.
    TemporarilyUnavailable,
    OutcomeUnknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeRecoveryReply {
    Native,
    #[cfg(any(target_os = "android", test))]
    FencedReplay,
    #[cfg(any(target_os = "android", test))]
    FencePending,
}

#[derive(thiserror::Error)]
pub enum BrokerError {
    #[error("authentication operation cancelled")]
    Cancelled,
    #[error("protected authentication requires recovery")]
    RecoveryRequired,
    #[error("runtime identity mismatch")]
    IdentityMismatch,
    #[error("authentication request timed out")]
    Timeout,
    #[error("authentication refresh is pending")]
    RefreshPending,
    #[error("authentication refresh was rejected")]
    RefreshRejected,
    #[error("authentication outcome unknown; explicit reauthentication required")]
    AuthenticationOutcomeUnknown,
    #[error("application access unavailable")]
    AccessUnavailable,
    #[error("protected storage failed")]
    Storage(#[from] StorageError),
    // Do not format server-controlled errors or request data into runtime logs.
    #[error("authentication service request failed")]
    Api(#[from] ClientApiError),
}
impl std::fmt::Debug for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerAuthState {
    Active,
    RecoveryRequired,
    LogoutPending,
    LoggedOut,
    AuthenticationOutcomeUnknown,
}

/// State and optional access (including its owner scope) from one protected
/// record under one broker fence. Never pair two independent observations.
#[derive(Debug)]
pub struct BrokerObservation {
    pub state: BrokerAuthState,
    pub access: Option<AccessSnapshot>,
    pub(crate) confirmed_vpn_scope: bool,
    #[cfg(target_os = "android")]
    pub(crate) stable_resume_id: Option<String>,
    #[cfg(target_os = "android")]
    pub(crate) confirmed_device_id: Option<String>,
    pub(crate) logout_epoch: Option<u64>,
}

/// Nonsecret live provenance. This is not launcher or executable authority.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeStamp {
    epoch: u64,
    family: String,
    identity: Option<nelomai_contracts::RuntimeIdentity>,
}
impl ScopeStamp {
    #[cfg(any(target_os = "android", test))]
    pub(crate) fn follows_logout_of(&self, source: &Self) -> bool {
        // Cancellation of a pending Login can advance the epoch twice.
        // A confirmed new Login always replaces the family.
        self.epoch > source.epoch
            && self.family == source.family
            && self.identity == source.identity
    }
    pub(crate) fn session_generation(&self) -> Option<u64> {
        self.identity
            .as_ref()
            .and_then(|identity| identity.session_generation)
    }
    pub(crate) fn runtime_scope(
        &self,
    ) -> Result<nelomai_client_storage::RuntimeAuthScope, BrokerError> {
        let scope = nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: self.epoch,
            family: self.family.clone(),
            identity: self.identity.clone().ok_or(BrokerError::RecoveryRequired)?,
        };
        scope.validate()?;
        Ok(scope)
    }
    pub(crate) fn from_access(access: &AccessSnapshot) -> Self {
        Self {
            epoch: access.auth_epoch(),
            family: access.family().into(),
            identity: Some(access.identity().clone()),
        }
    }
    fn of(auth: &AuthStoreV1) -> Result<Self, BrokerError> {
        Ok(Self {
            epoch: auth.auth_epoch,
            family: auth
                .broker
                .as_ref()
                .ok_or(BrokerError::RecoveryRequired)?
                .family
                .clone(),
            identity: auth.confirmed_identity.clone(),
        })
    }
    fn check(&self, auth: &AuthStoreV1) -> Result<(), BrokerError> {
        if *self == Self::of(auth)? {
            Ok(())
        } else {
            Err(BrokerError::Cancelled)
        }
    }
}

/// Owner-captured provenance, never reconstructed from runtime request fields.
pub(crate) struct LoginFence {
    epoch: u64,
    family: String,
}

#[async_trait]
pub trait LocalAuthStop: Send + Sync {
    /// The desktop owner can finish explicit logout from a verified local Stop.
    fn completes_logout_locally(&self) -> bool {
        false
    }

    /// Synchronous cancellation boundary after durable epoch persistence.
    /// Remote adapters enqueue ordered revoke or close the peer on saturation;
    /// they must not await I/O or suppress subsequent physical/remote cleanup.
    fn revoke_runtime(&self) {}
    async fn stop_local(&self) -> Result<(), BrokerError>;
    async fn stop_local_for_logout(&self) -> Result<(), BrokerError> {
        self.stop_local().await
    }
    async fn stop_local_until(&self, deadline: Instant) -> Result<(), BrokerError> {
        timeout_at(deadline, self.stop_local())
            .await
            .map_err(|_| BrokerError::Timeout)?
    }
    /// Channel loss is not evidence of logout. Always stop physically, while
    /// adapters with shared presentation keep authorization unavailable.
    async fn stop_local_on_disconnect(&self) -> Result<(), BrokerError> {
        self.stop_local().await
    }
    async fn stop_local_on_peer_eof(&self) -> Result<(), BrokerError> {
        self.stop_local_on_disconnect().await
    }
    async fn stop_local_for_transition(&self) -> Result<(), BrokerError> {
        self.stop_local().await
    }
    /// Owner-only native cleanup handoff, after durable cancellation and before
    /// revocation HTTP. Must be genuinely asynchronous and preserve late fences.
    async fn prepare_revocation(&self, _cancel_epoch: u64) -> Result<(), BrokerError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeArguments {
    pub operation_id: String,
    pub reconcile_operation_id: String,
    pub decision: String,
    pub target: RuntimeTarget,
    pub expected_session_generation: Option<u64>,
}
impl ResumeArguments {
    fn stored(&self) -> Result<StoredResumeArgumentsV1, BrokerError> {
        for id in [&self.operation_id, &self.reconcile_operation_id] {
            let uuid = Uuid::parse_str(id).map_err(|_| BrokerError::RecoveryRequired)?;
            if uuid.to_string() != *id {
                return Err(BrokerError::RecoveryRequired);
            }
        }
        if !matches!(self.decision.as_str(), "apply" | "cancel") {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(StoredResumeArgumentsV1 {
            reconcile_operation_id: self.reconcile_operation_id.clone(),
            decision: self.decision.clone(),
            target: self.target.identity(None)?,
            expected_session_generation: self.expected_session_generation,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionSourceSnapshot {
    auth_epoch: u64,
    family: String,
    identity: Option<nelomai_contracts::RuntimeIdentity>,
    device_id: String,
    expected_session_generation: Option<u64>,
    scope_fingerprint: String,
}
impl TransitionSourceSnapshot {
    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }
    pub fn family(&self) -> &str {
        &self.family
    }
    pub fn identity(&self) -> Option<&nelomai_contracts::RuntimeIdentity> {
        self.identity.as_ref()
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn expected_session_generation(&self) -> Option<u64> {
        self.expected_session_generation
    }
    pub fn scope_fingerprint(&self) -> &str {
        &self.scope_fingerprint
    }
    pub fn matches_runtime_scope(
        &self,
        scope: Option<&nelomai_client_storage::RuntimeAuthScope>,
    ) -> bool {
        match (&self.identity, scope) {
            (None, None) => true,
            (Some(identity), Some(scope)) => {
                scope.auth_epoch == self.auth_epoch
                    && scope.family == self.family
                    && &scope.identity == identity
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenReconcileRequest {
    request: RuntimeSwitchReconcileRequest,
    request_fingerprint: String,
    source_device_id: String,
    source_scope_fingerprint: String,
}
impl FrozenReconcileRequest {
    pub fn new(
        request: RuntimeSwitchReconcileRequest,
        source: &TransitionSourceSnapshot,
    ) -> Result<Self, BrokerError> {
        Self::from_persisted(
            request,
            source.device_id.clone(),
            source.scope_fingerprint.clone(),
            None,
        )
    }

    pub fn from_persisted(
        request: RuntimeSwitchReconcileRequest,
        source_device_id: String,
        source_scope_fingerprint: String,
        expected_request_fingerprint: Option<&str>,
    ) -> Result<Self, BrokerError> {
        let request_fingerprint = digest_json(&request)?;
        if expected_request_fingerprint.is_some_and(|expected| expected != request_fingerprint)
            || source_device_id.is_empty()
            || !valid_sha256(&source_scope_fingerprint)
        {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(Self {
            request,
            request_fingerprint,
            source_device_id,
            source_scope_fingerprint,
        })
    }

    pub fn request(&self) -> &RuntimeSwitchReconcileRequest {
        &self.request
    }
    pub fn request_fingerprint(&self) -> &str {
        &self.request_fingerprint
    }
    pub fn source_device_id(&self) -> &str {
        &self.source_device_id
    }
    pub fn source_scope_fingerprint(&self) -> &str {
        &self.source_scope_fingerprint
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn digest_json(value: &impl serde::Serialize) -> Result<String, BrokerError> {
    fn canonical(value: &serde_json::Value, output: &mut Vec<u8>) {
        match value {
            serde_json::Value::Object(fields) => {
                output.push(b'{');
                let mut fields: Vec<_> = fields.iter().collect();
                fields.sort_unstable_by(|left, right| left.0.cmp(right.0));
                for (index, (key, value)) in fields.into_iter().enumerate() {
                    if index > 0 {
                        output.push(b',');
                    }
                    output.extend(serde_json::to_vec(key).expect("JSON object key"));
                    output.push(b':');
                    canonical(value, output);
                }
                output.push(b'}');
            }
            serde_json::Value::Array(values) => {
                output.push(b'[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        output.push(b',');
                    }
                    canonical(value, output);
                }
                output.push(b']');
            }
            value => output.extend(serde_json::to_vec(value).expect("JSON scalar")),
        }
    }
    let value = serde_json::to_value(value).map_err(|_| BrokerError::RecoveryRequired)?;
    let mut bytes = Vec::new();
    canonical(&value, &mut bytes);
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

#[derive(Debug)]
pub struct TransitionResumeReceipt {
    identity: nelomai_contracts::RuntimeIdentity,
    current_access: Option<AccessSnapshot>,
}
impl TransitionResumeReceipt {
    pub fn identity(&self) -> &nelomai_contracts::RuntimeIdentity {
        &self.identity
    }
    pub fn current_access(&self) -> Option<&AccessSnapshot> {
        self.current_access.as_ref()
    }
}

pub struct AuthBroker {
    #[cfg(test)]
    pub(crate) test_android_refresh: std::sync::atomic::AtomicBool,
    logout_reports: Option<(
        crate::refresh_diagnostics::queued_stops::Queue,
        std::sync::Weak<dyn crate::ipc::PrivateBackgroundDispatcher>,
    )>,
    api: ClientApi,
    store: Arc<dyn AuthStore>,
    stop: Arc<dyn LocalAuthStop>,
    state: Arc<Mutex<()>>,
    desktop_logout_gate: Arc<Mutex<()>>,
    issuance: Mutex<Option<ScopeStamp>>,
    logout_started: tokio::sync::Notify,
    refresh_retry: std::sync::Mutex<Option<RefreshRetry>>,
    refresh_events: std::sync::Mutex<std::collections::VecDeque<RefreshDiagnosticV1>>,
    refresh_diagnostics_directory: Option<std::path::PathBuf>,
    login_diagnostics_gate: Arc<tokio::sync::Semaphore>,
}

/// A bounded replay owns only the old operation and the shared durable fence.
struct DesktopLogoutRevocation {
    api: ClientApi,
    store: Arc<dyn AuthStore>,
    stop: Arc<dyn LocalAuthStop>,
    state: Arc<Mutex<()>>,
    gate: Arc<Mutex<()>>,
}

impl DesktopLogoutRevocation {
    async fn replay(&self, expected_epoch: Option<u64>) -> Result<(), BrokerError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let _gate = self.gate.lock().await;
            let (epoch, proof) = {
                let _state = self.state.lock().await;
                let auth = load_auth_record(self.store.as_ref())?;
                if let Some(expected) = expected_epoch {
                    if auth.auth_epoch != expected || auth.logout_state == LogoutState::Active {
                        return Err(BrokerError::Cancelled);
                    }
                } else if auth.logout_state != LogoutState::LoggedOut {
                    // A fresh Login has no authority to finish a failed Stop.
                    return Ok(());
                }
                let Some(proof) = saved_logout(&auth).cloned() else {
                    return Ok(());
                };
                (auth.auth_epoch, proof)
            };
            self.stop.prepare_revocation(epoch).await?;
            // The local Stop changed the physical path. Drop obsolete pools
            // before sending the same durable operation over the new path.
            {
                let _state = self.state.lock().await;
                let auth = load_auth_record(self.store.as_ref())?;
                if auth.auth_epoch != epoch || saved_logout(&auth) != Some(&proof) {
                    return Err(BrokerError::Cancelled);
                }
            }
            self.api.reset_transport()?;
            let response = self
                .api
                .logout_runtime(&RuntimeLogoutRequest {
                    operation_id: proof.operation_id.clone(),
                    refresh_token: proof.refresh_proof.clone(),
                })
                .await?;
            let _state = self.state.lock().await;
            let mut auth = load_auth_record(self.store.as_ref())?;
            if auth.auth_epoch != epoch || saved_logout(&auth) != Some(&proof) {
                return Err(BrokerError::Cancelled);
            }
            if auth.logout_state != LogoutState::LoggedOut {
                // A failed local Stop must be retried before claiming local
                // completion. The identical server operation can be replayed.
                return Ok(());
            }
            record_logout_response(&mut auth, &proof, response)?;
            self.store.save(&auth)?;
            Ok(())
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }
}

fn saved_logout(auth: &AuthStoreV1) -> Option<&PendingLogoutV1> {
    auth.broker.as_ref()?.pending_logout.as_ref()
}

fn load_auth_record(store: &dyn AuthStore) -> Result<AuthStoreV1, BrokerError> {
    let auth = store.load()?.ok_or(BrokerError::RecoveryRequired)?;
    auth.validate()?;
    if auth.broker.is_none() {
        return Err(BrokerError::RecoveryRequired);
    }
    Ok(auth)
}

fn record_logout_response(
    auth: &mut AuthStoreV1,
    proof: &PendingLogoutV1,
    response: nelomai_client_api::RuntimeLogoutResponse,
) -> Result<(), BrokerError> {
    if !matches!(
        response.code.as_str(),
        "already_inactive" | "session_revoked_cleanup_accepted"
    ) {
        return Err(BrokerError::RecoveryRequired);
    }
    auth.access_token = None;
    auth.refresh_token = None;
    auth.pending_resume = None;
    auth.logout_state = LogoutState::LoggedOut;
    auth.completed_runtime_logout = proof.source.clone().map(|source| CompletedRuntimeLogoutV1 {
        operation_id: proof.operation_id.clone(),
        source,
        code: response.code,
        cleanup_reconcile_operation_id: response.cleanup_reconcile_operation_id,
    });
    let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
    meta.pending_logout = None;
    meta.completed_resume = None;
    meta.pending_login_account = None;
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RefreshDiagnosticV1 {
    #[serde(default)]
    pub timestamp_unix: u64,
    pub kind: String,
    pub operation_id: String,
    pub code: String,
}

struct RefreshRetry {
    operation_id: String,
    until: tokio::time::Instant,
    delay: u64,
    terminal: bool,
}

struct RefreshHttpAttempt<'a> {
    broker: &'a AuthBroker,
    ticket: &'a BrokerRequestV1,
    completed: bool,
}

impl Drop for RefreshHttpAttempt<'_> {
    fn drop(&mut self) {
        // A caller can enforce a shorter deadline than the HTTP request's
        // own timer. No result branch runs when it drops the exchange.
        if !self.completed {
            self.broker
                .record_refresh("auth.refresh.pending", self.ticket, "http_interrupted");
        }
    }
}
#[cfg(test)]
pub(crate) async fn hold_test_issuance(
    broker: &AuthBroker,
) -> tokio::sync::MutexGuard<'_, Option<ScopeStamp>> {
    broker.issuance.lock().await
}
impl AuthBroker {
    pub(crate) fn owned_install_secret(&self) -> Result<String, BrokerError> {
        Ok(self.load()?.install_secret)
    }
    pub fn new(
        api: ClientApi,
        store: Arc<dyn AuthStore>,
        stop: Arc<dyn LocalAuthStop>,
    ) -> Result<Self, BrokerError> {
        let mut auth = store.load()?.ok_or(BrokerError::RecoveryRequired)?;
        auth.validate()?;
        if auth.broker.is_none() {
            auth.broker = Some(BrokerMetadataV1 {
                family: Uuid::new_v4().to_string(),
                next_attempt: 0,
                pending_request: None,
                completed_resume: None,
                pending_logout: None,
                pending_recovery: None,
                cancelled_login: None,
                authentication_outcome_unknown: false,
                pending_login_account: None,
                confirmed_device_id: None,
                pending_push_cleanup_epoch: None,
                transition_authorities: Vec::new(),
            });
            store.save(&auth)?;
        } else if let Some(meta) = &mut auth.broker {
            // The single-instance precondition means this is a fresh owner,
            // not a second observer of another process's pending password login.
            if meta
                .pending_request
                .as_ref()
                .is_some_and(|p| p.kind == BrokerRequestKind::Login)
            {
                meta.authentication_outcome_unknown = true;
                store.save(&auth)?;
            }
        }
        Ok(Self {
            api,
            store,
            stop,
            state: Arc::new(Mutex::new(())),
            desktop_logout_gate: Arc::new(Mutex::new(())),
            issuance: Mutex::new(None),
            logout_started: tokio::sync::Notify::new(),
            #[cfg(test)]
            test_android_refresh: Default::default(),
            refresh_retry: std::sync::Mutex::new(None),
            refresh_events: std::sync::Mutex::new(std::collections::VecDeque::new()),
            refresh_diagnostics_directory: None,
            logout_reports: None,
            login_diagnostics_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    pub(crate) fn with_logout_reports(
        mut self,
        queue: crate::refresh_diagnostics::queued_stops::Queue,
        native: std::sync::Weak<dyn crate::ipc::PrivateBackgroundDispatcher>,
    ) -> Self {
        self.logout_reports = Some((queue, native));
        self
    }

    pub(crate) fn with_refresh_diagnostics(mut self, directory: std::path::PathBuf) -> Self {
        self.refresh_diagnostics_directory = Some(directory);
        self
    }

    fn record_refresh(&self, kind: &str, ticket: &BrokerRequestV1, code: &str) {
        if let Ok(mut events) = self.refresh_events.lock() {
            if events.len() == 32 {
                events.pop_front();
            }
            let event = RefreshDiagnosticV1 {
                timestamp_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                kind: kind.into(),
                operation_id: ticket.operation_id.clone(),
                code: code.into(),
            };
            if let Some(directory) = &self.refresh_diagnostics_directory {
                // Best effort; disk diagnostics must never fail token recovery.
                // The event mutex also serializes append/rotation in this owner.
                let _ = crate::refresh_diagnostics::append(directory, &event);
            }
            events.push_back(event);
        }
    }

    fn record_login_failure(
        &self,
        ticket: &BrokerRequestV1,
        error: &BrokerError,
        local_not_issued: bool,
    ) {
        let Some(directory) = self.refresh_diagnostics_directory.clone() else {
            return;
        };
        let Ok(permit) = self.login_diagnostics_gate.clone().try_acquire_owned() else {
            return;
        };
        let code = if local_not_issued {
            "local_preflight_failed"
        } else {
            match error {
                BrokerError::Timeout => "owner_timeout",
                BrokerError::Api(ClientApiError::Transport(error)) if error.is_timeout() => {
                    "network_timeout"
                }
                BrokerError::Api(ClientApiError::Transport(error)) if error.is_connect() => {
                    "connect_failed"
                }
                BrokerError::Api(ClientApiError::Transport(_)) => "transport_failed",
                BrokerError::Api(ClientApiError::Api { status, .. })
                    if status.is_server_error() =>
                {
                    "http_server_error"
                }
                BrokerError::Api(ClientApiError::Api { .. }) => "http_rejected",
                BrokerError::Api(ClientApiError::InvalidErrorResponse { .. }) => {
                    "invalid_http_response"
                }
                BrokerError::Api(_) => "invalid_response",
                _ => "local_error",
            }
        };
        let event = RefreshDiagnosticV1 {
            timestamp_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            kind: "auth.login.failed".into(),
            operation_id: ticket.operation_id.clone(),
            code: code.into(),
        };
        // One outstanding blocking task at most; logging cannot hold auth locks
        // or delay a login. A missing runtime, saturated task or IO error drops it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || {
                let _permit = permit;
                let _ = crate::refresh_diagnostics::append_login(&directory, &event);
            });
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn record_switch_failure(&self, stage: &'static str) {
        let Some(directory) = self.refresh_diagnostics_directory.clone() else {
            return;
        };
        let Ok(permit) = self.login_diagnostics_gate.clone().try_acquire_owned() else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || {
                let _permit = permit;
                let _ = crate::refresh_diagnostics::append_switch_failure(&directory, stage);
            });
        }
    }

    /// The public journal alone is never authority to restart a child. This
    /// read must not dispatch another Resume or disclose a token to the UI.
    #[cfg(target_os = "macos")]
    pub(crate) fn matches_applied_switch(
        &self,
        frozen: &FrozenReconcileRequest,
        resume_id: &str,
    ) -> Result<bool, BrokerError> {
        let Ok(_state) = self.state.try_lock() else {
            return Ok(false);
        };
        let auth = self.load()?;
        if Self::observed_state(&auth)? != BrokerAuthState::Active {
            return Ok(false);
        }
        let access = Self::snapshot(&auth)?;
        let Some(proof) = NativeProvisionPredecessor::from_completed_transition(&auth) else {
            return Ok(false);
        };
        let request = frozen.request();
        if proof.decision != "apply"
            || proof.family != access.family()
            || proof.reconcile_operation_id != request.operation_id
            || proof.resume_operation_id != resume_id
            || RuntimeTarget::from_identity(access.identity()) != request.target_identity
        {
            return Ok(false);
        }
        let authority = auth
            .broker
            .as_ref()
            .and_then(|meta| {
                meta.transition_authorities
                    .iter()
                    .find(|entry| entry.reconcile_operation_id == request.operation_id)
            })
            .ok_or(BrokerError::RecoveryRequired)?;
        Self::match_transition_authority(authority, frozen)?;
        Ok(true)
    }

    pub(crate) fn take_refresh_events(&self) -> Vec<RefreshDiagnosticV1> {
        self.refresh_events
            .lock()
            .map(|mut events| events.drain(..).collect())
            .unwrap_or_default()
    }

    fn load(&self) -> Result<AuthStoreV1, BrokerError> {
        load_auth_record(self.store.as_ref())
    }

    fn save_transition_write(&self, auth: &AuthStoreV1) -> Result<(), BrokerError> {
        auth.validate_transition_write_budget()?;
        self.store.save(auth)?;
        Ok(())
    }

    fn transition_source_from_auth(
        auth: &AuthStoreV1,
    ) -> Result<TransitionSourceSnapshot, BrokerError> {
        Self::active(auth)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        let device_id = meta
            .confirmed_device_id
            .clone()
            .ok_or(BrokerError::RecoveryRequired)?;
        if device_id.is_empty()
            || auth
                .confirmed_identity
                .as_ref()
                .is_some_and(|identity| identity.session_generation != auth.session_generation)
            || auth.confirmed_identity.is_none() != auth.session_generation.is_none()
        {
            return Err(BrokerError::RecoveryRequired);
        }
        let scope = serde_json::json!({
            "auth_epoch": auth.auth_epoch,
            "family": meta.family,
            "identity": auth.confirmed_identity,
            "device_id": device_id,
        });
        Ok(TransitionSourceSnapshot {
            auth_epoch: auth.auth_epoch,
            family: meta.family.clone(),
            identity: auth.confirmed_identity.clone(),
            device_id,
            expected_session_generation: auth.session_generation,
            scope_fingerprint: digest_json(&scope)?,
        })
    }

    fn valid_legacy_device(
        device: &nelomai_client_api::AuthDevice,
        expected: Option<&str>,
    ) -> Result<(), BrokerError> {
        if device.id.is_empty()
            || device.id.len() > 256
            || expected.is_some_and(|expected| expected != device.id)
            || device.runtime_version.is_some()
            || device.runtime_contract_version.is_some()
            || device.runtime_slot.is_some()
            || device.session_generation.is_some()
        {
            return Err(BrokerError::IdentityMismatch);
        }
        Ok(())
    }

    pub async fn transition_source(&self) -> Result<TransitionSourceSnapshot, BrokerError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let _issuance = self.issuance.lock().await;
            self.transition_source_locked().await
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }

    async fn transition_source_locked(&self) -> Result<TransitionSourceSnapshot, BrokerError> {
        let (ticket, access) = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            Self::active(&auth)?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            if meta.pending_recovery.is_some() || meta.pending_logout.is_some() {
                return Err(BrokerError::RecoveryRequired);
            }
            if auth.confirmed_identity.is_some() {
                if meta.pending_request.is_some() {
                    return Err(BrokerError::RecoveryRequired);
                }
                return Self::transition_source_from_auth(&auth);
            }
            if let Some(pending) = &meta.pending_request {
                match pending.kind {
                    BrokerRequestKind::LegacyRefresh => return Err(BrokerError::RecoveryRequired),
                    BrokerRequestKind::LegacyBootstrap => {
                        let access = auth
                            .access_token
                            .clone()
                            .ok_or(BrokerError::RecoveryRequired)?;
                        (pending.clone(), access)
                    }
                    _ => return Err(BrokerError::RecoveryRequired),
                }
            } else if let Some(access) = auth.access_token.clone() {
                let ticket = self.begin(
                    &mut auth,
                    BrokerRequestKind::LegacyBootstrap,
                    Uuid::new_v4().to_string(),
                    None,
                    false,
                )?;
                (ticket, access)
            } else {
                drop(_state);
                self.legacy_refresh_locked(None).await?;
                let _state = self.state.lock().await;
                return Self::transition_source_from_auth(&self.load()?);
            }
        };
        self.recheck_ticket(&ticket).await?;
        let response = self.api.legacy_bootstrap_device(&access).await;
        let device = match response {
            Ok(device) => device,
            Err(ClientApiError::Api { status, code, .. })
                if status.as_u16() == 401 && code == "invalid_access_token" =>
            {
                let _state = self.state.lock().await;
                let mut auth = self.fenced(&ticket)?;
                auth.broker
                    .as_mut()
                    .ok_or(BrokerError::RecoveryRequired)?
                    .pending_request = None;
                self.store.save(&auth)?;
                drop(_state);
                self.legacy_refresh_locked(None).await?;
                let _state = self.state.lock().await;
                return Self::transition_source_from_auth(&self.load()?);
            }
            Err(error) => return Err(error.into()),
        };
        let _state = self.state.lock().await;
        let mut auth = self.fenced(&ticket)?;
        let expected = auth
            .broker
            .as_ref()
            .and_then(|meta| meta.confirmed_device_id.as_deref());
        Self::valid_legacy_device(&device, expected)?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        meta.confirmed_device_id = Some(device.id);
        meta.pending_request = None;
        self.store.save(&auth)?;
        Self::transition_source_from_auth(&auth)
    }

    async fn legacy_refresh_locked(
        &self,
        allowed_transition: Option<&str>,
    ) -> Result<(), BrokerError> {
        let (ticket, refresh) = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            Self::active(&auth)?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            Self::ensure_transition_issuance_allowed(&auth, allowed_transition)?;
            if meta.pending_request.is_some()
                || meta.pending_recovery.is_some()
                || meta.pending_logout.is_some()
                || auth.confirmed_identity.is_some()
            {
                return Err(BrokerError::RecoveryRequired);
            }
            let refresh = auth
                .refresh_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?;
            let ticket = self.begin(
                &mut auth,
                BrokerRequestKind::LegacyRefresh,
                Uuid::new_v4().to_string(),
                None,
                false,
            )?;
            (ticket, refresh)
        };
        self.recheck_ticket(&ticket).await?;
        let response = self.api.legacy_refresh(refresh).await;
        let response = self
            .transition_refresh_response(&ticket, allowed_transition, response)
            .await?;
        let _state = self.state.lock().await;
        let mut auth = self.fenced(&ticket)?;
        let expected = auth
            .broker
            .as_ref()
            .and_then(|meta| meta.confirmed_device_id.as_deref());
        Self::valid_legacy_device(&response.device, expected)?;
        if response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.refresh_token.is_empty()
            || response.access_expires_in == 0
            || response.refresh_expires_in == 0
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let access_token = response.access_token;
        let refresh_token = response.refresh_token;
        if let Some(operation_id) = allowed_transition {
            let position = auth
                .broker
                .as_ref()
                .and_then(|meta| {
                    meta.transition_authorities
                        .iter()
                        .position(|authority| authority.reconcile_operation_id == operation_id)
                })
                .ok_or(BrokerError::RecoveryRequired)?;
            {
                let authority = &auth
                    .broker
                    .as_ref()
                    .ok_or(BrokerError::RecoveryRequired)?
                    .transition_authorities[position];
                if authority.dispatch_state != TransitionDispatchStateV1::InvalidAccessRejected
                    || authority.source_identity.is_some()
                    || authority.legacy_refresh_completed
                {
                    return Err(BrokerError::RecoveryRequired);
                }
                Self::match_current_transition_scope(&auth, authority)?;
            }
            auth.access_token = Some(access_token.clone());
            auth.refresh_token = Some(refresh_token.clone());
            let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
            meta.confirmed_device_id = Some(response.device.id);
            meta.pending_request = None;
            let authority = &mut meta.transition_authorities[position];
            authority.cleanup_access_proof = access_token;
            authority.resume_refresh_proof = refresh_token;
            authority.legacy_refresh_completed = true;
            authority.dispatch_state = TransitionDispatchStateV1::DispatchIntent;
            self.save_transition_write(&auth)?;
        } else {
            auth.access_token = Some(access_token);
            auth.refresh_token = Some(refresh_token);
            let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
            meta.confirmed_device_id = Some(response.device.id);
            meta.pending_request = None;
            self.store.save(&auth)?;
        }
        Ok(())
    }

    // Older candidates could rotate the source pair before losing the response.
    // Reuse the exact persisted ticket through the panel's recovery endpoint.
    async fn recover_bound_transition_refresh_locked(
        &self,
        authority: TransitionAuthorityV1,
    ) -> Result<TransitionAuthorityV1, BrokerError> {
        use nelomai_client_api::{RecoverableRefreshRequest, RefreshModeV1};

        let (ticket, request) = {
            let _state = self.state.lock().await;
            let auth = self.load()?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            Self::match_current_transition_scope(&auth, &authority)?;
            Self::ensure_transition_issuance_allowed(
                &auth,
                Some(&authority.reconcile_operation_id),
            )?;
            if meta.pending_request.is_none() {
                Self::match_current_transition_source(&auth, &authority)?;
                return Ok(authority);
            }
            let ticket = Self::pending_legacy_refresh(meta).ok_or(BrokerError::RecoveryRequired)?;
            if !Self::owns_ticket(&auth, ticket)
                || meta.pending_recovery.is_some()
                || meta.pending_logout.is_some()
                || auth.access_token.as_deref() != Some(authority.cleanup_access_proof.as_str())
                || auth.refresh_token.as_deref() != Some(authority.resume_refresh_proof.as_str())
            {
                return Err(BrokerError::Cancelled);
            }
            let request = RecoverableRefreshRequest {
                contract_version: 1,
                operation_id: ticket.operation_id.clone(),
                device_id: authority.source_device_id.clone(),
                source_identity: authority
                    .source_identity
                    .clone()
                    .ok_or(BrokerError::RecoveryRequired)?,
                mode: RefreshModeV1::RecoverLegacyPending,
                refresh_token: authority.resume_refresh_proof.clone(),
                install_secret: auth.install_secret,
            };
            (ticket.clone(), request)
        };
        self.recheck_ticket(&ticket).await?;
        let response = self
            .api
            .recover_legacy_refresh_for_reconcile(&request, &authority.reconcile_operation_id)
            .await;
        let response = self
            .transition_refresh_response(&ticket, Some(&authority.reconcile_operation_id), response)
            .await?;
        let _state = self.state.lock().await;
        let mut auth = self.fenced(&ticket)?;
        Self::match_current_transition_scope(&auth, &authority)?;
        if response.device.confirmed_identity()? != request.source_identity
            || response.device.id != request.device_id
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.refresh_token.is_empty()
            || response.refresh_expires_in == 0
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        let stored = meta
            .transition_authorities
            .iter_mut()
            .find(|entry| entry.reconcile_operation_id == authority.reconcile_operation_id)
            .ok_or(BrokerError::RecoveryRequired)?;
        if stored != &authority {
            return Err(BrokerError::Cancelled);
        }
        auth.access_token = Some(response.access_token.clone());
        auth.refresh_token = Some(response.refresh_token.clone());
        meta.pending_request = None;
        stored.cleanup_access_proof = response.access_token;
        stored.resume_refresh_proof = response.refresh_token;
        let authority = stored.clone();
        self.save_transition_write(&auth)?;
        Ok(authority)
    }

    async fn transition_refresh_response(
        &self,
        ticket: &BrokerRequestV1,
        transition: Option<&str>,
        response: Result<TokenResponse, ClientApiError>,
    ) -> Result<TokenResponse, BrokerError> {
        let credential_rejected = matches!(
            &response,
            Err(ClientApiError::Api { status, code, .. }) if status.as_u16() == 401
                && matches!(code.as_str(), "invalid_refresh_token" | "refresh_token_reused")
        );
        let Some(operation_id) = transition.filter(|_| credential_rejected) else {
            return Ok(response?);
        };
        let _state = self.state.lock().await;
        let mut auth = self.fenced(ticket)?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        let authority = meta
            .transition_authorities
            .iter_mut()
            .find(|entry| entry.reconcile_operation_id == operation_id)
            .filter(|entry| {
                entry.dispatch_state == TransitionDispatchStateV1::InvalidAccessRejected
            })
            .ok_or(BrokerError::RecoveryRequired)?;
        // Keep the exact source authority for the normal, scoped logout path.
        authority.dispatch_state = TransitionDispatchStateV1::RefreshRejected;
        meta.pending_request = None;
        self.save_transition_write(&auth)?;
        Err(BrokerError::RefreshRejected)
    }

    pub async fn reconcile_transition(
        &self,
        frozen: FrozenReconcileRequest,
    ) -> Result<RuntimeSwitchReconcileResponse, BrokerError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let _issuance = self.issuance.lock().await;
            self.reconcile_transition_locked(frozen).await
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }

    async fn reconcile_transition_locked(
        &self,
        frozen: FrozenReconcileRequest,
    ) -> Result<RuntimeSwitchReconcileResponse, BrokerError> {
        {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            if let Some(authority) = meta
                .transition_authorities
                .iter()
                .find(|authority| authority.reconcile_operation_id == frozen.request.operation_id)
            {
                Self::match_transition_authority(authority, &frozen)?;
                if let Some(receipt) = authority
                    .reconcile_receipt
                    .as_ref()
                    .filter(|receipt| receipt.state == "clean")
                {
                    return Self::api_receipt(receipt);
                }
            } else {
                Self::capture_transition_authority(&mut auth, &frozen)?;
                self.save_transition_write(&auth)?;
            }
        }

        for _ in 0..3 {
            let (authority, may_refresh, recheck_current) = {
                let _state = self.state.lock().await;
                let mut auth = self.load()?;
                let position = auth
                    .broker
                    .as_ref()
                    .and_then(|meta| {
                        meta.transition_authorities.iter().position(|authority| {
                            authority.reconcile_operation_id == frozen.request.operation_id
                        })
                    })
                    .ok_or(BrokerError::RecoveryRequired)?;
                let state = {
                    let authority = &auth
                        .broker
                        .as_ref()
                        .ok_or(BrokerError::RecoveryRequired)?
                        .transition_authorities[position];
                    Self::match_transition_authority(authority, &frozen)?;
                    authority.dispatch_state
                };
                if state == TransitionDispatchStateV1::RefreshRejected {
                    return Err(BrokerError::RefreshRejected);
                }
                if state == TransitionDispatchStateV1::InvalidAccessRejected {
                    let authority = &auth
                        .broker
                        .as_ref()
                        .ok_or(BrokerError::RecoveryRequired)?
                        .transition_authorities[position];
                    if authority.source_identity.is_some() {
                        let authority = authority.clone();
                        drop(_state);
                        let authority = self
                            .recover_bound_transition_refresh_locked(authority)
                            .await?;
                        (authority, false, true)
                    } else {
                        if authority.legacy_refresh_completed {
                            return Err(BrokerError::RecoveryRequired);
                        }
                        Self::match_current_transition_scope(&auth, authority)?;
                        if auth
                            .broker
                            .as_ref()
                            .is_some_and(|meta| meta.pending_request.is_some())
                        {
                            // Unenrolled devices have no source identity for recovery.
                            return Err(BrokerError::RecoveryRequired);
                        }
                        drop(_state);
                        self.legacy_refresh_locked(Some(&frozen.request.operation_id))
                            .await?;
                        let _state = self.state.lock().await;
                        let auth = self.load()?;
                        let position = auth
                            .broker
                            .as_ref()
                            .and_then(|meta| {
                                meta.transition_authorities.iter().position(|authority| {
                                    authority.reconcile_operation_id == frozen.request.operation_id
                                })
                            })
                            .ok_or(BrokerError::RecoveryRequired)?;
                        {
                            let entry = &auth
                                .broker
                                .as_ref()
                                .ok_or(BrokerError::RecoveryRequired)?
                                .transition_authorities[position];
                            Self::match_transition_authority(entry, &frozen)?;
                            Self::match_current_transition_scope(&auth, entry)?;
                        }
                        let entry = &auth
                            .broker
                            .as_ref()
                            .ok_or(BrokerError::RecoveryRequired)?
                            .transition_authorities[position];
                        if !entry.legacy_refresh_completed
                            || entry.dispatch_state != TransitionDispatchStateV1::DispatchIntent
                        {
                            return Err(BrokerError::RecoveryRequired);
                        }
                        let authority = entry.clone();
                        (authority, false, true)
                    }
                } else {
                    let recheck_current = state == TransitionDispatchStateV1::Captured;
                    if recheck_current {
                        let authority = &auth
                            .broker
                            .as_ref()
                            .ok_or(BrokerError::RecoveryRequired)?
                            .transition_authorities[position];
                        Self::match_current_transition_source(&auth, authority)?;
                    }
                    let authority = &mut auth
                        .broker
                        .as_mut()
                        .ok_or(BrokerError::RecoveryRequired)?
                        .transition_authorities[position];
                    let may_refresh = (recheck_current
                        || state == TransitionDispatchStateV1::ResponseKnown)
                        && (authority.source_identity.is_some()
                            || !authority.legacy_refresh_completed);
                    if authority
                        .reconcile_receipt
                        .as_ref()
                        .is_some_and(|receipt| receipt.state != "retry")
                    {
                        return Err(BrokerError::RecoveryRequired);
                    }
                    authority.reconcile_receipt = None;
                    authority.dispatch_state = TransitionDispatchStateV1::DispatchIntent;
                    let authority = authority.clone();
                    self.save_transition_write(&auth)?;
                    (authority, may_refresh, recheck_current)
                }
            };
            if recheck_current {
                let _state = self.state.lock().await;
                let auth = self.load()?;
                Self::match_current_transition_source(&auth, &authority)?;
            }
            let use_refresh_proof = authority.source_identity.is_some()
                && authority.dispatch_state == TransitionDispatchStateV1::InvalidAccessRejected;
            let result = if use_refresh_proof {
                self.api
                    .recover_runtime_switch(&authority.resume_refresh_proof, &frozen.request)
                    .await
            } else if let Some(identity) = &authority.source_identity {
                let snapshot = AccessSnapshot::new(
                    authority.cleanup_access_proof.clone(),
                    identity.clone(),
                    authority.source_auth_epoch,
                    authority.source_family.clone(),
                )?;
                self.api
                    .clone()
                    .with_captured_source(&snapshot)?
                    .reconcile_runtime_switch(snapshot.access_token(), &frozen.request)
                    .await
            } else {
                self.api
                    .reconcile_runtime_switch(&authority.cleanup_access_proof, &frozen.request)
                    .await
            };
            let result = if !may_refresh
                && !use_refresh_proof
                && matches!(&result,
                Err(ClientApiError::Api { status, code, .. })
                    if status.as_u16() == 401 && code == "invalid_access_token")
            {
                {
                    let _state = self.state.lock().await;
                    Self::match_current_transition_source(&self.load()?, &authority)?;
                }
                // A lost reply is not proof of rejection. Preserve operation and
                // credentials; the panel validates the current refresh without
                // rotating it and replays (or accepts) the exact same request.
                let recovered = self
                    .api
                    .recover_runtime_switch(&authority.resume_refresh_proof, &frozen.request)
                    .await;
                let _state = self.state.lock().await;
                Self::match_current_transition_source(&self.load()?, &authority)?;
                recovered
            } else {
                result
            };
            match result {
                Ok(receipt) => {
                    let _state = self.state.lock().await;
                    let mut auth = self.load()?;
                    let authority = auth
                        .broker
                        .as_mut()
                        .and_then(|meta| {
                            meta.transition_authorities.iter_mut().find(|authority| {
                                authority.reconcile_operation_id == frozen.request.operation_id
                            })
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    Self::match_transition_authority(authority, &frozen)?;
                    authority.dispatch_state = TransitionDispatchStateV1::ResponseKnown;
                    authority.reconcile_receipt = Some(Self::stored_receipt(&receipt));
                    self.save_transition_write(&auth)?;
                    return Ok(receipt);
                }
                Err(ClientApiError::Api { status, code, .. })
                    if may_refresh && status.as_u16() == 401 && code == "invalid_access_token" =>
                {
                    let _state = self.state.lock().await;
                    let mut auth = self.load()?;
                    let entry = auth
                        .broker
                        .as_mut()
                        .and_then(|meta| {
                            meta.transition_authorities.iter_mut().find(|entry| {
                                entry.reconcile_operation_id == frozen.request.operation_id
                            })
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    entry.dispatch_state = TransitionDispatchStateV1::InvalidAccessRejected;
                    self.save_transition_write(&auth)?;
                }
                Err(ClientApiError::Api { status, code, .. })
                    if use_refresh_proof
                        && status.as_u16() == 401
                        && matches!(
                            code.as_str(),
                            "invalid_refresh_token" | "refresh_token_reused"
                        ) =>
                {
                    let _state = self.state.lock().await;
                    let mut auth = self.load()?;
                    Self::match_current_transition_source(&auth, &authority)?;
                    let entry = auth
                        .broker
                        .as_mut()
                        .and_then(|meta| {
                            meta.transition_authorities.iter_mut().find(|entry| {
                                entry.reconcile_operation_id == frozen.request.operation_id
                            })
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    if *entry != authority {
                        return Err(BrokerError::Cancelled);
                    }
                    // This is a definitive rejection of the current proof,
                    // following a known access rejection. An uncertain
                    // dispatch still follows the separate unknown path below.
                    entry.dispatch_state = TransitionDispatchStateV1::RefreshRejected;
                    self.save_transition_write(&auth)?;
                    return Err(BrokerError::RefreshRejected);
                }
                Err(ClientApiError::Api { status, code, .. })
                    if status.as_u16() == 401 && code == "invalid_access_token" =>
                {
                    let _state = self.state.lock().await;
                    let mut auth = self.load()?;
                    let entry = auth
                        .broker
                        .as_mut()
                        .and_then(|meta| {
                            meta.transition_authorities.iter_mut().find(|entry| {
                                entry.reconcile_operation_id == frozen.request.operation_id
                            })
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    // An uncertain dispatch stays uncertain even after its
                    // old proof expires. A later 401 cannot prove no commit.
                    entry.dispatch_state = TransitionDispatchStateV1::OutcomeUnknown;
                    self.save_transition_write(&auth)?;
                    return Err(BrokerError::RecoveryRequired);
                }
                Err(error) => {
                    let _state = self.state.lock().await;
                    let mut auth = self.load()?;
                    let entry = auth
                        .broker
                        .as_mut()
                        .and_then(|meta| {
                            meta.transition_authorities.iter_mut().find(|entry| {
                                entry.reconcile_operation_id == frozen.request.operation_id
                            })
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    entry.dispatch_state = TransitionDispatchStateV1::OutcomeUnknown;
                    self.save_transition_write(&auth)?;
                    return Err(error.into());
                }
            }
        }
        Err(BrokerError::RecoveryRequired)
    }

    /// Prepare a new reconcile after a completed apply without dispatching it.
    /// The protected authority is durable before the coordinator changes its
    /// active operation. A crash between those saves reuses the captured request.
    pub(crate) async fn prepare_completed_apply_reconcile(
        &self,
        predecessor: FrozenReconcileRequest,
        resume_operation_id: &str,
        target: RuntimeTarget,
        legacy_supersede: Option<(&str, &RuntimeTarget)>,
    ) -> Result<FrozenReconcileRequest, BrokerError> {
        let _issuance = self.issuance.lock().await;
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let current = Self::transition_source_from_auth(&auth)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        let authority = meta
            .transition_authorities
            .iter()
            .find(|entry| entry.reconcile_operation_id == predecessor.request.operation_id)
            .ok_or(BrokerError::RecoveryRequired)?;
        Self::match_transition_authority(authority, &predecessor)?;
        let evidence = authority
            .resume_evidence
            .as_ref()
            .ok_or(BrokerError::RecoveryRequired)?;
        let done = meta
            .completed_resume
            .as_ref()
            .ok_or(BrokerError::RecoveryRequired)?;
        if evidence.operation_id != resume_operation_id
            || evidence.decision != "apply"
            || authority.resume_ticket.as_ref() != Some(&done.request)
            || done.identity != evidence.identity
            || current.identity.as_ref() != Some(&evidence.identity)
            || current.auth_epoch != authority.source_auth_epoch
            || current.family != authority.source_family
            || current.device_id != authority.source_device_id
            || auth.access_token.as_ref() != Some(&evidence.access_token)
            || authority.superseded_by.is_some()
            || meta.pending_request.is_some()
            || meta.pending_recovery.is_some()
            || meta.pending_logout.is_some()
            || auth.pending_resume.is_some()
            || auth.completed_runtime_logout.is_some()
        {
            return Err(BrokerError::RecoveryRequired);
        }
        if let Some((operation_id, _)) = legacy_supersede {
            if operation_id == resume_operation_id
                || meta
                    .transition_authorities
                    .iter()
                    .any(|entry| entry.reconcile_operation_id == operation_id)
            {
                return Err(BrokerError::RecoveryRequired);
            }
        }
        if let Some(ticket) = &auth.pending_runtime_supersede {
            let (operation_id, old_target) =
                legacy_supersede.ok_or(BrokerError::RecoveryRequired)?;
            // The broken candidate captured this ticket AFTER apply. Exact
            // current-generation proof means it cannot have succeeded: the
            // panel requires a blocked clean/cleaning predecessor at its OLD
            // source generation. A pre-apply/unknown-success ticket, or any
            // recorded response, must never be discarded by this migration.
            if ticket.operation_id != operation_id
                || ticket.superseded_reconcile_operation_id != predecessor.request.operation_id
                || ticket.target_identity != old_target.identity(None)?
                || ticket.expected_session_generation != current.expected_session_generation
                || ticket.source.auth_epoch != current.auth_epoch
                || ticket.source.family != current.family
                || ticket.source.identity != current.identity
                || ticket.source.device_id != current.device_id
                || ticket.source.scope_fingerprint != current.scope_fingerprint
                || auth.refresh_token.as_ref() != Some(&ticket.refresh_proof)
                || ticket.response_state.is_some()
                || ticket.response_reconcile_operation_id.is_some()
                || ticket.retry_after_seconds.is_some()
                || ticket.expected_session_generation <= authority.expected_session_generation
            {
                return Err(BrokerError::RecoveryRequired);
            }
        }
        let mut request = predecessor.request.clone();
        request.source_identity = current.identity.clone();
        request.expected_session_generation = current.expected_session_generation;
        // Only one unresolved authority may own this current scope. Reuse a
        // pre-network capture if the journal save was interrupted, including
        // its original target when yet another update was installed meanwhile.
        let mut captured = meta.transition_authorities.iter().filter(|entry| {
            entry.source_auth_epoch == current.auth_epoch
                && entry.source_family == current.family
                && entry.source_identity == current.identity
                && entry.source_device_id == current.device_id
                && entry.resume_evidence.is_none()
                && entry.superseded_by.is_none()
        });
        let existing = captured.next().cloned();
        if captured.next().is_some() {
            return Err(BrokerError::RecoveryRequired);
        }
        // Remove only the ticket proven impossible above, in the same atomic
        // protected save as the new capture. No intermediate state is stored.
        auth.pending_runtime_supersede = None;
        let frozen = if let Some(entry) = existing {
            if entry.dispatch_state != TransitionDispatchStateV1::Captured
                || entry.reconcile_receipt.is_some()
                || entry.resume_ticket.is_some()
            {
                return Err(BrokerError::RecoveryRequired);
            }
            request.operation_id = entry.reconcile_operation_id.clone();
            request.target_identity = RuntimeTarget::from_identity(&entry.target_identity);
            let frozen = FrozenReconcileRequest::new(request, &current)?;
            Self::match_transition_authority(&entry, &frozen)?;
            frozen
        } else {
            request.operation_id = Uuid::new_v4().to_string();
            request.target_identity = target;
            let frozen = FrozenReconcileRequest::new(request, &current)?;
            Self::capture_transition_authority(&mut auth, &frozen)?;
            frozen
        };
        self.save_transition_write(&auth)?;
        Ok(frozen)
    }

    fn capture_transition_authority(
        auth: &mut AuthStoreV1,
        frozen: &FrozenReconcileRequest,
    ) -> Result<(), BrokerError> {
        Self::active(auth)?;
        Self::ensure_transition_issuance_allowed(auth, Some(&frozen.request.operation_id))?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if meta.pending_request.is_some()
            || meta.pending_recovery.is_some()
            || meta.pending_logout.is_some()
            || auth.pending_runtime_supersede.is_some()
            || meta.transition_authorities.len() >= MAX_TRANSITION_AUTHORITIES
        {
            return Err(BrokerError::RecoveryRequired);
        }
        let source = Self::transition_source_from_auth(auth)?;
        if frozen.request.source_identity != source.identity
            || frozen.request.expected_session_generation != source.expected_session_generation
            || frozen.source_device_id != source.device_id
            || frozen.source_scope_fingerprint != source.scope_fingerprint
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let authority = TransitionAuthorityV1 {
            schema_version: 1,
            reconcile_operation_id: frozen.request.operation_id.clone(),
            request_fingerprint: frozen.request_fingerprint.clone(),
            source_auth_epoch: auth.auth_epoch,
            source_family: meta.family.clone(),
            source_identity: auth.confirmed_identity.clone(),
            source_device_id: source.device_id,
            source_scope_fingerprint: source.scope_fingerprint,
            expected_session_generation: auth.session_generation,
            target_identity: frozen.request.target_identity.identity(None)?,
            cleanup_contract_version: frozen.request.cleanup_contract_version,
            cleanup_access_proof: auth
                .access_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?,
            resume_refresh_proof: auth
                .refresh_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?,
            legacy_refresh_completed: false,
            superseded_by: None,
            dispatch_state: TransitionDispatchStateV1::Captured,
            reconcile_receipt: None,
            resume_ticket: None,
            resume_evidence: None,
        };
        auth.broker
            .as_mut()
            .ok_or(BrokerError::RecoveryRequired)?
            .transition_authorities
            .push(authority);
        Ok(())
    }

    pub async fn supersede_transition(
        &self,
        operation_id: &str,
        predecessor: FrozenReconcileRequest,
        target: RuntimeTarget,
    ) -> Result<RuntimeSupersedeResponse, BrokerError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let _issuance = self.issuance.lock().await;
            self.supersede_transition_locked(operation_id, predecessor, target)
                .await
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }

    async fn supersede_transition_locked(
        &self,
        operation_id: &str,
        predecessor: FrozenReconcileRequest,
        target: RuntimeTarget,
    ) -> Result<RuntimeSupersedeResponse, BrokerError> {
        let canonical =
            Uuid::parse_str(operation_id).is_ok_and(|parsed| parsed.to_string() == operation_id);
        target.identity(None)?;
        if !canonical {
            return Err(BrokerError::RecoveryRequired);
        }
        let ticket = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            Self::active(&auth)?;
            let current = Self::transition_source_from_auth(&auth)?;
            if current.identity.is_none() {
                return Err(BrokerError::RecoveryRequired);
            }
            let authority = auth
                .broker
                .as_ref()
                .and_then(|meta| {
                    meta.transition_authorities.iter().find(|authority| {
                        authority.reconcile_operation_id == predecessor.request.operation_id
                    })
                })
                .ok_or(BrokerError::RecoveryRequired)?;
            Self::match_transition_authority(authority, &predecessor)?;
            if authority
                .reconcile_receipt
                .as_ref()
                .is_none_or(|receipt| receipt.state != "clean")
                || (authority.source_identity.as_ref() != current.identity.as_ref()
                    && authority
                        .resume_evidence
                        .as_ref()
                        .map(|evidence| &evidence.identity)
                        != current.identity.as_ref())
            {
                return Err(BrokerError::RecoveryRequired);
            }
            let source = RuntimeLogoutSourceV1 {
                auth_epoch: current.auth_epoch,
                family: current.family,
                identity: current.identity,
                device_id: current.device_id,
                scope_fingerprint: current.scope_fingerprint,
            };
            let expected = PendingRuntimeSupersedeV1 {
                operation_id: operation_id.into(),
                superseded_reconcile_operation_id: predecessor.request.operation_id.clone(),
                expected_session_generation: source
                    .identity
                    .as_ref()
                    .and_then(|identity| identity.session_generation),
                target_identity: target.identity(None)?,
                source,
                refresh_proof: auth
                    .refresh_token
                    .clone()
                    .ok_or(BrokerError::RecoveryRequired)?,
                response_state: None,
                response_reconcile_operation_id: None,
                retry_after_seconds: None,
            };
            match auth.pending_runtime_supersede.clone() {
                Some(saved) => {
                    let mut request_only = saved.clone();
                    request_only.response_state = None;
                    request_only.response_reconcile_operation_id = None;
                    request_only.retry_after_seconds = None;
                    if request_only != expected {
                        return Err(BrokerError::RecoveryRequired);
                    }
                    if let (Some(state), Some(reconcile_operation_id)) = (
                        saved.response_state.as_deref(),
                        saved.response_reconcile_operation_id.as_ref(),
                    ) {
                        if state == "clean" {
                            return Ok(RuntimeSupersedeResponse {
                                state: RuntimeSwitchState::Clean,
                                reconcile_operation_id: reconcile_operation_id.clone(),
                                retry_after_seconds: saved.retry_after_seconds,
                            });
                        }
                        if state != "retry" {
                            return Err(BrokerError::RecoveryRequired);
                        }
                        auth.pending_runtime_supersede = Some(request_only.clone());
                        self.save_transition_write(&auth)?;
                        request_only
                    } else {
                        saved
                    }
                }
                None => {
                    auth.pending_runtime_supersede = Some(expected.clone());
                    self.save_transition_write(&auth)?;
                    expected
                }
            }
        };
        let request = RuntimeSupersedeRequest {
            refresh_token: ticket.refresh_proof.clone(),
            operation_id: ticket.operation_id.clone(),
            superseded_reconcile_operation_id: ticket.superseded_reconcile_operation_id.clone(),
            expected_session_generation: ticket.expected_session_generation,
            target_identity: target.clone(),
        };
        let response = self.api.supersede_runtime(&request).await?;
        if (response.state == RuntimeSwitchState::Retry
            && response.reconcile_operation_id != ticket.superseded_reconcile_operation_id)
            || (response.state == RuntimeSwitchState::Clean
                && response.reconcile_operation_id == ticket.superseded_reconcile_operation_id)
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        if auth.pending_runtime_supersede.as_ref() != Some(&ticket) {
            return Err(BrokerError::Cancelled);
        }
        let current = Self::transition_source_from_auth(&auth)?;
        if current.auth_epoch != ticket.source.auth_epoch
            || current.family != ticket.source.family
            || current.identity != ticket.source.identity
            || current.device_id != ticket.source.device_id
            || current.scope_fingerprint != ticket.source.scope_fingerprint
        {
            return Err(BrokerError::Cancelled);
        }
        if response.state == RuntimeSwitchState::Clean {
            let mut request = predecessor.request.clone();
            request.operation_id = response.reconcile_operation_id.clone();
            request.source_identity = current.identity.clone();
            request.expected_session_generation = current.expected_session_generation;
            request.target_identity = target.clone();
            let successor = FrozenReconcileRequest::new(request, &current)?;
            let source_identity = current.identity.clone();
            let cleanup_access_proof = auth
                .access_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?;
            let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
            if meta.transition_authorities.len() >= MAX_TRANSITION_AUTHORITIES {
                return Err(BrokerError::RecoveryRequired);
            }
            let predecessor_authority = meta
                .transition_authorities
                .iter_mut()
                .find(|authority| {
                    authority.reconcile_operation_id == ticket.superseded_reconcile_operation_id
                })
                .ok_or(BrokerError::RecoveryRequired)?;
            predecessor_authority.superseded_by = Some(response.reconcile_operation_id.clone());
            meta.transition_authorities.push(TransitionAuthorityV1 {
                schema_version: 1,
                reconcile_operation_id: response.reconcile_operation_id.clone(),
                request_fingerprint: successor.request_fingerprint,
                source_auth_epoch: current.auth_epoch,
                source_family: current.family.clone(),
                source_identity,
                source_device_id: current.device_id,
                source_scope_fingerprint: current.scope_fingerprint,
                expected_session_generation: current.expected_session_generation,
                target_identity: target.identity(None)?,
                cleanup_contract_version: predecessor.request.cleanup_contract_version,
                cleanup_access_proof,
                resume_refresh_proof: ticket.refresh_proof.clone(),
                legacy_refresh_completed: false,
                superseded_by: None,
                dispatch_state: TransitionDispatchStateV1::ResponseKnown,
                reconcile_receipt: Some(TransitionReconcileReceiptV1 {
                    state: "clean".into(),
                    operation_id: response.reconcile_operation_id.clone(),
                    retired_lease_ids: Vec::new(),
                    retired_session_ids: Vec::new(),
                    retired_operation_ids: Vec::new(),
                    retry_after_seconds: None,
                }),
                resume_ticket: None,
                resume_evidence: None,
            });
        }
        let saved = auth
            .pending_runtime_supersede
            .as_mut()
            .ok_or(BrokerError::RecoveryRequired)?;
        saved.response_state = Some(
            match response.state {
                RuntimeSwitchState::Clean => "clean",
                RuntimeSwitchState::Retry => "retry",
            }
            .into(),
        );
        saved.response_reconcile_operation_id = Some(response.reconcile_operation_id.clone());
        saved.retry_after_seconds = response.retry_after_seconds;
        self.save_transition_write(&auth)?;
        Ok(response)
    }

    pub async fn finish_supersede(
        &self,
        operation_id: &str,
        reconcile_operation_id: &str,
    ) -> Result<(), BrokerError> {
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let Some(ticket) = auth.pending_runtime_supersede.as_ref() else {
            return Ok(());
        };
        if ticket.operation_id != operation_id
            || ticket.response_state.as_deref() != Some("clean")
            || ticket.response_reconcile_operation_id.as_deref() != Some(reconcile_operation_id)
        {
            return Err(BrokerError::RecoveryRequired);
        }
        auth.pending_runtime_supersede = None;
        self.save_transition_write(&auth)
    }

    /// Called under coordinator execution ownership with its durable journal's
    /// roots. Replacing that journal releases historical replay dependencies;
    /// a crash before this atomic save merely leaves extra retained authority.
    pub(crate) async fn retire_completed_transitions(
        &self,
        journal_operation: &str,
        active_reconcile_operation: Option<&str>,
    ) -> Result<(), BrokerError> {
        // Maintenance must not delay local stop behind in-flight auth. Its
        // next recovery pass can retry after that issuance has finished.
        let Ok(_issuance) = self.issuance.try_lock() else {
            return Ok(());
        };
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        // Logout cleanup may need the original family/scope even after resume.
        // Unknown issuance and supersede replay retain their entire dependency
        // graph until the existing durable acknowledgement consumes the ticket.
        if meta.pending_request.is_some()
            || meta.pending_recovery.is_some()
            || meta.pending_logout.is_some()
            || auth.pending_runtime_supersede.is_some()
            || auth.completed_runtime_logout.is_some()
        {
            return Ok(());
        }
        let authorities = &meta.transition_authorities;
        let terminal = meta.terminal_transition_operations();
        let completed_reconcile = meta
            .completed_resume
            .as_ref()
            .and_then(|done| done.request.resume.as_ref())
            .map(|resume| resume.reconcile_operation_id.as_str());
        let mut retained: std::collections::HashSet<&str> = authorities
            .iter()
            .filter(|entry| {
                let id = entry.reconcile_operation_id.as_str();
                !terminal.contains(id)
                    || id == journal_operation
                    || Some(id) == active_reconcile_operation
                    || Some(id) == completed_reconcile
            })
            .map(|entry| entry.reconcile_operation_id.as_str())
            .collect();
        // Every retained predecessor still needs all successors for protected
        // lineage validation and exact replay, including the current journal.
        for _ in 0..authorities.len() {
            for entry in authorities {
                if retained.contains(entry.reconcile_operation_id.as_str()) {
                    if let Some(successor) = entry.superseded_by.as_deref() {
                        retained.insert(successor);
                    }
                }
            }
        }
        let retired: Vec<String> = authorities
            .iter()
            .filter(|entry| !retained.contains(entry.reconcile_operation_id.as_str()))
            .map(|entry| entry.reconcile_operation_id.clone())
            .collect();
        if retired.is_empty() {
            return Ok(());
        }
        auth.broker
            .as_mut()
            .ok_or(BrokerError::RecoveryRequired)?
            .transition_authorities
            .retain(|entry| !retired.contains(&entry.reconcile_operation_id));
        self.save_transition_write(&auth)
    }

    /// Reconstruct only the active request's source from protected provenance.
    /// The public cleanup IDs/target must still reproduce the exact saved hash.
    pub(crate) async fn restore_transition_request(
        &self,
        mut request: RuntimeSwitchReconcileRequest,
        fingerprint: &str,
    ) -> Result<FrozenReconcileRequest, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        let authority = auth
            .broker
            .as_ref()
            .and_then(|meta| {
                meta.transition_authorities
                    .iter()
                    .find(|authority| authority.reconcile_operation_id == request.operation_id)
            })
            .ok_or(BrokerError::RecoveryRequired)?;
        request.source_identity = authority.source_identity.clone();
        request.expected_session_generation = authority.expected_session_generation;
        let frozen = FrozenReconcileRequest::from_persisted(
            request,
            authority.source_device_id.clone(),
            authority.source_scope_fingerprint.clone(),
            Some(fingerprint),
        )?;
        Self::match_transition_authority(authority, &frozen)?;
        Ok(frozen)
    }

    fn match_transition_authority(
        authority: &TransitionAuthorityV1,
        frozen: &FrozenReconcileRequest,
    ) -> Result<(), BrokerError> {
        if authority.request_fingerprint != frozen.request_fingerprint
            || authority.source_identity != frozen.request.source_identity
            || authority.source_device_id != frozen.source_device_id
            || authority.source_scope_fingerprint != frozen.source_scope_fingerprint
            || authority.expected_session_generation != frozen.request.expected_session_generation
            || authority.target_identity != frozen.request.target_identity.identity(None)?
            || authority.cleanup_contract_version != frozen.request.cleanup_contract_version
        {
            return Err(BrokerError::IdentityMismatch);
        }
        Ok(())
    }

    fn match_current_transition_source(
        auth: &AuthStoreV1,
        authority: &TransitionAuthorityV1,
    ) -> Result<(), BrokerError> {
        Self::match_current_transition_scope(auth, authority)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if meta.pending_request.is_some()
            || meta.pending_recovery.is_some()
            || meta.pending_logout.is_some()
            || auth.access_token.as_deref() != Some(authority.cleanup_access_proof.as_str())
            || auth.refresh_token.as_deref() != Some(authority.resume_refresh_proof.as_str())
        {
            return Err(BrokerError::Cancelled);
        }
        Ok(())
    }

    fn match_current_transition_scope(
        auth: &AuthStoreV1,
        authority: &TransitionAuthorityV1,
    ) -> Result<(), BrokerError> {
        Self::active(auth)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if auth.auth_epoch != authority.source_auth_epoch
            || meta.family != authority.source_family
            || auth.confirmed_identity != authority.source_identity
            || meta.confirmed_device_id.as_deref() != Some(authority.source_device_id.as_str())
            || auth.session_generation != authority.expected_session_generation
        {
            return Err(BrokerError::Cancelled);
        }
        Ok(())
    }

    fn ensure_transition_issuance_allowed(
        auth: &AuthStoreV1,
        allowed_transition: Option<&str>,
    ) -> Result<(), BrokerError> {
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if meta.transition_authorities.iter().any(|authority| {
            authority.resume_evidence.is_none()
                && authority.superseded_by.is_none()
                && auth.auth_epoch == authority.source_auth_epoch
                && meta.family == authority.source_family
                && auth.confirmed_identity == authority.source_identity
                && meta.confirmed_device_id.as_deref() == Some(authority.source_device_id.as_str())
                && auth.session_generation == authority.expected_session_generation
                && allowed_transition != Some(authority.reconcile_operation_id.as_str())
        }) {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(())
    }

    fn stored_receipt(receipt: &RuntimeSwitchReconcileResponse) -> TransitionReconcileReceiptV1 {
        TransitionReconcileReceiptV1 {
            state: match receipt.state {
                RuntimeSwitchState::Clean => "clean",
                RuntimeSwitchState::Retry => "retry",
            }
            .into(),
            operation_id: receipt.operation_id.clone(),
            retired_lease_ids: receipt.retired_lease_ids.clone(),
            retired_session_ids: receipt.retired_session_ids.clone(),
            retired_operation_ids: receipt.retired_operation_ids.clone(),
            retry_after_seconds: receipt.retry_after_seconds,
        }
    }

    fn api_receipt(
        receipt: &TransitionReconcileReceiptV1,
    ) -> Result<RuntimeSwitchReconcileResponse, BrokerError> {
        Ok(RuntimeSwitchReconcileResponse {
            state: match receipt.state.as_str() {
                "clean" => RuntimeSwitchState::Clean,
                "retry" => RuntimeSwitchState::Retry,
                _ => return Err(BrokerError::RecoveryRequired),
            },
            operation_id: receipt.operation_id.clone(),
            retired_lease_ids: receipt.retired_lease_ids.clone(),
            retired_session_ids: receipt.retired_session_ids.clone(),
            retired_operation_ids: receipt.retired_operation_ids.clone(),
            retry_after_seconds: receipt.retry_after_seconds,
        })
    }

    fn transition_resume_target(
        authority: &TransitionAuthorityV1,
        decision: &str,
    ) -> Result<nelomai_contracts::RuntimeIdentity, BrokerError> {
        match decision {
            "apply" => Ok(authority.target_identity.clone()),
            "cancel" => Ok(nelomai_contracts::RuntimeIdentity {
                session_generation: None,
                ..authority
                    .source_identity
                    .clone()
                    .ok_or(BrokerError::IdentityMismatch)?
            }),
            _ => Err(BrokerError::RecoveryRequired),
        }
    }
    fn active(auth: &AuthStoreV1) -> Result<(), BrokerError> {
        if auth.logout_state != LogoutState::Active {
            return Err(BrokerError::Cancelled);
        }
        if auth
            .broker
            .as_ref()
            .is_some_and(|m| m.authentication_outcome_unknown)
        {
            return Err(BrokerError::AuthenticationOutcomeUnknown);
        }
        Ok(())
    }
    fn snapshot(auth: &AuthStoreV1) -> Result<AccessSnapshot, BrokerError> {
        Self::active(auth)?;
        Ok(AccessSnapshot::new(
            auth.access_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?,
            auth.confirmed_identity
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?,
            auth.auth_epoch,
            auth.broker
                .as_ref()
                .ok_or(BrokerError::RecoveryRequired)?
                .family
                .clone(),
        )?)
    }
    fn begin(
        &self,
        auth: &mut AuthStoreV1,
        kind: BrokerRequestKind,
        operation_id: String,
        resume: Option<StoredResumeArgumentsV1>,
        prior_login_outcome_unknown: bool,
    ) -> Result<BrokerRequestV1, BrokerError> {
        self.begin_with_refresh(
            auth,
            kind,
            operation_id,
            resume,
            prior_login_outcome_unknown,
            false,
        )
    }

    fn begin_with_refresh(
        &self,
        auth: &mut AuthStoreV1,
        kind: BrokerRequestKind,
        operation_id: String,
        resume: Option<StoredResumeArgumentsV1>,
        prior_login_outcome_unknown: bool,
        recoverable: bool,
    ) -> Result<BrokerRequestV1, BrokerError> {
        Self::active(auth)?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        meta.next_attempt = meta
            .next_attempt
            .checked_add(1)
            .ok_or(BrokerError::RecoveryRequired)?;
        #[cfg(test)]
        let recoverable = recoverable
            && !self
                .test_android_refresh
                .load(std::sync::atomic::Ordering::Relaxed);
        let request = BrokerRequestV1 {
            refresh: if recoverable && !cfg!(target_os = "android") {
                Some(nelomai_client_storage::StoredRecoverableRefreshV1 {
                    contract_version: 1,
                    mode: "refresh".into(),
                })
            } else {
                None
            },
            kind,
            operation_id,
            attempt: meta.next_attempt,
            auth_epoch: auth.auth_epoch,
            source_identity: auth.confirmed_identity.clone(),
            source_device_id: meta.confirmed_device_id.clone(),
            prior_login_outcome_unknown,
            resume,
        };
        meta.pending_request = Some(request.clone());
        self.store.save(auth)?;
        if request.refresh.is_some() {
            self.record_refresh("auth.refresh.begin", &request, "refresh");
        }
        Ok(request)
    }
    fn fenced(&self, ticket: &BrokerRequestV1) -> Result<AuthStoreV1, BrokerError> {
        let auth = self.load()?;
        Self::active(&auth)?;
        if !Self::owns_ticket(&auth, ticket) {
            return Err(BrokerError::Cancelled);
        }
        Ok(auth)
    }

    async fn recheck_ticket(&self, ticket: &BrokerRequestV1) -> Result<(), BrokerError> {
        let _state = self.state.lock().await;
        self.fenced(ticket)?;
        Ok(())
    }

    fn owns_ticket(auth: &AuthStoreV1, ticket: &BrokerRequestV1) -> bool {
        auth.auth_epoch == ticket.auth_epoch
            && auth.logout_state == LogoutState::Active
            && auth.confirmed_identity == ticket.source_identity
            && auth.broker.as_ref().is_some_and(|m| {
                m.next_attempt == ticket.attempt
                    && m.confirmed_device_id == ticket.source_device_id
                    && m.pending_request.as_ref() == Some(ticket)
            })
    }

    pub async fn auth_state(&self) -> Result<BrokerAuthState, BrokerError> {
        Ok(self.observe().await?.state)
    }

    /// Use the same confirmed record for the file scope and request headers.
    /// Background reports must not trigger issuance or a runtime transition.
    pub(crate) async fn diagnostic_upload_context(
        &self,
    ) -> Result<Option<(String, AccessSnapshot, ClientApi)>, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        match Self::observed_state(&auth)? {
            BrokerAuthState::Active => {}
            BrokerAuthState::RecoveryRequired => return Err(BrokerError::RecoveryRequired),
            _ => return Ok(None),
        }
        let Some(device) = auth
            .broker
            .as_ref()
            .and_then(|b| b.confirmed_device_id.clone())
        else {
            return Ok(None);
        };
        let access = Self::snapshot(&auth)?;
        let client = self.api.clone().with_access_snapshot(&access)?;
        Ok(Some((device, access, client)))
    }

    pub async fn observe(&self) -> Result<BrokerObservation, BrokerError> {
        self.observe_stamped()
            .await
            .map(|(_, observation)| observation)
    }

    pub async fn observe_stamped(&self) -> Result<(ScopeStamp, BrokerObservation), BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        let state = Self::observed_state(&auth)?;
        let access = if state == BrokerAuthState::Active {
            Self::snapshot(&auth).ok()
        } else {
            None
        };
        // Pending refresh or native credential issuance does not change the
        // locally confirmed owner. This proof never authorizes a broker RPC.
        let confirmed_vpn_scope = access.is_some()
            || (state == BrokerAuthState::RecoveryRequired && Self::snapshot(&auth).is_ok());
        Ok((
            ScopeStamp::of(&auth)?,
            BrokerObservation {
                state: if state == BrokerAuthState::Active && access.is_none() {
                    BrokerAuthState::RecoveryRequired
                } else {
                    state
                },
                access,
                confirmed_vpn_scope,
                #[cfg(target_os = "android")]
                stable_resume_id: NativeProvisionPredecessor::for_stable_reentry(&auth)
                    .map(|predecessor| predecessor.resume_operation_id),
                #[cfg(target_os = "android")]
                confirmed_device_id: auth
                    .broker
                    .as_ref()
                    .and_then(|meta| meta.confirmed_device_id.clone()),
                logout_epoch: (auth.logout_state != LogoutState::Active).then_some(auth.auth_epoch),
            },
        ))
    }

    /// Access callers may overlap an in-flight refresh. Observe again after
    /// issuance completes before treating its pending ticket as lost. A failed
    /// or restarted refresh retains its ticket and still requires recovery.
    pub(crate) async fn observe_access_stamped(
        &self,
    ) -> Result<(ScopeStamp, BrokerObservation), BrokerError> {
        let cancelled = self.logout_started.notified();
        let observed = self.observe_stamped().await?;
        if observed.1.state != BrokerAuthState::RecoveryRequired {
            return Ok(observed);
        }
        let _issuance = tokio::select! {
            biased;
            _ = cancelled => return Err(BrokerError::Cancelled),
            guard = self.issuance.lock() => guard,
        };
        self.observe_stamped().await
    }

    /// Internal preflight only. Never serialize this stale bearer to the child.
    /// The owner must verify its peer's scope before asking for recovery.
    pub(crate) async fn pending_refresh_access(&self) -> Result<AccessSnapshot, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        Self::pending_refresh_snapshot(&auth)
    }

    /// Compare updater offer scopes while a recoverable refresh is pending.
    /// The snapshot is not used to issue requests or authorize installation.
    pub(crate) async fn observe_update_scope(&self) -> Result<AccessSnapshot, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        match Self::observed_state(&auth)? {
            BrokerAuthState::Active => Self::snapshot(&auth),
            BrokerAuthState::RecoveryRequired => Self::pending_refresh_snapshot(&auth),
            _ => Err(BrokerError::Cancelled),
        }
    }

    fn pending_refresh_snapshot(auth: &AuthStoreV1) -> Result<AccessSnapshot, BrokerError> {
        Self::active(auth)?;
        Self::ensure_transition_issuance_allowed(auth, None)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        let ticket = meta
            .pending_request
            .as_ref()
            .ok_or(BrokerError::RecoveryRequired)?;
        if cfg!(target_os = "android")
            || ticket.kind != BrokerRequestKind::Refresh
            || !Self::owns_ticket(auth, ticket)
            || meta.pending_recovery.is_some()
            || meta.pending_logout.is_some()
        {
            return Err(BrokerError::RecoveryRequired);
        }
        Self::snapshot(auth)
    }

    fn observed_state(auth: &AuthStoreV1) -> Result<BrokerAuthState, BrokerError> {
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if meta.authentication_outcome_unknown {
            return Ok(BrokerAuthState::AuthenticationOutcomeUnknown);
        }
        Ok(match auth.logout_state {
            LogoutState::Pending => BrokerAuthState::LogoutPending,
            LogoutState::LoggedOut => BrokerAuthState::LoggedOut,
            LogoutState::Active if auth.is_pristine() => BrokerAuthState::LoggedOut,
            // A persisted password attempt has an unknown outcome until commit,
            // including when its caller future was dropped in this process.
            LogoutState::Active
                if meta
                    .pending_request
                    .as_ref()
                    .is_some_and(|p| p.kind == BrokerRequestKind::Login) =>
            {
                BrokerAuthState::AuthenticationOutcomeUnknown
            }
            // The retained bearer belongs to the rejected source. The target
            // child must be able to observe its stamp for scoped logout.
            LogoutState::Active
                if meta.transition_authorities.iter().any(|authority| {
                    authority.dispatch_state == TransitionDispatchStateV1::RefreshRejected
                        && Self::match_current_transition_scope(auth, authority).is_ok()
                }) =>
            {
                BrokerAuthState::RecoveryRequired
            }
            LogoutState::Active
                if meta.pending_request.is_some()
                    || meta.pending_recovery.is_some()
                    || auth.confirmed_identity.is_none()
                    || auth.access_token.is_none() =>
            {
                BrokerAuthState::RecoveryRequired
            }
            LogoutState::Active => BrokerAuthState::Active,
        })
    }

    fn is_pristine_auth(auth: &AuthStoreV1, meta: &BrokerMetadataV1) -> bool {
        auth.auth_epoch == 0
            && auth.access_token.is_none()
            && auth.refresh_token.is_none()
            && auth.session_generation.is_none()
            && auth.confirmed_identity.is_none()
            && auth.pending_resume.is_none()
            && auth.completed_runtime_logout.is_none()
            && auth.pending_runtime_supersede.is_none()
            && meta.next_attempt == 0
            && meta.pending_request.is_none()
            && meta.completed_resume.is_none()
            && meta.pending_logout.is_none()
            && meta.pending_recovery.is_none()
            && meta.cancelled_login.is_none()
            && !meta.authentication_outcome_unknown
            && meta.pending_login_account.is_none()
            && meta.confirmed_device_id.is_none()
            && meta.pending_push_cleanup_epoch.is_none()
            && meta.transition_authorities.is_empty()
    }

    /// Only used before the common owner admits any child or broker requests.
    pub(crate) fn can_prepare_empty_runtime_at_startup(&self) -> Result<bool, BrokerError> {
        let auth = self.load()?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        if auth.access_token.is_some()
            || auth.refresh_token.is_some()
            || auth.pending_resume.is_some()
            || auth.completed_runtime_logout.is_some()
            || auth.pending_runtime_supersede.is_some()
            || meta.completed_resume.is_some()
            || meta.pending_logout.is_some()
            || meta.pending_recovery.is_some()
            || meta.cancelled_login.is_some()
        {
            return Ok(false);
        }
        Ok(match auth.logout_state {
            LogoutState::LoggedOut => {
                meta.pending_request.is_none()
                    && !meta.authentication_outcome_unknown
                    && meta.pending_login_account.is_none()
            }
            // A persisted password ticket has not bound a runtime. Keep it
            // intact so only the broker's same-account retry can resolve it.
            LogoutState::Active => {
                Self::is_pristine_auth(&auth, meta)
                    || (meta.authentication_outcome_unknown
                        && meta.pending_login_account.is_some()
                        && meta
                            .pending_request
                            .as_ref()
                            .is_some_and(|request| request.kind == BrokerRequestKind::Login))
            }
            LogoutState::Pending => false,
        })
    }

    /// Container-only password ingress. Install identity is read from protected
    /// ownership, never accepted from the caller's request. No password is stored.
    pub async fn login(
        &self,
        request: &LoginRequest,
        target: &RuntimeTarget,
    ) -> Result<AccessSnapshot, BrokerError> {
        let fence = self.capture_login_fence().await?;
        self.login_fenced(request, target, &fence).await
    }

    pub(crate) async fn capture_login_fence(&self) -> Result<LoginFence, BrokerError> {
        self.capture_stamped_login_fence(None).await
    }

    pub(crate) async fn capture_stamped_login_fence(
        &self,
        stamp: Option<&ScopeStamp>,
    ) -> Result<LoginFence, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        if let Some(stamp) = stamp {
            stamp.check(&auth)?;
        }
        Ok(LoginFence {
            epoch: auth.auth_epoch,
            family: auth
                .broker
                .as_ref()
                .ok_or(BrokerError::RecoveryRequired)?
                .family
                .clone(),
        })
    }

    pub(crate) async fn with_current_scope<T>(
        &self,
        scope: &ScopeStamp,
        finish: impl FnOnce() -> T,
    ) -> Result<T, BrokerError> {
        let _state = self.state.lock().await;
        scope.check(&self.load()?)?;
        Ok(finish())
    }

    pub(crate) async fn with_current_access<T>(
        &self,
        access: &AccessSnapshot,
        bind: impl FnOnce() -> Result<T, BrokerError>,
    ) -> Result<T, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        Self::active(&auth)?;
        if Self::snapshot(&auth)? != *access {
            return Err(BrokerError::Cancelled);
        }
        // No await between validating owner provenance and the synchronous
        // runtime write; logout cannot interleave a stale cache binding.
        bind()
    }

    /// Revalidate an already admitted scope, without issuing or binding a token.
    /// A completed same-scope refresh may replace the token during CheckScope.
    /// Token-bearing operations must keep using with_current_access instead.
    pub(crate) async fn with_current_access_scope<T>(
        &self,
        access: &AccessSnapshot,
        finish: impl FnOnce() -> Result<T, BrokerError>,
    ) -> Result<T, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        // snapshot also rejects logout, unknown auth outcomes and missing access.
        let current = Self::snapshot(&auth)?;
        if ScopeStamp::from_access(&current) != ScopeStamp::from_access(access) {
            return Err(BrokerError::Cancelled);
        }
        // No await after validation: logout/replacement cannot interleave finish.
        finish()
    }

    pub(crate) async fn login_fenced(
        &self,
        request: &LoginRequest,
        target: &RuntimeTarget,
        fence: &LoginFence,
    ) -> Result<AccessSnapshot, BrokerError> {
        self.login_fenced_with_ticket(request, target, fence, false, || Ok(()), |_| {})
            .await
    }

    pub(crate) async fn login_fenced_with_ticket(
        &self,
        request: &LoginRequest,
        target: &RuntimeTarget,
        fence: &LoginFence,
        require_logout_cleanup: bool,
        check_request: impl Fn() -> Result<(), BrokerError> + Send,
        on_ticket: impl FnOnce(&BrokerRequestV1) + Send,
    ) -> Result<AccessSnapshot, BrokerError> {
        target.identity(None)?;
        let _issuance = self.issuance.lock().await;
        let (ticket, request) = {
            let _state = self.state.lock().await;
            check_request()?;
            let mut auth = self.load()?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            if auth.auth_epoch != fence.epoch || meta.family != fence.family {
                return Err(BrokerError::Cancelled);
            }
            // A hosted runtime must finish durable logout cleanup before a
            // new password request can replace the auth scope. Check it under
            // issuance: a pending logout can gain its receipt while we wait.
            if meta.pending_logout.is_some()
                || ((require_logout_cleanup || self.completes_logout_locally())
                    && auth.completed_runtime_logout.is_some())
            {
                return Err(BrokerError::RecoveryRequired);
            }
            // Acquiring issuance above proves no previous in-process password
            // future still owns the operation. A dropped future is not busy.
            let controlled_unknown = (meta.authentication_outcome_unknown
                || meta
                    .pending_request
                    .as_ref()
                    .is_some_and(|p| p.kind == BrokerRequestKind::Login))
                && meta.pending_logout.is_none();
            if controlled_unknown
                && meta.pending_login_account.as_deref() != Some(request.login.as_str())
            {
                return Err(BrokerError::RecoveryRequired);
            }
            let fresh = auth.logout_state == LogoutState::Active
                && auth.access_token.is_none()
                && auth.refresh_token.is_none()
                && auth.confirmed_identity.is_none();
            if !(auth.logout_state == LogoutState::LoggedOut || controlled_unknown || fresh) {
                return Err(BrokerError::RecoveryRequired);
            }
            auth.auth_epoch = auth
                .auth_epoch
                .checked_add(1)
                .ok_or(BrokerError::RecoveryRequired)?;
            auth.logout_state = LogoutState::Active;
            let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
            meta.authentication_outcome_unknown = false;
            meta.cancelled_login = None;
            meta.pending_recovery = None;
            meta.pending_login_account = Some(request.login.clone());
            let ticket = self.begin(
                &mut auth,
                BrokerRequestKind::Login,
                Uuid::new_v4().to_string(),
                None,
                controlled_unknown,
            )?;
            on_ticket(&ticket);
            let mut request = request.clone();
            request.install_secret = auth.install_secret;
            (ticket, request)
        };
        let stop = self.stop.stop_local().await.and_then(|()| check_request());
        let local_not_issued = stop.is_err();
        let response = if let Err(error) = stop {
            Err(error)
        } else {
            match tokio::time::timeout(REQUEST_TIMEOUT, self.api.login_runtime(&request, target))
                .await
            {
                Ok(result) => result.map_err(BrokerError::Api),
                Err(_) => Err(BrokerError::Timeout),
            }
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.record_login_failure(&ticket, &error, local_not_issued);
                let _state = self.state.lock().await;
                let mut auth = self.load()?;
                if Self::owns_ticket(&auth, &ticket) {
                    let known_not_issued = local_not_issued
                        || matches!(&error, BrokerError::Api(error)
                            if nelomai_client_api::LoginRejection::from_error(error).is_some());
                    let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
                    if known_not_issued && !ticket.prior_login_outcome_unknown {
                        meta.pending_request = None;
                        meta.pending_login_account = None;
                        meta.authentication_outcome_unknown = false;
                        auth.logout_state = LogoutState::LoggedOut;
                    } else {
                        meta.authentication_outcome_unknown = true;
                    }
                    self.store.save(&auth)?;
                }
                return Err(error);
            }
        };
        let confirmed = response.device.confirmed_identity();
        let invalid_response = confirmed.as_ref().is_err()
            || confirmed
                .as_ref()
                .is_ok_and(|identity| RuntimeTarget::from_identity(identity) != *target)
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.refresh_token.is_empty()
            || response.device.id.is_empty()
            || response.access_expires_in == 0
            || (ticket.source_device_id.as_deref() == Some(response.device.id.as_str())
                && confirmed.as_ref().is_ok_and(|identity| {
                    identity.session_generation
                        <= ticket
                            .source_identity
                            .as_ref()
                            .and_then(|i| i.session_generation)
                }));
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let cancelled = auth.logout_state == LogoutState::Pending
            && auth.confirmed_identity == ticket.source_identity
            && auth
                .broker
                .as_ref()
                .is_some_and(|m| m.confirmed_device_id == ticket.source_device_id)
            && auth.auth_epoch
                == ticket
                    .auth_epoch
                    .checked_add(1)
                    .ok_or(BrokerError::RecoveryRequired)?
            && auth
                .broker
                .as_ref()
                .and_then(|m| m.cancelled_login.as_ref())
                == Some(&ticket);
        let owned = Self::owns_ticket(&auth, &ticket);
        if cancelled || (owned && invalid_response) {
            // A usable proof must survive even if the accompanying identity is
            // rejected. It authorizes only this returned family, not newer auth.
            if response.refresh_token.is_empty() || response.refresh_token.len() > 256 {
                if owned {
                    auth.broker
                        .as_mut()
                        .ok_or(BrokerError::RecoveryRequired)?
                        .authentication_outcome_unknown = true;
                    self.store.save(&auth)?;
                }
                return Err(BrokerError::IdentityMismatch);
            }
            if owned {
                auth.auth_epoch = auth
                    .auth_epoch
                    .checked_add(1)
                    .ok_or(BrokerError::RecoveryRequired)?;
                auth.logout_state = LogoutState::Pending;
            }
            let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
            meta.pending_logout = Some(PendingLogoutV1 {
                operation_id: Uuid::new_v4().to_string(),
                refresh_proof: response.refresh_token,
                source: None,
            });
            meta.cancelled_login = None;
            meta.pending_request = None;
            meta.authentication_outcome_unknown = false;
            self.store.save(&auth)?;
            drop(_state);
            self.logout_inner(None, None, None, false, || {}).await?;
            return Err(if cancelled {
                BrokerError::Cancelled
            } else {
                BrokerError::IdentityMismatch
            });
        }
        auth = self.fenced(&ticket)?;
        let confirmed = confirmed?;
        auth.access_token = Some(response.access_token);
        auth.refresh_token = Some(response.refresh_token);
        auth.session_generation = confirmed.session_generation;
        auth.confirmed_identity = Some(confirmed);
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        meta.family = Uuid::new_v4().to_string();
        meta.pending_request = None;
        meta.completed_resume = None;
        meta.pending_login_account = None;
        meta.confirmed_device_id = Some(response.device.id);
        // Only accepted login is proof that the prior delivery intent was
        // superseded; failed/unknown password attempts retain the cleanup marker.
        meta.pending_push_cleanup_epoch = None;
        self.store.save(&auth)?;
        Self::snapshot(&auth)
    }

    pub async fn access_token(
        &self,
        stale: Option<&AccessSnapshot>,
    ) -> Result<AccessSnapshot, BrokerError> {
        self.access_token_inner(None, stale, &mut false, || Ok(()))
            .await
    }

    pub async fn access_token_fenced(
        &self,
        stamp: &ScopeStamp,
        stale: Option<&AccessSnapshot>,
    ) -> Result<AccessSnapshot, BrokerError> {
        self.access_token_fenced_checked(stamp, stale, &mut false, || Ok(()))
            .await
    }

    pub(crate) async fn access_token_fenced_checked(
        &self,
        stamp: &ScopeStamp,
        stale: Option<&AccessSnapshot>,
        legacy_started: &mut bool,
        check_request: impl FnOnce() -> Result<(), BrokerError>,
    ) -> Result<AccessSnapshot, BrokerError> {
        // Logout notifies after persisting the new epoch and retiring the
        // refresh ticket. Reply through IPC so the child can release its
        // writer before Logout Prepare, without dropping the channel.
        tokio::select! {
            biased;
            _ = self.logout_started.notified() => Err(BrokerError::Cancelled),
            result = self.access_token_inner(Some(stamp), stale, legacy_started, check_request) => result,
        }
    }

    async fn access_token_inner(
        &self,
        stamp: Option<&ScopeStamp>,
        stale: Option<&AccessSnapshot>,
        legacy_started: &mut bool,
        check_request: impl FnOnce() -> Result<(), BrokerError>,
    ) -> Result<AccessSnapshot, BrokerError> {
        {
            let _state = self.state.lock().await;
            let auth = self.load()?;
            if let Some(stamp) = stamp {
                stamp.check(&auth)?;
            }
            Self::active(&auth)?;
            Self::ensure_transition_issuance_allowed(&auth, None)?;
        }
        let _issuance = self.issuance.lock().await;
        {
            let _state = self.state.lock().await;
            check_request()?;
            if let Some(stamp) = stamp {
                stamp.check(&self.load()?)?;
            }
        }
        if !cfg!(target_os = "android") {
            self.recover_pending_refresh_locked().await?;
        }
        let (ticket, refresh) = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            if let Some(stamp) = stamp {
                stamp.check(&auth)?;
            }
            Self::active(&auth)?;
            Self::ensure_transition_issuance_allowed(&auth, None)?;
            // A lost ordinary refresh response has no idempotency key. Never
            // probe its old token after restart and risk family reuse revocation.
            if auth
                .broker
                .as_ref()
                .is_some_and(|m| m.pending_request.is_some() || m.pending_recovery.is_some())
            {
                return Err(BrokerError::RecoveryRequired);
            }
            let current = Self::snapshot(&auth)?;
            if let Some(stale) = stale {
                if stale.identity() != current.identity()
                    || stale.auth_epoch() != current.auth_epoch()
                    || stale.family() != current.family()
                {
                    return Err(BrokerError::Cancelled);
                }
                if stale.access_token() != current.access_token() {
                    return Ok(current);
                }
            } else {
                return Ok(current);
            }
            let refresh = auth
                .refresh_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?;
            let ticket = self.begin_with_refresh(
                &mut auth,
                BrokerRequestKind::Refresh,
                Uuid::new_v4().to_string(),
                None,
                false,
                true,
            )?;
            (ticket, refresh)
        };
        if ticket.refresh.is_some() {
            self.recover_pending_refresh_locked().await?;
            let _state = self.state.lock().await;
            return Self::snapshot(&self.load()?);
        }
        // The ordinary Android exchange has no replay key. Only this call
        // persisted the ticket, after the scope and stale token checks.
        *legacy_started = true;
        let response = tokio::time::timeout(REQUEST_TIMEOUT, self.api.refresh(refresh))
            .await
            .map_err(|_| BrokerError::Timeout)??;
        let _state = self.state.lock().await;
        let mut auth = self.fenced(&ticket)?;
        let confirmed = response.device.confirmed_identity()?;
        if Some(&confirmed) != ticket.source_identity.as_ref()
            || ticket.source_device_id.as_deref() != Some(response.device.id.as_str())
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.refresh_token.is_empty()
            || response.access_expires_in == 0
        {
            return Err(BrokerError::IdentityMismatch);
        }
        auth.access_token = Some(response.access_token);
        auth.refresh_token = Some(response.refresh_token);
        auth.broker
            .as_mut()
            .ok_or(BrokerError::RecoveryRequired)?
            .pending_request = None;
        self.store.save(&auth)?;
        Self::snapshot(&auth)
    }

    /// Owner-only, before runtime admission; never grants source credentials to a new runtime.
    pub async fn recover_pending_refresh(&self) -> Result<(), BrokerError> {
        if cfg!(target_os = "android") {
            return Ok(());
        }
        let _issuance = self.issuance.lock().await;
        self.recover_pending_refresh_locked().await
    }

    async fn recover_pending_refresh_locked(&self) -> Result<(), BrokerError> {
        use nelomai_client_api::{RecoverableRefreshRequest, RefreshModeV1};
        use nelomai_client_storage::StoredRecoverableRefreshV1;
        // A replay may contain expired access. At most one further issuance per call.
        for _ in 0..2 {
            let (ticket, request) = {
                let _state = self.state.lock().await;
                let mut auth = self.load()?;
                let Some(meta) = auth.broker.as_ref() else {
                    return Ok(());
                };
                let Some(mut ticket) = meta.pending_request.clone() else {
                    return Ok(());
                };
                // Older builds retain a non-idempotent refresh ticket when the
                // transition cannot finish. Keep that evidence for scoped logout.
                if matches!(
                    ticket.kind,
                    BrokerRequestKind::Refresh | BrokerRequestKind::LegacyRefresh
                ) && ticket.refresh.is_none()
                    && Self::owns_ticket(&auth, &ticket)
                    && meta.transition_authorities.iter().any(|authority| {
                        authority.dispatch_state == TransitionDispatchStateV1::InvalidAccessRejected
                            && authority.superseded_by.is_none()
                            && Self::match_current_transition_scope(&auth, authority).is_ok()
                    })
                {
                    return Err(BrokerError::AuthenticationOutcomeUnknown);
                }
                if ticket.kind != BrokerRequestKind::Refresh {
                    return Ok(());
                }
                Self::active(&auth)?;
                Self::ensure_transition_issuance_allowed(&auth, None)?;
                if !Self::owns_ticket(&auth, &ticket) {
                    return Err(BrokerError::Cancelled);
                }
                if auth
                    .broker
                    .as_ref()
                    .is_some_and(|m| m.pending_logout.is_some() || m.pending_recovery.is_some())
                {
                    return Err(BrokerError::RecoveryRequired);
                }
                if ticket.refresh.is_none() {
                    ticket.refresh = Some(StoredRecoverableRefreshV1 {
                        contract_version: 1,
                        mode: "recover_legacy_pending".into(),
                    });
                    auth.broker.as_mut().unwrap().pending_request = Some(ticket.clone());
                    self.store.save(&auth)?;
                }
                let mode = match ticket.refresh.as_ref().unwrap().mode.as_str() {
                    "refresh" => RefreshModeV1::Refresh,
                    "recover_legacy_pending" => RefreshModeV1::RecoverLegacyPending,
                    _ => return Err(BrokerError::RecoveryRequired),
                };
                let request = RecoverableRefreshRequest {
                    contract_version: 1,
                    operation_id: ticket.operation_id.clone(),
                    device_id: ticket
                        .source_device_id
                        .clone()
                        .ok_or(BrokerError::RecoveryRequired)?,
                    source_identity: ticket
                        .source_identity
                        .clone()
                        .ok_or(BrokerError::RecoveryRequired)?,
                    refresh_token: auth
                        .refresh_token
                        .clone()
                        .ok_or(BrokerError::RecoveryRequired)?,
                    install_secret: auth.install_secret.clone(),
                    mode,
                };
                (ticket, request)
            };
            {
                let mut retry = self
                    .refresh_retry
                    .lock()
                    .map_err(|_| BrokerError::RecoveryRequired)?;
                let previous = retry
                    .as_ref()
                    .filter(|r| r.operation_id == ticket.operation_id);
                if previous.is_some_and(|r| r.terminal) {
                    return Err(BrokerError::RefreshRejected);
                }
                if previous.is_some_and(|r| r.until > tokio::time::Instant::now()) {
                    return Err(BrokerError::RefreshPending);
                }
                let delay = previous.map_or(1, |r| (r.delay * 2).min(30));
                *retry = Some(RefreshRetry {
                    operation_id: ticket.operation_id.clone(),
                    until: tokio::time::Instant::now() + Duration::from_secs(delay),
                    delay,
                    terminal: false,
                });
            }
            self.record_refresh(
                "auth.refresh.replay",
                &ticket,
                ticket.refresh.as_ref().unwrap().mode.as_str(),
            );
            let mut http = RefreshHttpAttempt {
                broker: self,
                ticket: &ticket,
                completed: false,
            };
            let result =
                tokio::time::timeout(REQUEST_TIMEOUT, self.api.refresh_recoverable(&request)).await;
            http.completed = true;
            drop(http);
            let response = match result {
                Ok(Ok(response)) => response,
                failure => {
                    let mut retry = self
                        .refresh_retry
                        .lock()
                        .map_err(|_| BrokerError::RecoveryRequired)?;
                    let state = retry.as_mut().unwrap();
                    state.until = tokio::time::Instant::now() + Duration::from_secs(state.delay);
                    if let Ok(Err(error)) = &failure {
                        state.until = tokio::time::Instant::now()
                            + Duration::from_secs(
                                error.retry_after_seconds().unwrap_or(state.delay),
                            );
                        state.terminal = match error {
                            ClientApiError::Api { status, .. }
                            | ClientApiError::InvalidErrorResponse { status, .. } => {
                                status.is_client_error()
                                    && status.as_u16() != 429
                                    && status.as_u16() != 408
                            }
                            ClientApiError::InvalidPayload { .. }
                            | ClientApiError::PayloadTooLarge { .. } => true,
                            _ => false,
                        };
                    }
                    self.record_refresh(
                        if state.terminal {
                            "auth.refresh.rejected"
                        } else {
                            "auth.refresh.pending"
                        },
                        &ticket,
                        if state.terminal {
                            "rejected"
                        } else if failure.is_err() {
                            "http_deadline_exceeded"
                        } else {
                            "retryable"
                        },
                    );
                    return Err(if state.terminal {
                        BrokerError::RefreshRejected
                    } else {
                        BrokerError::RefreshPending
                    });
                }
            };
            let _state = self.state.lock().await;
            let mut auth = self.fenced(&ticket)?;
            if response.device.confirmed_identity().ok().as_ref() != Some(&request.source_identity)
                || response.device.id != request.device_id
                || response.token_type != "Bearer"
                || response.access_token.is_empty()
                || response.refresh_token.is_empty()
                || response.refresh_expires_in == 0
            {
                if let Some(retry) = self
                    .refresh_retry
                    .lock()
                    .map_err(|_| BrokerError::RecoveryRequired)?
                    .as_mut()
                {
                    retry.terminal = true;
                }
                self.record_refresh("auth.refresh.rejected", &ticket, "identity_mismatch");
                return Err(BrokerError::IdentityMismatch);
            }
            auth.access_token = Some(response.access_token);
            auth.refresh_token = Some(response.refresh_token);
            auth.broker.as_mut().unwrap().pending_request = None;
            if response.access_expires_in == 0 {
                // begin saves the successor pair and its new pending operation together.
                self.begin_with_refresh(
                    &mut auth,
                    BrokerRequestKind::Refresh,
                    Uuid::new_v4().to_string(),
                    None,
                    false,
                    true,
                )?;
            } else {
                self.store.save(&auth).inspect_err(|_| {
                    self.record_refresh("auth.refresh.pending", &ticket, "storage_unavailable")
                })?;
            }
            *self
                .refresh_retry
                .lock()
                .map_err(|_| BrokerError::RecoveryRequired)? = None;
            self.record_refresh("auth.refresh.complete", &ticket, "saved");
            if response.access_expires_in > 0 {
                return Ok(());
            }
        }
        Err(BrokerError::RefreshPending)
    }

    /// Cleanup coordinator supplies an accepted clean reconcile operation.
    /// Server independently verifies that authority; this method cannot bypass it.
    pub async fn resume(&self, args: ResumeArguments) -> Result<AccessSnapshot, BrokerError> {
        self.resume_inner(args, None, true).await
    }

    async fn resume_inner(
        &self,
        args: ResumeArguments,
        transition_operation_id: Option<&str>,
        allow_new: bool,
    ) -> Result<AccessSnapshot, BrokerError> {
        let stored = args.stored()?;
        let _issuance = self.issuance.lock().await;
        let (ticket, refresh) = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            Self::active(&auth)?;
            Self::ensure_transition_issuance_allowed(&auth, transition_operation_id)?;
            let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
            if let Some(done) = &meta.completed_resume {
                if done.request.operation_id == args.operation_id {
                    if meta.pending_request.is_some() || meta.pending_recovery.is_some() {
                        return Err(BrokerError::RecoveryRequired);
                    }
                    if done.request.resume.as_ref() == Some(&stored)
                        && done.request.auth_epoch == auth.auth_epoch
                        && auth.confirmed_identity.as_ref() == Some(&done.identity)
                    {
                        return Self::snapshot(&auth);
                    }
                    return Err(BrokerError::Cancelled);
                }
            }
            if auth.session_generation != args.expected_session_generation {
                return Err(BrokerError::IdentityMismatch);
            }
            if let Some(pending) = &meta.pending_request {
                if pending.kind != BrokerRequestKind::Resume
                    || pending.operation_id != args.operation_id
                    || pending.resume.as_ref() != Some(&stored)
                    || pending.auth_epoch != auth.auth_epoch
                    || pending.source_identity != auth.confirmed_identity
                {
                    return Err(BrokerError::Cancelled);
                }
            } else if !allow_new {
                // A journal UUID is preparation, not evidence of dispatch.
                // Only the exact protected ticket may replay across incarnations.
                return Err(BrokerError::RecoveryRequired);
            }
            let refresh = auth
                .refresh_token
                .clone()
                .ok_or(BrokerError::RecoveryRequired)?;
            let ticket = self.begin(
                &mut auth,
                BrokerRequestKind::Resume,
                args.operation_id.clone(),
                Some(stored),
                false,
            )?;
            (ticket, refresh)
        };
        let request = RuntimeResumeRequest {
            refresh_token: refresh,
            operation_id: args.operation_id.clone(),
            expected_session_generation: args.expected_session_generation,
            target_identity: args.target.clone(),
            reconcile_operation_id: args.reconcile_operation_id.clone(),
            decision: args.decision.clone(),
        };
        self.recheck_ticket(&ticket).await?;
        let response = tokio::time::timeout(REQUEST_TIMEOUT, self.api.resume_runtime(&request))
            .await
            .map_err(|_| BrokerError::Timeout)??;
        let _state = self.state.lock().await;
        let mut auth = self.fenced(&ticket)?;
        let expected_generation = args
            .expected_session_generation
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(BrokerError::IdentityMismatch)?;
        if RuntimeTarget::from_identity(&response.identity) != args.target
            || response.identity.session_generation != Some(expected_generation)
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.access_expires_in == 0
        {
            return Err(BrokerError::IdentityMismatch);
        }
        auth.session_generation = response.identity.session_generation;
        auth.confirmed_identity = Some(response.identity.clone());
        auth.access_token = Some(response.access_token.clone());
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        // A runtime switch stays in the same login family. Its new server
        // identity/generation and retired tickets fence old operations; rotating
        // family here would strand each inactive runtime's native credentials.
        // Login still creates a new family and advances auth_epoch.
        meta.pending_recovery = None;
        meta.completed_resume = Some(CompletedResumeV1 {
            request: ticket.clone(),
            identity: response.identity.clone(),
        });
        meta.pending_request = None;
        if let Some(operation_id) = transition_operation_id {
            let authority = meta
                .transition_authorities
                .iter_mut()
                .find(|authority| authority.reconcile_operation_id == operation_id)
                .ok_or(BrokerError::RecoveryRequired)?;
            authority.resume_ticket = Some(ticket);
            authority.resume_evidence = Some(TransitionResumeEvidenceV1 {
                operation_id: args.operation_id,
                reconcile_operation_id: args.reconcile_operation_id,
                decision: args.decision,
                target_identity: args.target.identity(None)?,
                identity: response.identity,
                access_token: response.access_token,
                token_type: response.token_type,
                access_expires_in: response.access_expires_in,
            });
            self.save_transition_write(&auth)?;
        } else {
            self.store.save(&auth)?;
        }
        Self::snapshot(&auth)
    }

    /// Transition-only resume wrapper. It requires the exact protected clean
    /// reconcile receipt and archives the existing broker resume ticket/result.
    pub async fn resume_transition(
        &self,
        args: ResumeArguments,
    ) -> Result<TransitionResumeReceipt, BrokerError> {
        self.resume_transition_inner(args, true).await
    }

    pub(crate) async fn resume_transition_for_installed_target(
        &self,
        args: ResumeArguments,
        installed: Option<&RuntimeTarget>,
    ) -> Result<TransitionResumeReceipt, BrokerError> {
        let allow_new = installed == Some(&args.target);
        self.resume_transition_inner(args, allow_new).await
    }

    pub(crate) async fn transition_resume_is_undispatched(
        &self,
        operation: &str,
    ) -> Result<bool, BrokerError> {
        let _issuance = self.issuance.lock().await;
        let _state = self.state.lock().await;
        let auth = self.load()?;
        Self::active(&auth)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        let authority = meta
            .transition_authorities
            .iter()
            .find(|authority| authority.reconcile_operation_id == operation)
            .ok_or(BrokerError::RecoveryRequired)?;
        Ok(meta.pending_request.is_none()
            && meta.pending_recovery.is_none()
            && authority.resume_ticket.is_none()
            && authority.resume_evidence.is_none())
    }

    async fn resume_transition_inner(
        &self,
        args: ResumeArguments,
        allow_new: bool,
    ) -> Result<TransitionResumeReceipt, BrokerError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let historical = {
                let _state = self.state.lock().await;
                let auth = self.load()?;
                let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
                let authority = meta
                    .transition_authorities
                    .iter()
                    .find(|authority| {
                        authority.reconcile_operation_id == args.reconcile_operation_id
                    })
                    .ok_or(BrokerError::RecoveryRequired)?;
                let expected_target = Self::transition_resume_target(authority, &args.decision)?;
                if authority
                    .reconcile_receipt
                    .as_ref()
                    .is_none_or(|receipt| receipt.state != "clean")
                    || authority.source_device_id.is_empty()
                    || authority.expected_session_generation != args.expected_session_generation
                    || expected_target != args.target.identity(None)?
                {
                    return Err(BrokerError::IdentityMismatch);
                }
                if let Some(evidence) = &authority.resume_evidence {
                    if evidence.operation_id != args.operation_id
                        || evidence.reconcile_operation_id != args.reconcile_operation_id
                        || evidence.decision != args.decision
                        || evidence.target_identity != expected_target
                    {
                        return Err(BrokerError::Cancelled);
                    }
                    let current_access = if meta.completed_resume.as_ref().is_some_and(|done| {
                        done.request.operation_id == args.operation_id
                            && done.identity == evidence.identity
                    }) && auth.confirmed_identity.as_ref()
                        == Some(&evidence.identity)
                        && auth.access_token.as_deref() == Some(evidence.access_token.as_str())
                    {
                        Some(Self::snapshot(&auth)?)
                    } else {
                        None
                    };
                    return Ok(TransitionResumeReceipt {
                        identity: evidence.identity.clone(),
                        current_access,
                    });
                }
                let source_is_current = authority.source_auth_epoch == auth.auth_epoch
                    && authority.source_family == meta.family
                    && authority.source_identity == auth.confirmed_identity
                    && meta.confirmed_device_id.as_deref()
                        == Some(authority.source_device_id.as_str());
                if source_is_current {
                    None
                } else {
                    let ticket = authority
                        .resume_ticket
                        .clone()
                        .ok_or(BrokerError::IdentityMismatch)?;
                    if ticket.operation_id != args.operation_id
                        || ticket.resume.as_ref() != Some(&args.stored()?)
                    {
                        return Err(BrokerError::Cancelled);
                    }
                    Some((ticket, authority.resume_refresh_proof.clone()))
                }
            };
            if let Some((ticket, refresh)) = historical {
                return self.resume_historical(&args, ticket, refresh).await;
            }
            let reconcile_operation_id = args.reconcile_operation_id.clone();
            let access = self
                .resume_inner(args, Some(&reconcile_operation_id), allow_new)
                .await?;
            Ok(TransitionResumeReceipt {
                identity: access.identity().clone(),
                current_access: Some(access),
            })
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }

    async fn resume_historical(
        &self,
        args: &ResumeArguments,
        ticket: BrokerRequestV1,
        refresh: String,
    ) -> Result<TransitionResumeReceipt, BrokerError> {
        let _issuance = self.issuance.lock().await;
        {
            let _state = self.state.lock().await;
            let auth = self.load()?;
            let authority = auth
                .broker
                .as_ref()
                .and_then(|meta| {
                    meta.transition_authorities.iter().find(|authority| {
                        authority.reconcile_operation_id == args.reconcile_operation_id
                    })
                })
                .ok_or(BrokerError::RecoveryRequired)?;
            if authority.resume_ticket.as_ref() != Some(&ticket)
                || authority.resume_evidence.is_some()
            {
                return Err(BrokerError::Cancelled);
            }
        }
        let request = RuntimeResumeRequest {
            refresh_token: refresh,
            operation_id: args.operation_id.clone(),
            expected_session_generation: args.expected_session_generation,
            target_identity: args.target.clone(),
            reconcile_operation_id: args.reconcile_operation_id.clone(),
            decision: args.decision.clone(),
        };
        let response = self.api.resume_runtime(&request).await?;
        let expected_generation = args
            .expected_session_generation
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(BrokerError::IdentityMismatch)?;
        if RuntimeTarget::from_identity(&response.identity) != args.target
            || response.identity.session_generation != Some(expected_generation)
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.access_expires_in == 0
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let authority = auth
            .broker
            .as_mut()
            .and_then(|meta| {
                meta.transition_authorities.iter_mut().find(|authority| {
                    authority.reconcile_operation_id == args.reconcile_operation_id
                })
            })
            .ok_or(BrokerError::RecoveryRequired)?;
        if authority.resume_ticket.as_ref() != Some(&ticket) || authority.resume_evidence.is_some()
        {
            return Err(BrokerError::Cancelled);
        }
        authority.resume_evidence = Some(TransitionResumeEvidenceV1 {
            operation_id: args.operation_id.clone(),
            reconcile_operation_id: args.reconcile_operation_id.clone(),
            decision: args.decision.clone(),
            target_identity: args.target.identity(None)?,
            identity: response.identity.clone(),
            access_token: response.access_token,
            token_type: response.token_type,
            access_expires_in: response.access_expires_in,
        });
        self.save_transition_write(&auth)?;
        Ok(TransitionResumeReceipt {
            identity: response.identity,
            current_access: None,
        })
    }

    /// Host-only, after durable native cleanup handoff; never runtime IPC.
    pub async fn stage_push_cleanup(&self, epoch: u64) -> Result<(), BrokerError> {
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        if auth.auth_epoch != epoch
            || (auth.logout_state != LogoutState::Pending
                && !(auth.logout_state == LogoutState::LoggedOut
                    && (meta.pending_push_cleanup_epoch == Some(epoch)
                        || (self.stop.completes_logout_locally()
                            && meta.pending_logout.is_some()))))
        {
            return Err(BrokerError::Cancelled);
        }
        meta.pending_push_cleanup_epoch = Some(epoch);
        self.store.save(&auth)?;
        Ok(())
    }

    pub async fn pending_push_cleanup(&self) -> Result<Option<u64>, BrokerError> {
        let _state = self.state.lock().await;
        Ok(self
            .load()?
            .broker
            .ok_or(BrokerError::RecoveryRequired)?
            .pending_push_cleanup_epoch)
    }

    pub async fn push_cleanup_is_current(&self, epoch: u64) -> Result<bool, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        // This durable handoff is independent of a later login attempt's epoch
        // and state. Only accepted login or a newer cleanup supersedes it.
        Ok(auth
            .broker
            .as_ref()
            .and_then(|meta| meta.pending_push_cleanup_epoch)
            == Some(epoch))
    }

    pub async fn finish_push_cleanup(&self, epoch: u64) -> Result<(), BrokerError> {
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        if meta.pending_push_cleanup_epoch.is_none() {
            return Ok(());
        }
        if meta.pending_push_cleanup_epoch != Some(epoch) {
            return Err(BrokerError::Cancelled);
        }
        meta.pending_push_cleanup_epoch = None;
        self.store.save(&auth)?;
        Ok(())
    }

    pub async fn logout(&self) -> Result<(), BrokerError> {
        self.logout_inner(None, None, None, true, || {}).await
    }

    /// The callback is synchronous and runs under the same state lock as the
    /// durable epoch mutation. Remote owners enqueue revoke here, never await I/O.
    pub async fn logout_fenced(
        &self,
        stamp: &ScopeStamp,
        revoke: impl FnOnce() + Send,
    ) -> Result<(), BrokerError> {
        self.logout_inner(Some(stamp), None, None, true, revoke)
            .await
    }

    /// Owner-resolved per-peer intent only; protected tickets never cross IPC.
    pub(crate) async fn logout_pending_login_fenced(
        &self,
        stamp: &ScopeStamp,
        pending: Option<&BrokerRequestV1>,
        io_deadline: Option<Instant>,
    ) -> Result<(), BrokerError> {
        self.logout_inner(Some(stamp), pending, io_deadline, true, || {})
            .await
    }

    pub(crate) fn completes_logout_locally(&self) -> bool {
        self.stop.completes_logout_locally()
    }

    fn desktop_logout_revocation(&self) -> DesktopLogoutRevocation {
        DesktopLogoutRevocation {
            api: self.api.clone(),
            store: self.store.clone(),
            stop: self.stop.clone(),
            state: self.state.clone(),
            gate: self.desktop_logout_gate.clone(),
        }
    }

    /// Keep the previous runtime fenced until its exact revocation receipt is
    /// available. The caller follows the existing runtime cleanup before Login.
    pub(crate) async fn recover_desktop_logout(&self) -> Result<bool, BrokerError> {
        if !self.completes_logout_locally() {
            return Ok(false);
        }
        self.desktop_logout_revocation().replay(None).await?;
        Ok(self.completed_runtime_logout().await?.is_some())
    }

    async fn logout_inner(
        &self,
        stamp: Option<&ScopeStamp>,
        pending_login: Option<&BrokerRequestV1>,
        io_deadline: Option<Instant>,
        explicit: bool,
        revoke: impl FnOnce() + Send,
    ) -> Result<(), BrokerError> {
        let local_completion = explicit && io_deadline.is_none() && self.completes_logout_locally();
        // Deliberately never acquire issuance: a hung refresh/resume cannot
        // delay the durable cancellation fence, local stop, or family revocation.
        let io_budget = || io_deadline.unwrap_or_else(|| Instant::now() + REQUEST_TIMEOUT);
        let stop = |deadline| async move {
            if io_deadline.is_some() {
                self.stop.stop_local_until(deadline).await
            } else if explicit {
                timeout_at(deadline, self.stop.stop_local_for_logout())
                    .await
                    .map_err(|_| BrokerError::Timeout)?
            } else {
                timeout_at(deadline, self.stop.stop_local())
                    .await
                    .map_err(|_| BrokerError::Timeout)?
            }
        };
        let mut final_report = None;
        let (epoch, proof) = {
            let _state = self.state.lock().await;
            let mut auth = self.load()?;
            if let Some(stamp) = stamp {
                if stamp.check(&auth).is_err() {
                    let ticket = pending_login.ok_or(BrokerError::Cancelled)?;
                    if ticket.kind != BrokerRequestKind::Login
                        || !Self::owns_ticket(&auth, ticket)
                        || stamp.epoch.checked_add(1) != Some(ticket.auth_epoch)
                        || stamp.identity != ticket.source_identity
                        || auth
                            .broker
                            .as_ref()
                            .is_none_or(|meta| meta.family != stamp.family)
                    {
                        return Err(BrokerError::Cancelled);
                    }
                }
            }
            if auth.logout_state == LogoutState::LoggedOut {
                // Even repeated logout cancels requests that started waiting
                // while already signed out; it must not reopen that old login.
                auth.auth_epoch = auth
                    .auth_epoch
                    .checked_add(1)
                    .ok_or(BrokerError::RecoveryRequired)?;
                let epoch = auth.auth_epoch;
                let pending_push = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
                let retry_push = pending_push.pending_push_cleanup_epoch.is_some();
                if retry_push {
                    // Repeated cancellation supersedes queued login, not the
                    // still-unfinished push cleanup of this logged-out owner.
                    pending_push.pending_push_cleanup_epoch = Some(epoch);
                }
                self.store.save(&auth)?;
                self.logout_started.notify_waiters();
                self.stop.revoke_runtime();
                revoke();
                let deferred = saved_logout(&auth).is_some() && local_completion;
                drop(_state);
                let deadline = io_budget();
                if deferred {
                    let result = stop(deadline).await;
                    let revocation = self.desktop_logout_revocation();
                    tokio::spawn(async move {
                        let _ = revocation.replay(Some(epoch)).await;
                    });
                    return result;
                }
                if retry_push {
                    let (stop, handoff) = tokio::join!(
                        stop(deadline),
                        timeout_at(deadline, self.stop.prepare_revocation(epoch))
                    );
                    handoff.map_err(|_| BrokerError::Timeout)??;
                    return stop;
                }
                return stop(deadline).await;
            }
            if auth.logout_state == LogoutState::Active {
                // Capture the exact old login before fencing it. Neither the
                // runtime nor a replay can request or recover this capability.
                if local_completion {
                    final_report = self.logout_reports.as_ref().and_then(|(queue, native)| {
                        let access = Self::snapshot(&auth).ok()?;
                        let device = auth.broker.as_ref()?.confirmed_device_id.clone()?;
                        Some((queue.clone(), native.clone(), access, device))
                    });
                }
                let logout_source = Self::transition_source_from_auth(&auth).ok().map(|source| {
                    RuntimeLogoutSourceV1 {
                        auth_epoch: source.auth_epoch,
                        family: source.family,
                        identity: source.identity,
                        device_id: source.device_id,
                        scope_fingerprint: source.scope_fingerprint,
                    }
                });
                let never_authenticated = auth.confirmed_identity.is_none()
                    && auth.access_token.is_none()
                    && auth.refresh_token.is_none()
                    && auth.broker.as_ref().is_some_and(|m| {
                        !m.authentication_outcome_unknown
                            && m.pending_request.is_none()
                            && m.cancelled_login.is_none()
                    });
                auth.auth_epoch = auth
                    .auth_epoch
                    .checked_add(1)
                    .ok_or(BrokerError::RecoveryRequired)?;
                auth.logout_state = LogoutState::Pending;
                if never_authenticated {
                    auth.logout_state = LogoutState::LoggedOut;
                    self.store.save(&auth)?;
                    self.logout_started.notify_waiters();
                    self.stop.revoke_runtime();
                    revoke();
                    drop(_state);
                    return if let Some(deadline) = io_deadline {
                        stop(deadline).await
                    } else {
                        self.stop.stop_local_for_logout().await
                    };
                }
                let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
                if meta
                    .pending_request
                    .as_ref()
                    .is_some_and(|p| p.kind == BrokerRequestKind::Login)
                {
                    meta.cancelled_login = meta.pending_request.take();
                    meta.authentication_outcome_unknown = true;
                }
                if let Some(ticket) = meta
                    .pending_request
                    .as_ref()
                    .filter(|ticket| ticket.kind == BrokerRequestKind::Resume)
                    .cloned()
                {
                    let resume = ticket
                        .resume
                        .as_ref()
                        .ok_or(BrokerError::RecoveryRequired)?;
                    let authority = meta
                        .transition_authorities
                        .iter_mut()
                        .find(|authority| {
                            authority.reconcile_operation_id == resume.reconcile_operation_id
                        })
                        .ok_or(BrokerError::RecoveryRequired)?;
                    if authority.source_auth_epoch != ticket.auth_epoch
                        || authority.source_identity != ticket.source_identity
                        || ticket.source_device_id.as_deref()
                            != Some(authority.source_device_id.as_str())
                        || authority
                            .resume_ticket
                            .as_ref()
                            .is_some_and(|saved| saved != &ticket)
                    {
                        return Err(BrokerError::RecoveryRequired);
                    }
                    authority.resume_ticket = Some(ticket);
                }
                meta.pending_request = None;
                meta.pending_recovery = None;
                meta.pending_logout =
                    auth.refresh_token
                        .clone()
                        .map(|refresh_proof| PendingLogoutV1 {
                            operation_id: Uuid::new_v4().to_string(),
                            refresh_proof,
                            source: logout_source,
                        });
                self.store.save(&auth)?;
            }
            // The protected epoch is already cancelled. Release native waiters
            // from issuance too; late platform callbacks remain epoch-fenced.
            self.logout_started.notify_waiters();
            self.stop.revoke_runtime();
            revoke();
            (
                auth.auth_epoch,
                auth.broker.as_ref().and_then(|m| m.pending_logout.clone()),
            )
        };
        let deadline = io_budget();
        if let Some(proof) = proof.as_ref().filter(|_| local_completion) {
            let result = async {
                stop(deadline).await?;
                let _state = self.state.lock().await;
                let mut auth = self.load()?;
                if auth.auth_epoch != epoch || saved_logout(&auth) != Some(proof) {
                    return Err(BrokerError::Cancelled);
                }
                auth.access_token = None;
                auth.refresh_token = None;
                auth.pending_resume = None;
                auth.logout_state = LogoutState::LoggedOut;
                let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
                meta.completed_resume = None;
                meta.pending_login_account = None;
                self.store.save(&auth)?;
                Ok(())
            }
            .await;
            let revocation = self.desktop_logout_revocation();
            let stopped = result.is_ok();
            let expected = proof.clone();
            tokio::spawn(async move {
                // Local Logout is complete. Give only this session's Stop one
                // bounded attempt before server revocation. No locks, refresh,
                // or credential persistence. A concurrent login can revoke first.
                if let Some((queue, native, access, device)) = final_report.filter(|_| stopped) {
                    let upload = async {
                        let Ok(client) = revocation.api.clone().with_access_snapshot(&access)
                        else {
                            return;
                        };
                        let current = || async {
                            let _state = revocation.state.lock().await;
                            load_auth_record(revocation.store.as_ref()).is_ok_and(|auth| {
                                auth.auth_epoch == epoch
                                    && auth.logout_state == LogoutState::LoggedOut
                                    && saved_logout(&auth) == Some(&expected)
                            })
                        };
                        let _ = queue
                            .logout_stop(&device, &native, &client, &access, current)
                            .await;
                    };
                    // macOS also collects PF events after the runtime seals the
                    // report. Keep a hard cap on revocation even if log show stalls.
                    let budget = if cfg!(target_os = "macos") { 4 } else { 2 };
                    let _ = tokio::time::timeout(Duration::from_secs(budget), upload).await;
                }
                let _ = revocation.replay(Some(epoch)).await;
            });
            return result;
        }
        let Some(proof) = proof else {
            let (stop, handoff) = tokio::join!(
                stop(deadline),
                timeout_at(deadline, self.stop.prepare_revocation(epoch))
            );
            stop?;
            handoff.map_err(|_| BrokerError::Timeout)??;
            return Err(BrokerError::AuthenticationOutcomeUnknown);
        };
        let request = RuntimeLogoutRequest {
            operation_id: proof.operation_id.clone(),
            refresh_token: proof.refresh_proof.clone(),
        };
        // Initiate both immediately; physical stop failure must not suppress
        // revocation, and a slow remote server must not delay the stop attempt.
        let (stopped_tx, mut stopped_rx) = tokio::sync::watch::channel(None);
        let (stop, response) = tokio::join!(
            async {
                let result = stop(deadline).await;
                stopped_tx.send_replace(Some(result.is_ok()));
                result
            },
            timeout_at(deadline, async {
                self.stop.prepare_revocation(epoch).await?;
                if io_deadline.is_some() {
                    // The Android owner replays the saved operation after a
                    // bounded failure. Only desktop needs the route-change
                    // replay after its local stop changes control transport.
                    return self
                        .api
                        .logout_runtime(&request)
                        .await
                        .map_err(BrokerError::from);
                }
                let already_stopped = *stopped_rx.borrow_and_update();
                if already_stopped == Some(true) {
                    self.api.reset_transport()?;
                }
                // A socket opened before route removal can hang until its
                // connect timeout. A confirmed local stop invalidates that
                // path immediately, even when no transport error has arrived.
                let first = {
                    let response = self.api.logout_runtime(&request);
                    tokio::pin!(response);
                    if already_stopped.is_some() {
                        Some(response.await)
                    } else {
                        tokio::select! { biased;
                            result = &mut response => Some(result),
                            _ = stopped_rx.changed() => {
                                if *stopped_rx.borrow() == Some(true) {
                                    // Accept a reply already on its way; otherwise
                                    // replace the path without spending the 8 s
                                    // connect timeout. The outer deadline still wins.
                                    tokio::time::timeout(Duration::from_millis(100), &mut response).await.ok()
                                } else {
                                    Some(response.await)
                                }
                            }
                        }
                    }
                }; // Drop the obsolete HTTP future before resetting transport.
                match first {
                    Some(Ok(response)) => return Ok(response),
                    Some(Err(
                        error @ (ClientApiError::Transport(_)
                        | ClientApiError::ControlTransportUnavailable),
                    )) => {
                        if stopped_rx.borrow().is_none() {
                            let _ = stopped_rx.changed().await;
                        }
                        if *stopped_rx.borrow() != Some(true) {
                            return Err(BrokerError::Api(error));
                        }
                    }
                    Some(Err(error)) => return Err(error.into()),
                    None => {}
                }
                // Replay the exact durable operation once, after local cleanup,
                // and keep both attempts inside the original owner deadline.
                {
                    let _state = self.state.lock().await;
                    let auth = self.load()?;
                    if auth.auth_epoch != epoch
                        || auth.logout_state != LogoutState::Pending
                        || auth.broker.as_ref().and_then(|m| m.pending_logout.as_ref())
                            != Some(&proof)
                    {
                        return Err(BrokerError::Cancelled);
                    }
                }
                self.api.reset_transport()?;
                self.api
                    .logout_runtime(&request)
                    .await
                    .map_err(BrokerError::from)
            })
        );
        let response = response.map_err(|_| BrokerError::Timeout)??;
        if !matches!(
            response.code.as_str(),
            "already_inactive" | "session_revoked_cleanup_accepted"
        ) {
            return Err(BrokerError::RecoveryRequired);
        }
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        if auth.auth_epoch == epoch && auth.logout_state == LogoutState::LoggedOut {
            // Another caller completed this same pending revocation. Keep its
            // durable result; this caller still reports its own stop outcome.
            return stop;
        }
        if auth.auth_epoch != epoch
            || auth.logout_state != LogoutState::Pending
            || auth.broker.as_ref().and_then(|m| m.pending_logout.as_ref()) != Some(&proof)
        {
            return Err(BrokerError::Cancelled);
        }
        record_logout_response(&mut auth, &proof, response)?;
        self.store.save(&auth)?;
        stop
    }

    pub async fn completed_runtime_logout(
        &self,
    ) -> Result<Option<CompletedRuntimeLogoutV1>, BrokerError> {
        let _state = self.state.lock().await;
        Ok(self.load()?.completed_runtime_logout)
    }

    pub(crate) async fn with_completed_runtime_logout<T>(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        finish: impl FnOnce() -> Result<T, BrokerError>,
    ) -> Result<T, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        if auth.completed_runtime_logout.as_ref() != Some(receipt)
            || auth.logout_state != LogoutState::LoggedOut
        {
            return Err(BrokerError::Cancelled);
        }
        finish()
    }

    pub(crate) async fn stop_runtime_logout_cleanup(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        deadline: Option<Instant>,
    ) -> Result<(), BrokerError> {
        let android_budget = deadline.is_some();
        let deadline = deadline.unwrap_or_else(|| Instant::now() + REQUEST_TIMEOUT);
        // Hold issuance through the physical stop so Login cannot overtake it.
        let _issuance = timeout_at(deadline, self.issuance.lock())
            .await
            .map_err(|_| BrokerError::Timeout)?;
        {
            let _state = timeout_at(deadline, self.state.lock())
                .await
                .map_err(|_| BrokerError::Timeout)?;
            let auth = self.load()?;
            if auth.completed_runtime_logout.as_ref() != Some(receipt)
                || auth.logout_state != LogoutState::LoggedOut
            {
                return Err(BrokerError::Cancelled);
            }
        }
        if android_budget {
            self.stop.stop_local_until(deadline).await
        } else {
            timeout_at(deadline, self.stop.stop_local_for_logout())
                .await
                .map_err(|_| BrokerError::Timeout)?
        }
    }

    pub(crate) async fn logout_covers_transition(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        operation_id: &str,
        source_scope_fingerprint: &str,
        source_device_id: Option<&str>,
    ) -> Result<bool, BrokerError> {
        let _state = self.state.lock().await;
        let auth = self.load()?;
        if auth.completed_runtime_logout.as_ref() != Some(receipt) {
            return Err(BrokerError::Cancelled);
        }
        if source_device_id != Some(receipt.source.device_id.as_str()) {
            return Ok(false);
        }
        if source_scope_fingerprint == receipt.source.scope_fingerprint {
            return Ok(true);
        }
        // Resume/supersede may have advanced identity, but only this exact
        // protected family/epoch can discharge the original cleanup snapshot.
        Ok(auth.broker.as_ref().is_some_and(|meta| {
            meta.transition_authorities.iter().any(|authority| {
                authority.reconcile_operation_id == operation_id
                    && authority.source_scope_fingerprint == source_scope_fingerprint
                    && authority.source_device_id == receipt.source.device_id
                    && authority.source_family == receipt.source.family
                    && authority.source_auth_epoch == receipt.source.auth_epoch
            })
        }))
    }

    pub async fn finish_runtime_logout_cleanup(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
    ) -> Result<(), BrokerError> {
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        match auth.completed_runtime_logout.as_ref() {
            None => return Ok(()),
            Some(current) if current == receipt => {}
            Some(_) => return Err(BrokerError::Cancelled),
        }
        if auth
            .pending_runtime_supersede
            .as_ref()
            .is_some_and(|ticket| {
                ticket.source.family == receipt.source.family
                    && ticket.source.device_id == receipt.source.device_id
            })
        {
            auth.pending_runtime_supersede = None;
        }
        auth.completed_runtime_logout = None;
        self.store.save(&auth)?;
        Ok(())
    }

    fn pending_legacy_refresh(meta: &BrokerMetadataV1) -> Option<&BrokerRequestV1> {
        meta.pending_request
            .as_ref()
            .filter(|ticket| ticket.kind == BrokerRequestKind::Refresh && ticket.refresh.is_none())
    }

    /// Settle an interrupted Android refresh or native operation while the owner still
    /// holds the source credentials. Admission must wait for a confirmed pair.
    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn recover_interrupted_native_auth(
        &self,
        native: &dyn crate::ipc::PrivateBackgroundDispatcher,
        deadline: Instant,
    ) -> Result<(), BrokerError> {
        // An ordinary RuntimeReady must not wait behind background issuance.
        {
            let _state = self.state.lock().await;
            let auth = self.load()?;
            if !auth.broker.as_ref().is_some_and(|meta| {
                meta.pending_recovery.is_some() || Self::pending_legacy_refresh(meta).is_some()
            }) {
                return Ok(());
            }
        }
        timeout_at(deadline, async {
            let _issuance = self.issuance.lock().await;
            self.recover_native_locked(
                |request| native.dispatch(request, crate::ipc::BackgroundAction::Recover),
                deadline,
                None,
            )
            .await
            .map(|_| ())
        })
        .await
        .map_err(|_| BrokerError::RefreshPending)?
    }

    // Both startup and a live Latest retry hold issuance and enforce their own
    // deadline. A persisted ticket can represent either Provision or Recover.
    // Only the panel can safely confirm the token pair after an ambiguous exit.
    #[cfg(any(target_os = "android", test))]
    async fn recover_native_locked<F, Fut>(
        &self,
        dispatch: F,
        deadline: Instant,
        mut expected: Option<&RecoveryTicketV1>,
    ) -> Result<Option<AccessSnapshot>, BrokerError>
    where
        F: FnOnce(NativeAuthRequest) -> Fut,
        Fut: std::future::Future<Output = Result<Option<TokenResponse>, NativeAuthFailure>>,
    {
        use nelomai_client_api::{RecoverableRefreshRequest, RefreshModeV1};
        let live_retry = expected.is_some();
        let mut fallback = Some(dispatch);
        loop {
            let (ticket, request) = {
                let _state = self.state.lock().await;
                let mut auth = self.load()?;
                let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
                if let Some(expected) = expected.take() {
                    Self::check_native_ticket(&auth, meta, expected)?;
                }
                let ticket = match meta.pending_recovery.as_ref() {
                    Some(ticket) => ticket.clone(),
                    None => {
                        let Some(legacy) = Self::pending_legacy_refresh(meta) else {
                            return Ok(None);
                        };
                        // Keep the exact proof of a Refresh already bound
                        // to a persisted transition.
                        if Self::ensure_transition_issuance_allowed(&auth, None).is_err() {
                            return Ok(None);
                        }
                        if !Self::owns_ticket(&auth, legacy) {
                            return Err(BrokerError::Cancelled);
                        }
                        Self::check_deadline(Some(deadline))?;
                        self.begin_native_locked(&mut auth)?
                    }
                };
                Self::active(&auth)?;
                Self::ensure_transition_issuance_allowed(&auth, None)?;
                let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
                Self::check_native_ticket(&auth, meta, &ticket)?;
                // A native Recover can have followed a lost legacy refresh.
                // Never take over another operation with its own replay key.
                if meta.pending_request.as_ref().is_some_and(|pending| {
                    pending.kind != BrokerRequestKind::Refresh || pending.refresh.is_some()
                }) {
                    return Err(BrokerError::RecoveryRequired);
                }
                let request = RecoverableRefreshRequest {
                    contract_version: 1,
                    operation_id: ticket.operation_id.clone(),
                    device_id: ticket
                        .device_id
                        .clone()
                        .ok_or(BrokerError::RecoveryRequired)?,
                    source_identity: ticket.identity.clone(),
                    refresh_token: auth.refresh_token.ok_or(BrokerError::RecoveryRequired)?,
                    install_secret: auth.install_secret,
                    mode: if meta.pending_request.is_some() {
                        RefreshModeV1::RecoverLegacyPending
                    } else {
                        RefreshModeV1::Refresh
                    },
                };
                (ticket, request)
            };

            // The durable native ticket is the idempotency key. A lost reply
            // keeps the original proof and request, including across restarts.
            match self.api.refresh_for_runtime_switch(&request).await {
                Ok(response) => {
                    return self
                        .accept_background_recovery_inner(
                            &ticket,
                            response,
                            Some(deadline),
                            NativeRecoveryReply::FencedReplay,
                        )
                        .await
                        .map(Some);
                }
                Err(ClientApiError::Api {
                    status, ref code, ..
                }) if matches!(
                    (status.as_u16(), code.as_str()),
                    (401, "invalid_refresh_recovery") | (409, "refresh_result_stale")
                ) =>
                {
                    let dispatch = fallback.take().ok_or(BrokerError::RefreshPending)?;
                    // The native request could have already rotated the pair.
                    // A fresh attempt supersedes the old callback at both owners.
                    let native_request = {
                        let _state = self.state.lock().await;
                        let mut auth = self.load()?;
                        Self::check_deadline(Some(deadline))?;
                        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
                        Self::check_native_ticket(&auth, meta, &ticket)?;
                        let access = Self::snapshot(&auth)?;
                        let next = self.begin_native_locked(&mut auth)?;
                        NativeAuthRequest {
                            ticket: next,
                            access,
                            install_secret: auth.install_secret,
                            expires_at_unix_ms: Self::native_expiry(deadline)?,
                            provision_predecessor: None,
                        }
                    };
                    let next = native_request.ticket.clone();
                    let response = match dispatch(native_request).await {
                        Ok(Some(response)) => response,
                        Err(NativeAuthFailure::AccessUnavailable) => {
                            return Err(BrokerError::AccessUnavailable);
                        }
                        Err(
                            NativeAuthFailure::NotIssued
                            | NativeAuthFailure::TemporarilyUnavailable,
                        ) if live_retry => return Err(BrokerError::Timeout),
                        _ => return Err(BrokerError::RecoveryRequired),
                    };
                    match self
                        .accept_background_recovery_inner(
                            &next,
                            response,
                            Some(deadline),
                            NativeRecoveryReply::FencePending,
                        )
                        .await
                    {
                        // Native Recover may supply the live credentials but
                        // only the switch endpoint can protect them from a late Recover.
                        Err(BrokerError::RefreshPending) => {}
                        Err(error) => return Err(error),
                        Ok(_) => return Err(BrokerError::RecoveryRequired),
                    }
                }
                Err(ClientApiError::Api { status, code, .. })
                    if live_retry && status.as_u16() == 403 && code == "app_access_unavailable" =>
                {
                    return Err(BrokerError::AccessUnavailable);
                }
                Err(ClientApiError::Api { status, .. })
                    if status.is_client_error() && !matches!(status.as_u16(), 404 | 408 | 429) =>
                {
                    return Err(BrokerError::RefreshRejected);
                }
                Err(_) => return Err(BrokerError::RefreshPending),
            }
        }
    }

    /// Owner-only: issue provenance before invoking a platform recovery. The
    /// ticket must never be reconstructed from caller-provided identity fields.
    pub async fn begin_background_recovery(&self) -> Result<RecoveryTicketV1, BrokerError> {
        let _issuance = self.issuance.lock().await;
        let _state = self.state.lock().await;
        let mut auth = self.load()?;
        self.begin_native_locked(&mut auth)
    }

    fn next_native_ticket(auth: &mut AuthStoreV1) -> Result<RecoveryTicketV1, BrokerError> {
        Self::active(auth)?;
        Self::ensure_transition_issuance_allowed(auth, None)?;
        let identity = auth
            .confirmed_identity
            .clone()
            .ok_or(BrokerError::RecoveryRequired)?;
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        if meta
            .pending_request
            .as_ref()
            .is_some_and(|p| p.kind != BrokerRequestKind::Refresh)
        {
            return Err(BrokerError::RecoveryRequired);
        }
        meta.next_attempt = meta
            .next_attempt
            .checked_add(1)
            .ok_or(BrokerError::RecoveryRequired)?;
        Ok(RecoveryTicketV1 {
            operation_id: Uuid::new_v4().to_string(),
            auth_epoch: auth.auth_epoch,
            attempt: meta.next_attempt,
            family: meta.family.clone(),
            identity,
            device_id: Some(
                meta.confirmed_device_id
                    .clone()
                    .ok_or(BrokerError::RecoveryRequired)?,
            ),
        })
    }

    fn begin_native_locked(&self, auth: &mut AuthStoreV1) -> Result<RecoveryTicketV1, BrokerError> {
        let ticket = Self::next_native_ticket(auth)?;
        auth.broker
            .as_mut()
            .ok_or(BrokerError::RecoveryRequired)?
            .pending_recovery = Some(ticket.clone());
        self.store.save(auth)?;
        Ok(ticket)
    }

    /// Prepare a retained Stable namespace before its immutable engine can open it.
    /// This issues only a local preparation ticket, not a new panel credential.
    #[cfg(target_os = "android")]
    pub(crate) async fn prepare_stable_reentry(
        &self,
        dispatcher: &dyn crate::ipc::PrivateBackgroundDispatcher,
        target: &RuntimeTarget,
        deadline: tokio::time::Instant,
    ) -> Result<(), BrokerError> {
        let mut prepared = self.issuance.lock().await;
        let cancelled = self.logout_started.notified();
        tokio::pin!(cancelled);
        let (request, scope) = {
            let _state = self.state.lock().await;
            Self::check_deadline(Some(deadline))?;
            let mut auth = self.load()?;
            if !auth.confirmed_identity.as_ref().is_some_and(|identity| {
                identity.slot == nelomai_contracts::RuntimeSlot::Stable
                    && RuntimeTarget::from_identity(identity) == *target
            }) {
                return Ok(());
            }
            let scope = ScopeStamp::of(&auth)?;
            if prepared.as_ref() == Some(&scope) {
                return Ok(());
            }
            let Some(predecessor) = NativeProvisionPredecessor::for_stable_reentry(&auth) else {
                return Ok(());
            };
            let access = Self::snapshot(&auth)?;
            cancelled.as_mut().enable();
            // The local handoff checks the next attempt but does not consume it.
            // No token is issued, and a crash must not leave a pending recovery.
            let ticket = Self::next_native_ticket(&mut auth)?;
            let request = NativeAuthRequest {
                ticket,
                access,
                provision_predecessor: Some(predecessor),
                install_secret: auth.install_secret,
                expires_at_unix_ms: Self::native_expiry(deadline)?,
            };
            (request, scope)
        };
        tokio::select! {
            biased;
            _ = &mut cancelled => return Err(BrokerError::Cancelled),
            result = dispatcher.prepare_stable_reentry(request) => {
                result.map_err(|_| BrokerError::RecoveryRequired)?;
            }
        }
        Self::check_deadline(Some(deadline))?;
        *prepared = Some(scope);
        Ok(())
    }

    /// One owner budget includes issuance wait and native dispatch. The native
    /// request carries the same deadline so a late executor cannot persist writes.
    pub(crate) async fn native_auth<C, F, Fut>(
        &self,
        check_admission: C,
        dispatch: F,
        recover: bool,
    ) -> Result<AccessSnapshot, BrokerError>
    where
        C: FnOnce(&AccessSnapshot) -> Result<(), BrokerError>,
        F: FnOnce(NativeAuthRequest) -> Fut,
        Fut: std::future::Future<Output = Result<Option<TokenResponse>, NativeAuthFailure>>,
    {
        self.native_auth_until(
            check_admission,
            dispatch,
            recover,
            None,
            tokio::time::Instant::now() + REQUEST_TIMEOUT,
        )
        .await
    }

    pub(crate) async fn native_auth_until<C, F, Fut>(
        &self,
        check_admission: C,
        dispatch: F,
        recover: bool,
        issue_until: Option<tokio::time::Instant>,
        deadline: tokio::time::Instant,
    ) -> Result<AccessSnapshot, BrokerError>
    where
        C: FnOnce(&AccessSnapshot) -> Result<(), BrokerError>,
        F: FnOnce(NativeAuthRequest) -> Fut,
        Fut: std::future::Future<Output = Result<Option<TokenResponse>, NativeAuthFailure>>,
    {
        // Preserve the tail of the IPC budget for settling an issued
        // credential. Queueing alone must never create a durable ticket.
        let admission = issue_until.unwrap_or(deadline).min(deadline);
        Self::check_deadline(Some(admission))?;
        tokio::time::timeout_at(deadline, async {
            let (fence, _issuance) = tokio::time::timeout_at(admission, async {
                let fence = self.capture_login_fence().await?;
                Ok::<_, BrokerError>((fence, self.issuance.lock().await))
            }).await.map_err(|_| BrokerError::Timeout)??;
            let cancelled = self.logout_started.notified();
            tokio::pin!(cancelled);
            let request = {
                let _state = tokio::time::timeout_at(admission, self.state.lock()).await
                    .map_err(|_| BrokerError::Timeout)?;
                Self::check_deadline(Some(admission))?;
                let mut auth = self.load()?;
                if auth.auth_epoch != fence.epoch
                    || auth.broker.as_ref().map(|m| m.family.as_str())
                        != Some(fence.family.as_str())
                {
                    return Err(BrokerError::Cancelled);
                }
                let access = Self::snapshot(&auth)?;
                check_admission(&access)?;
                if !recover && Self::observed_state(&auth)? != BrokerAuthState::Active {
                    return Err(BrokerError::RecoveryRequired);
                }
                // Register under the same state lock as the durable logout
                // fence, so cancellation cannot be lost before dispatch waits.
                cancelled.as_mut().enable();
                #[cfg(any(target_os = "android", test))]
                if recover && access.identity().slot == nelomai_contracts::RuntimeSlot::Latest {
                    if let Some(pending) = auth.broker.as_ref().and_then(|meta| meta.pending_recovery.as_ref()) {
                        drop(_state);
                        return tokio::select! {
                            biased;
                            _ = &mut cancelled => Err(BrokerError::Cancelled),
                            settled = Box::pin(self.recover_native_locked(dispatch, deadline, Some(pending))) =>
                                settled?.ok_or(BrokerError::Cancelled),
                        };
                    }
                }
                Self::check_deadline(Some(admission))?;
                let ticket = self.begin_native_locked(&mut auth)?;
                let provision_predecessor = if recover {
                    None
                } else {
                    NativeProvisionPredecessor::from_completed_transition(&auth)
                };
                NativeAuthRequest {
                    ticket,
                    access,
                    provision_predecessor,
                    install_secret: auth.install_secret,
                    expires_at_unix_ms: Self::native_expiry(deadline)?,
                }
            };
            let ticket = request.ticket.clone();
            let response = tokio::select! {
                biased;
                _ = &mut cancelled => return Err(BrokerError::Cancelled),
                response = dispatch(request) => response,
            };
            Self::check_deadline(Some(deadline))?;
            match response {
                Ok(Some(response)) if recover => {
                    self.accept_background_recovery_inner(
                        &ticket,
                        response,
                        Some(deadline),
                        NativeRecoveryReply::Native,
                    )
                    .await
                }
                other => {
                    let _state = self.state.lock().await;
                    Self::check_deadline(Some(deadline))?;
                    let mut auth = self.load()?;
                    Self::active(&auth)?;
                    let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
                    if meta.pending_recovery.as_ref() != Some(&ticket)
                        || auth.auth_epoch != ticket.auth_epoch
                        || meta.family != ticket.family
                        || meta.next_attempt != ticket.attempt
                    {
                        return Err(BrokerError::Cancelled);
                    }
                    // A fenced session may refuse native Recover. If an ordinary
                    // Refresh also lost its reply, retain this key for the panel's
                    // recovery protocol instead of falling back to the old proof.
                    #[cfg(any(target_os = "android", test))]
                    if recover
                        && ticket.identity.slot == nelomai_contracts::RuntimeSlot::Latest
                        && Self::pending_legacy_refresh(meta).is_some()
                        && matches!(other, Err(NativeAuthFailure::NotIssued))
                    {
                        return Err(BrokerError::Timeout);
                    }
                    if !recover
                        || matches!(
                            other,
                            Err(NativeAuthFailure::NotIssued | NativeAuthFailure::AccessUnavailable)
                        )
                    {
                        meta.pending_recovery = None;
                        self.store.save(&auth)?;
                    }
                    if matches!(other, Err(NativeAuthFailure::AccessUnavailable)) {
                        Err(BrokerError::AccessUnavailable)
                    } else if matches!(other, Err(NativeAuthFailure::TemporarilyUnavailable)) {
                        Err(BrokerError::Timeout)
                    } else if !recover && matches!(other, Ok(None)) {
                        Self::snapshot(&auth)
                    } else {
                        Err(BrokerError::RecoveryRequired)
                    }
                }
            }
        })
        .await
        .map_err(|_| BrokerError::Timeout)?
    }

    /// Owner callback ingress, not runtime IPC. No network request is made with
    /// returned refresh: validate protected provenance *before* accepting data.
    pub async fn accept_background_recovery(
        &self,
        ticket: &RecoveryTicketV1,
        response: TokenResponse,
    ) -> Result<AccessSnapshot, BrokerError> {
        self.accept_background_recovery_inner(ticket, response, None, NativeRecoveryReply::Native)
            .await
    }

    fn native_expiry(deadline: Instant) -> Result<u64, BrokerError> {
        let expires_at_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| BrokerError::RecoveryRequired)?
            .as_millis()
            .saturating_add(
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_millis(),
            );
        u64::try_from(expires_at_unix_ms).map_err(|_| BrokerError::RecoveryRequired)
    }

    fn check_deadline(deadline: Option<tokio::time::Instant>) -> Result<(), BrokerError> {
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            Err(BrokerError::Timeout)
        } else {
            Ok(())
        }
    }

    fn check_native_ticket(
        auth: &AuthStoreV1,
        meta: &BrokerMetadataV1,
        ticket: &RecoveryTicketV1,
    ) -> Result<(), BrokerError> {
        if meta.pending_recovery.as_ref() != Some(ticket)
            || meta.next_attempt != ticket.attempt
            || meta.family != ticket.family
            || auth.auth_epoch != ticket.auth_epoch
            || auth.confirmed_identity.as_ref() != Some(&ticket.identity)
            || ticket.device_id.is_none()
            || meta.confirmed_device_id != ticket.device_id
        {
            return Err(BrokerError::Cancelled);
        }
        Ok(())
    }

    async fn accept_background_recovery_inner(
        &self,
        ticket: &RecoveryTicketV1,
        response: TokenResponse,
        deadline: Option<tokio::time::Instant>,
        reply: NativeRecoveryReply,
    ) -> Result<AccessSnapshot, BrokerError> {
        let _state = self.state.lock().await;
        Self::check_deadline(deadline)?;
        let mut auth = self.load()?;
        Self::active(&auth)?;
        let meta = auth.broker.as_ref().ok_or(BrokerError::RecoveryRequired)?;
        Self::check_native_ticket(&auth, meta, ticket)?;
        if response.device.confirmed_identity()? != ticket.identity
            || Some(response.device.id.as_str()) != ticket.device_id.as_deref()
            || response.token_type != "Bearer"
            || response.access_token.is_empty()
            || response.refresh_token.is_empty()
            || (reply == NativeRecoveryReply::Native && response.access_expires_in == 0)
            || (reply != NativeRecoveryReply::Native && response.refresh_expires_in == 0)
        {
            return Err(BrokerError::IdentityMismatch);
        }
        auth.access_token = Some(response.access_token);
        auth.refresh_token = Some(response.refresh_token);
        let meta = auth.broker.as_mut().ok_or(BrokerError::RecoveryRequired)?;
        meta.pending_request = None;
        let fence_pending = match reply {
            #[cfg(any(target_os = "android", test))]
            NativeRecoveryReply::FencePending => true,
            _ => false,
        };
        if fence_pending || response.access_expires_in == 0 {
            // Persist the successor proof and its new replay key atomically.
            self.begin_native_locked(&mut auth)?;
            return Err(BrokerError::RefreshPending);
        }
        meta.pending_recovery = None;
        self.store.save(&auth)?;
        Self::snapshot(&auth)
    }
}
