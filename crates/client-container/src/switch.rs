//! Durable nonsecret switch ownership. Network/auth/stop execution is added by
//! later checkpoints; this foundation only creates and reloads Requested work.
use crate::auth_broker::ScopeStamp;
use crate::{
    atomic_nonsecret_write, current_selection, digest_json, finish_selection, valid_fingerprint,
    AuthBroker, BrokerError, CleanupEngineRoleV1, CleanupEnvelopeV1, FrozenReconcileRequest,
    ResumeArguments,
};
use async_trait::async_trait;
use nelomai_client_api::{
    AccessSnapshot, ClientApiError, RuntimeSwitchReconcileRequest, RuntimeSwitchState,
    RuntimeTarget,
};
use nelomai_client_core::{CoreError, RuntimeStartPreflight, RuntimeWriterQuiescence};
use nelomai_client_storage::{
    CompletedRuntimeLogoutV1, ContainerOwnerLock, RuntimeCleanupSnapshotV1,
};
use nelomai_contracts::{RuntimeIdentity, VerifiedContainerManifest};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    future::Future,
    io::{self, Read},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::time::{timeout_at, Instant};
use uuid::Uuid;

const SWITCH_SCHEMA_VERSION: u32 = 1;
const MAX_SWITCH_JOURNAL_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchPhase {
    Requested,
    CleanupHandedOff,
    RuntimeStopping,
    LocalStopped,
    ServerReconciling,
    AuthResuming,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchDecision {
    Apply,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchRetryV1 {
    pub attempt: u32,
    pub retry_after_seconds: u32,
    pub retry_not_before_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStopReceiptV1 {
    pub operation_id: String,
    pub source_scope_fingerprint: String,
    pub runtime_slot: nelomai_contracts::RuntimeSlot,
    pub runtime_version: String,
    pub forced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchJournalV1 {
    schema_version: u32,
    operation_id: String,
    request_fingerprint: String,
    #[serde(default)]
    active_reconcile_operation_id: Option<String>,
    #[serde(default)]
    active_session_generation: Option<u64>,
    source_identity: Option<RuntimeIdentity>,
    source_device_id: Option<String>,
    source_scope_fingerprint: String,
    target_identity: RuntimeTarget,
    expected_session_generation: Option<u64>,
    cleanup_envelope: CleanupEnvelopeV1,
    #[serde(default)]
    runtime_snapshot: Option<RuntimeCleanupSnapshotV1>,
    phase: SwitchPhase,
    resume_operation_id: Option<String>,
    decision: Option<SwitchDecision>,
    retry: Option<SwitchRetryV1>,
    #[serde(default)]
    supersede_operation_id: Option<String>,
    #[serde(default)]
    supersede_target: Option<RuntimeTarget>,
    #[serde(default)]
    local_stop_receipt: Option<LocalStopReceiptV1>,
    #[serde(default)]
    force_stop_requested: bool,
    #[serde(default)]
    cancel_requested: bool,
}

impl SwitchJournalV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn requested(
        operation_id: String,
        request_fingerprint: String,
        source_identity: Option<RuntimeIdentity>,
        source_device_id: Option<String>,
        source_scope_fingerprint: String,
        target_identity: RuntimeTarget,
        expected_session_generation: Option<u64>,
        cleanup_envelope: CleanupEnvelopeV1,
    ) -> Self {
        Self {
            schema_version: SWITCH_SCHEMA_VERSION,
            operation_id,
            request_fingerprint,
            active_reconcile_operation_id: None,
            active_session_generation: None,
            source_identity,
            source_device_id,
            source_scope_fingerprint,
            target_identity,
            expected_session_generation,
            cleanup_envelope,
            runtime_snapshot: None,
            phase: SwitchPhase::Requested,
            resume_operation_id: None,
            decision: None,
            retry: None,
            supersede_operation_id: None,
            supersede_target: None,
            local_stop_receipt: None,
            force_stop_requested: false,
            cancel_requested: false,
        }
    }

    fn source_snapshot_matches(&self, active: &RuntimeTarget) -> bool {
        self.runtime_snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.slot == active.runtime_slot
                && snapshot.runtime_version == active.runtime_version
        }) && self
            .source_identity
            .as_ref()
            .is_none_or(|source| RuntimeTarget::from_identity(source) == *active)
    }

    pub fn phase(&self) -> SwitchPhase {
        self.phase
    }

    pub fn source_identity(&self) -> Option<&RuntimeIdentity> {
        self.source_identity.as_ref()
    }

    pub fn target_identity(&self) -> &RuntimeTarget {
        &self.target_identity
    }

    pub(crate) fn operation_id(&self) -> &str {
        &self.operation_id
    }

    pub(crate) fn local_stop_receipt(&self) -> Option<&LocalStopReceiptV1> {
        self.local_stop_receipt.as_ref()
    }

    pub(crate) fn supersede_target(&self) -> Option<&RuntimeTarget> {
        self.supersede_target.as_ref()
    }

    pub(crate) fn has_advanced_reconcile_source(&self) -> bool {
        self.active_reconcile_operation_id.is_some()
            && self.active_session_generation > self.expected_session_generation
    }

    fn completed_apply_from(&self, active: &RuntimeTarget) -> bool {
        self.phase == SwitchPhase::Complete
            && self.decision == Some(SwitchDecision::Apply)
            && self.target_identity.runtime_slot != active.runtime_slot
            && self
                .source_identity
                .as_ref()
                .map(RuntimeTarget::from_identity)
                .as_ref()
                == Some(active)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchProgress {
    Ready,
    Pending { retry_after_seconds: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSwitchStatusV1 {
    pub container_version: String,
    pub selected_slot: nelomai_contracts::RuntimeSlot,
    pub active_slot: nelomai_contracts::RuntimeSlot,
    pub pending_slot: Option<nelomai_contracts::RuntimeSlot>,
    pub latest_version: String,
    pub stable_version: Option<String>,
    pub runtime_contract_version: u32,
    pub manifest_verified: bool,
    pub stable_available: bool,
    pub switch_id: Option<String>,
    pub phase: Option<SwitchPhase>,
    pub engine_role: CleanupEngineRoleV1,
}

impl RuntimeSwitchStatusV1 {
    pub fn restart_required(&self) -> bool {
        self.pending_slot
            .is_some_and(|pending| pending != self.active_slot)
            || self.selected_slot != self.active_slot
    }

    pub fn local_stop_confirmed(&self) -> bool {
        matches!(
            self.phase,
            Some(
                SwitchPhase::LocalStopped
                    | SwitchPhase::ServerReconciling
                    | SwitchPhase::AuthResuming
                    | SwitchPhase::Complete
            )
        )
    }
}

pub struct RuntimeCleanupHandoff {
    snapshot: RuntimeCleanupSnapshotV1,
    _quiescence: Box<dyn Send>,
}

impl RuntimeCleanupHandoff {
    pub fn new(snapshot: RuntimeCleanupSnapshotV1, quiescence: RuntimeWriterQuiescence) -> Self {
        Self {
            snapshot,
            _quiescence: Box::new(quiescence),
        }
    }

    pub(crate) fn remote(snapshot: RuntimeCleanupSnapshotV1, lease: impl Send + 'static) -> Self {
        Self {
            snapshot,
            _quiescence: Box::new(lease),
        }
    }

    pub fn snapshot(&self) -> &RuntimeCleanupSnapshotV1 {
        &self.snapshot
    }
}

#[async_trait]
pub trait RuntimeSwitchControl: Send + Sync {
    async fn handoff_cleanup(
        &self,
        source: &crate::TransitionSourceSnapshot,
    ) -> Result<RuntimeCleanupHandoff, BrokerError>;
    async fn graceful_stop(
        &self,
        operation_id: &str,
        snapshot: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError>;
    async fn force_stop(
        &self,
        operation_id: &str,
        snapshot: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError>;
    async fn complete_cleanup_and_admit(
        &self,
        snapshot: &RuntimeCleanupSnapshotV1,
        receipt: &LocalStopReceiptV1,
        access: &AccessSnapshot,
    ) -> Result<(), BrokerError>;
}

#[derive(Debug, thiserror::Error)]
pub enum SwitchError {
    #[error(transparent)]
    Journal(#[from] SwitchJournalError),
    #[error(transparent)]
    Broker(#[from] BrokerError),
    #[error("runtime switch requires recovery")]
    RecoveryRequired,
}

impl SwitchError {
    pub(crate) fn network_retry_delay(&self, fallback: u64) -> Option<u64> {
        match self {
            Self::Broker(BrokerError::Timeout) => Some(fallback),
            Self::Broker(BrokerError::Api(error)) => match error {
                ClientApiError::Transport(_) | ClientApiError::ControlTransportUnavailable => {
                    Some(fallback)
                }
                ClientApiError::Api { status, .. }
                | ClientApiError::InvalidErrorResponse { status, .. }
                    if status.is_server_error() || matches!(status.as_u16(), 408 | 429) =>
                {
                    Some(error.retry_after_seconds().unwrap_or(fallback).max(1))
                }
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SwitchJournalError {
    #[error("runtime switch journal I/O failed")]
    Io(#[from] io::Error),
    #[error("runtime switch journal requires recovery")]
    Invalid,
    #[error("another runtime transition is pending")]
    Pending,
}

/// Keep the attempt reversible until both child and helper have stopped.
/// The observer can outlive a journal revision, so recheck it at commit.
#[cfg(target_os = "macos")]
pub struct AdmissionRestart {
    // Exclude a concurrent RuntimeReady from admitting a child being reaped.
    _execution: tokio::sync::OwnedMutexGuard<()>,
    owner: Arc<ContainerOwnerLock>,
    journal_path: PathBuf,
    journal: SwitchJournalV1,
    fingerprint: String,
    previous: Option<Vec<u8>>,
}

#[cfg(target_os = "macos")]
impl AdmissionRestart {
    pub fn commit(self, send: impl FnOnce() -> io::Result<()>) -> Result<(), SwitchJournalError> {
        let _guard = self.owner.lock_transition_journal()?;
        let marker = self.owner.root().join("common/storage-restart-v1");
        if load_journal(&self.journal_path)?.as_ref() != Some(&self.journal)
            || crate::read_optional_bounded(&marker, 64)? != self.previous
        {
            return Err(SwitchJournalError::Pending);
        }
        let fingerprint = self.fingerprint.as_bytes();
        if let Err(error) = atomic_nonsecret_write(&marker, fingerprint).and_then(|_| send()) {
            // A directory sync may fail after rename. Restore only our own
            // marker, under the same journal lock, if go was never delivered.
            if crate::read_optional_bounded(&marker, 64)?.as_deref() == Some(fingerprint) {
                if let Some(previous) = self.previous {
                    atomic_nonsecret_write(&marker, &previous)?;
                } else {
                    std::fs::remove_file(&marker)?;
                    File::open(marker.parent().ok_or(SwitchJournalError::Invalid)?)?.sync_all()?;
                }
            }
            return Err(error.into());
        }
        Ok(())
    }
}

pub struct SwitchCoordinator {
    owner: Arc<ContainerOwnerLock>,
    path: PathBuf,
    manifest: VerifiedContainerManifest,
    installed_target: Option<RuntimeTarget>,
    broker: Option<Arc<AuthBroker>>,
    control: Option<Arc<dyn RuntimeSwitchControl>>,
    required_initial_target: Option<nelomai_contracts::RuntimeSlot>,
    fenced_initial_transition: bool,
    stale_initial_completion: Option<String>,
    inherited_stop_operation: Option<String>,
    initial_transition_satisfied: AtomicBool,
    execution: Arc<tokio::sync::Mutex<()>>,
    #[cfg(target_os = "macos")]
    admission_failures: std::sync::Mutex<Option<(String, u8)>>,
}

impl SwitchCoordinator {
    /// Retains the common container owner lock for the coordinator's lifetime.
    /// The fixed path prevents a second public switch journal.
    pub fn open(
        owner: Arc<ContainerOwnerLock>,
        manifest: VerifiedContainerManifest,
    ) -> Result<Self, SwitchJournalError> {
        // Selection adoption happens in verified startup, never from a live
        // pending preference. Retain that incarnation's target immutably.
        let installed_target = current_selection(&owner, &manifest).ok().and_then(|state| {
            manifest
                .identity(state.selected_slot, None)
                .ok()
                .map(|identity| RuntimeTarget::from_identity(&identity))
        });
        let coordinator = Self {
            path: owner.root().join("common/runtime-switch-v1.json"),
            owner,
            manifest,
            installed_target,
            broker: None,
            control: None,
            required_initial_target: None,
            fenced_initial_transition: false,
            stale_initial_completion: None,
            inherited_stop_operation: None,
            initial_transition_satisfied: AtomicBool::new(false),
            execution: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(target_os = "macos")]
            admission_failures: std::sync::Mutex::new(None),
        };
        coordinator.snapshot()?;
        Ok(coordinator)
    }

    pub fn attach(
        mut self,
        broker: Arc<AuthBroker>,
        control: Arc<dyn RuntimeSwitchControl>,
    ) -> Self {
        self.broker = Some(broker);
        self.control = Some(control);
        self
    }

    /// Before launching a new runtime, record the unfinished transition whose
    /// original child cannot be this owner's newly attached child.
    pub fn preserve_startup_runtime(mut self) -> Result<Self, SwitchJournalError> {
        self.inherited_stop_operation = self
            .snapshot()?
            .filter(|journal| journal.phase != SwitchPhase::Complete)
            .map(|journal| journal.operation_id);
        Ok(self)
    }

    /// Source eligible for retirement before binding a new Common to the
    /// destination. Older journals can have a scoped Stop receipt while the
    /// source engine is still alive, so even Complete may require retirement.
    pub fn startup_engine_source(
        &self,
        target: &RuntimeTarget,
    ) -> Result<Option<RuntimeTarget>, SwitchJournalError> {
        let Some(journal) = self.snapshot()? else {
            return Ok(None);
        };
        if &journal.target_identity != target
            || !self.is_verified_manifest_target(target)
            || journal.decision == Some(SwitchDecision::Cancel)
            || journal.decision.is_none() && journal.cancel_requested
        {
            return Ok(None);
        }
        let Some(snapshot) = journal.runtime_snapshot.as_ref() else {
            return Ok(None);
        };
        if snapshot.slot == target.runtime_slot {
            return Ok(None);
        }
        let Ok(identity) = self.manifest.identity(snapshot.slot, None) else {
            return Ok(None);
        };
        let source = RuntimeTarget::from_identity(&identity);
        if source.runtime_version != snapshot.runtime_version
            || journal
                .source_identity
                .as_ref()
                .is_some_and(|identity| RuntimeTarget::from_identity(identity) != source)
        {
            return Ok(None);
        }
        Ok(Some(source))
    }

    pub fn require_initial_transition(mut self, target: nelomai_contracts::RuntimeSlot) -> Self {
        self.required_initial_target = Some(target);
        self
    }

    pub(crate) fn require_fenced_initial_transition(
        mut self,
        target: nelomai_contracts::RuntimeSlot,
    ) -> Result<Self, SwitchJournalError> {
        // The protected record is still fenced. A completion left by an
        // earlier launch cannot prove that this incarnation cleared it.
        self.stale_initial_completion = self
            .snapshot()?
            .filter(|journal| journal.phase == SwitchPhase::Complete)
            .map(|journal| journal.operation_id);
        self.fenced_initial_transition = true;
        Ok(self.require_initial_transition(target))
    }

    pub(crate) fn check_fenced_login(&self) -> Result<(), SwitchError> {
        if self.fenced_initial_transition
            && self.initial_transition_required(self.snapshot()?.as_ref())?
        {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(())
    }

    /// Checkpoint-one primitive used by the later request orchestration. It
    /// accepts only a complete, frozen Requested record and never replaces
    /// unresolved work.
    pub fn begin_requested(&self, journal: SwitchJournalV1) -> Result<(), SwitchJournalError> {
        let _guard = self.owner.lock_transition_journal()?;
        validate_journal(&journal)?;
        validate_new_target(&journal, &self.manifest)?;
        if journal.phase != SwitchPhase::Requested
            || journal.resume_operation_id.is_some()
            || journal.decision.is_some()
            || journal.retry.is_some()
            || journal.active_reconcile_operation_id.is_some()
            || journal.active_session_generation.is_some()
            || journal.supersede_operation_id.is_some()
            || journal.supersede_target.is_some()
        {
            return Err(SwitchJournalError::Invalid);
        }
        let bytes = serde_json::to_vec(&journal).map_err(|_| SwitchJournalError::Invalid)?;
        if bytes.len() > MAX_SWITCH_JOURNAL_BYTES {
            return Err(SwitchJournalError::Invalid);
        }
        if load_journal(&self.path)?.is_some_and(|current| {
            current.phase != SwitchPhase::Complete || current.resume_operation_id.is_none()
        }) {
            return Err(SwitchJournalError::Pending);
        }
        atomic_nonsecret_write(&self.path, &bytes)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Option<SwitchJournalV1>, SwitchJournalError> {
        let _guard = self.owner.lock_transition_journal()?;
        load_journal(&self.path)
    }

    pub fn status(&self) -> Result<RuntimeSwitchStatusV1, SwitchError> {
        let selection =
            current_selection(&self.owner, &self.manifest).map_err(SwitchJournalError::Io)?;
        let active = RuntimeTarget::from_identity(
            &self
                .manifest
                .identity(selection.selected_slot, None)
                .map_err(|_| SwitchError::RecoveryRequired)?,
        );
        self.status_for(&active)
    }

    /// Projects the persisted selection against the runtime that the common
    /// owner actually admitted for this process incarnation.
    pub fn status_for(&self, active: &RuntimeTarget) -> Result<RuntimeSwitchStatusV1, SwitchError> {
        if !self.is_verified_manifest_target(active) {
            return Err(SwitchError::RecoveryRequired);
        }
        // Completion follows the selection write. Read the journal first so
        // a terminal switch cannot be paired with the previous selection.
        let journal = self.snapshot()?;
        let selection =
            current_selection(&self.owner, &self.manifest).map_err(SwitchJournalError::Io)?;
        let latest = self.manifest.latest();
        let stable = self.manifest.stable();
        Ok(RuntimeSwitchStatusV1 {
            container_version: self.manifest.manifest().container_version.clone(),
            selected_slot: selection.selected_slot,
            active_slot: active.runtime_slot,
            pending_slot: selection.pending_slot,
            latest_version: latest.runtime_version.clone(),
            stable_version: stable.map(|runtime| runtime.runtime_version.clone()),
            runtime_contract_version: active.runtime_contract_version,
            manifest_verified: true,
            stable_available: stable.is_some(),
            switch_id: journal.as_ref().map(|journal| journal.operation_id.clone()),
            phase: journal.as_ref().map(|journal| journal.phase),
            engine_role: journal
                .as_ref()
                .map(|journal| journal.cleanup_envelope.engine_role)
                .unwrap_or(CleanupEngineRoleV1::Primary),
        })
    }

    pub async fn request(
        &self,
        target_slot: nelomai_contracts::RuntimeSlot,
    ) -> Result<SwitchProgress, SwitchError> {
        let _execution = self.execution.lock().await;
        self.request_locked(target_slot, false, None, || true).await
    }

    pub(crate) async fn stop_after_confirmation(
        &self,
        active: &RuntimeTarget,
        target_slot: nelomai_contracts::RuntimeSlot,
        confirmed_status: &RuntimeSwitchStatusV1,
        scope: Option<&ScopeStamp>,
        admitted: impl Fn() -> bool,
    ) -> Result<(), SwitchError> {
        let _execution = self.execution.lock().await;
        if !admitted() || &self.status_for(active)? != confirmed_status {
            return Err(SwitchError::RecoveryRequired);
        }
        if crate::update_barrier_pending(&self.owner)? {
            return Err(SwitchError::RecoveryRequired);
        }
        if let Some(journal) = self
            .snapshot()?
            .filter(|entry| entry.phase != SwitchPhase::Complete)
        {
            if !matches!(
                journal.phase,
                SwitchPhase::Requested
                    | SwitchPhase::CleanupHandedOff
                    | SwitchPhase::RuntimeStopping
            ) || journal.cancel_requested
                || journal.target_identity.runtime_slot != target_slot
                || !self.is_verified_manifest_target(&journal.target_identity)
                || !journal.source_snapshot_matches(active)
            {
                return Err(SwitchError::RecoveryRequired);
            }
            let (broker, control) = self.components()?;
            return self
                .retry_local_stop(broker, control, &journal, scope, admitted)
                .await;
        }
        // Restart needs the local receipt only. The successor will recover the
        // same journal before granting tunnel start, even if the panel is slow.
        self.begin_and_stop_locked(target_slot, scope, admitted)
            .await
    }

    async fn request_locked(
        &self,
        target_slot: nelomai_contracts::RuntimeSlot,
        recovering_installed_update: bool,
        deadline: Option<Instant>,
        admitted: impl FnOnce() -> bool,
    ) -> Result<SwitchProgress, SwitchError> {
        if !recovering_installed_update && crate::update_barrier_pending(&self.owner)? {
            return Err(SwitchError::RecoveryRequired);
        }
        self.begin_and_stop_locked(target_slot, None, admitted)
            .await?;
        let (broker, control) = self.components()?;
        self.recover_locked(broker, control, deadline).await
    }

    async fn begin_and_stop_locked(
        &self,
        target_slot: nelomai_contracts::RuntimeSlot,
        scope: Option<&ScopeStamp>,
        admitted: impl FnOnce() -> bool,
    ) -> Result<(), SwitchError> {
        if self
            .snapshot()?
            .is_some_and(|journal| journal.phase != SwitchPhase::Complete)
        {
            return Err(SwitchJournalError::Pending.into());
        }
        let (broker, control) = self.components()?;
        if let Some(scope) = scope {
            broker.with_current_scope(scope, || ()).await?;
        }
        let source = broker.transition_source().await?;
        let handoff = control.handoff_cleanup(&source).await?;
        let runtime_snapshot = handoff.snapshot().clone();
        if !source.matches_runtime_scope(runtime_snapshot.auth_scope.as_ref())
            || source.identity().is_some_and(|identity| {
                identity.slot != runtime_snapshot.slot
                    || identity.runtime_version != runtime_snapshot.runtime_version
            })
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let cleanup_envelope = CleanupEnvelopeV1::from_runtime_snapshot(
            &runtime_snapshot,
            CleanupEngineRoleV1::Primary,
            None,
        )
        .map_err(|_| SwitchError::RecoveryRequired)?;
        let target_identity = RuntimeTarget::from_identity(
            &self
                .manifest
                .identity(target_slot, None)
                .map_err(|_| SwitchError::RecoveryRequired)?,
        );
        let operation_id = Uuid::new_v4().to_string();
        let request = RuntimeSwitchReconcileRequest {
            operation_id: operation_id.clone(),
            source_identity: source.identity().cloned(),
            target_identity: target_identity.clone(),
            expected_session_generation: source.expected_session_generation(),
            cleanup_contract_version: cleanup_envelope.cleanup_contract_version,
            lease_ids: cleanup_envelope.lease_ids.clone(),
            redundant_session_ids: cleanup_envelope.redundant_session_ids.clone(),
            client_operation_ids: cleanup_envelope
                .operations
                .iter()
                .map(|operation| operation.operation_id.clone())
                .collect(),
        };
        let frozen = FrozenReconcileRequest::new(request, &source)?;
        let mut journal = SwitchJournalV1::requested(
            operation_id,
            frozen.request_fingerprint().into(),
            source.identity().cloned(),
            Some(source.device_id().into()),
            source.scope_fingerprint().into(),
            target_identity,
            source.expected_session_generation(),
            cleanup_envelope,
        );
        journal.runtime_snapshot = Some(runtime_snapshot);
        let begin = || {
            if !admitted() {
                return Err(SwitchError::RecoveryRequired);
            }
            Ok(self.begin_requested(journal)?)
        };
        match scope {
            Some(scope) => broker.with_current_scope(scope, begin).await?,
            None => begin(),
        }?;
        self.stop_handoff(control, handoff).await
    }

    async fn retry_local_stop(
        &self,
        broker: &AuthBroker,
        control: &Arc<dyn RuntimeSwitchControl>,
        journal: &SwitchJournalV1,
        scope: Option<&ScopeStamp>,
        admitted: impl FnOnce() -> bool,
    ) -> Result<(), SwitchError> {
        let snapshot = journal
            .runtime_snapshot
            .as_ref()
            .ok_or(SwitchError::RecoveryRequired)?;
        if let Some(scope) = scope {
            broker.with_current_scope(scope, || ()).await?;
        }
        let source = broker.transition_source().await?;
        if scope.is_some()
            && (source.scope_fingerprint() != journal.source_scope_fingerprint
                || Some(source.device_id()) != journal.source_device_id.as_deref())
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let handoff = control.handoff_cleanup(&source).await?;
        if !source.matches_runtime_scope(snapshot.auth_scope.as_ref())
            || handoff.snapshot() != snapshot
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let check_admission = || {
            admitted()
                .then_some(())
                .ok_or(SwitchError::RecoveryRequired)
        };
        match scope {
            Some(scope) => broker.with_current_scope(scope, check_admission).await?,
            None => check_admission(),
        }?;
        self.stop_handoff(control, handoff).await
    }

    pub async fn recover(&self) -> Result<SwitchProgress, SwitchError> {
        let _execution = self.execution.lock().await;
        let (broker, control) = self.components()?;
        self.recover_locked(broker, control, None).await
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn repeated_admission_failure(&self) -> bool {
        self.admission_failures
            .try_lock()
            .is_ok_and(|failures| failures.as_ref().is_some_and(|(_, count)| *count >= 3))
    }

    /// The one-shot storage endpoint is gone or this child repeatedly failed
    /// cleanup after Resume. Only a stopped, applied switch may restart this way.
    /// Keep a separate bounded marker so the existing switch wire and journal
    /// remain readable by older versions. It grants no admission or cleanup.
    #[cfg(target_os = "macos")]
    pub fn claim_admission_restart<R>(
        &self,
        storage_closed: bool,
        prepare: impl FnOnce() -> std::io::Result<R>,
    ) -> Result<Option<(AdmissionRestart, R)>, SwitchError> {
        let Ok(execution) = self.execution.clone().try_lock_owned() else {
            return Ok(None);
        };
        let Some(journal) = self.snapshot()? else {
            return Ok(None);
        };
        let (Some(source), Some(resume)) = (
            journal.source_identity.as_ref(),
            journal.resume_operation_id.as_deref(),
        ) else {
            return Ok(None);
        };
        if !storage_closed
            && !self.admission_failures.try_lock().is_ok_and(|failures| {
                failures
                    .as_ref()
                    .is_some_and(|(id, count)| id == &journal.operation_id && *count >= 3)
            })
        {
            return Ok(None);
        }
        let target = &journal.target_identity;
        if journal.phase != SwitchPhase::AuthResuming
            || journal.decision != Some(SwitchDecision::Apply)
            || journal.cancel_requested
            || journal.local_stop_receipt.is_none()
            || journal.active_reconcile_operation_id.is_some()
            || journal.supersede_operation_id.is_some()
            // Admission can fail after a verified switch in either direction.
            // Never use this restart for same-slot updates or interrupted installs.
            || source.slot == target.runtime_slot
            || (target.runtime_slot == nelomai_contracts::RuntimeSlot::Latest
                && !self.is_verified_manifest_target(&RuntimeTarget::from_identity(source)))
            || self.installed_target.as_ref() != Some(target)
            || self.status_for(target)?.restart_required()
            || crate::update_barrier_pending(&self.owner)?
        {
            return Ok(None);
        }
        let marker = self.owner.root().join("common/storage-restart-v1");
        let fingerprint = digest_json(&journal.operation_id)?;
        let previous = crate::read_optional_bounded(&marker, 64).map_err(SwitchJournalError::Io)?;
        if let Some(bytes) = previous.as_deref() {
            if bytes == fingerprint.as_bytes()
                || !std::str::from_utf8(bytes).is_ok_and(valid_fingerprint)
            {
                return Ok(None);
            }
        }
        let (broker, _) = self.components()?;
        let frozen = FrozenReconcileRequest::from_persisted(
            journal.reconcile_request(),
            journal
                .source_device_id
                .clone()
                .ok_or(SwitchError::RecoveryRequired)?,
            journal.source_scope_fingerprint.clone(),
            Some(&journal.request_fingerprint),
        )?;
        if !broker.matches_applied_switch(&frozen, resume)? {
            return Ok(None);
        }
        // A spawn error must leave the current runtime and its retry intact.
        // On marker I/O failure dropping the armed guard cancels the launch.
        let armed = prepare().map_err(|_| SwitchError::RecoveryRequired)?;
        let restart = AdmissionRestart {
            _execution: execution,
            owner: self.owner.clone(),
            journal_path: self.path.clone(),
            journal,
            fingerprint,
            previous,
        };
        broker.record_switch_failure(if storage_closed {
            "storage_channel_closed"
        } else {
            "admission_retry_exhausted"
        });
        Ok(Some((restart, armed)))
    }

    #[cfg(target_os = "android")]
    pub(crate) fn is_resuming_stable_cancel(
        &self,
        resume_id: &str,
    ) -> Result<bool, SwitchJournalError> {
        Ok(self.snapshot()?.is_some_and(|journal| {
            journal.phase == SwitchPhase::AuthResuming
                && journal.decision == Some(SwitchDecision::Cancel)
                && journal.local_stop_receipt.is_some()
                && journal.resume_operation_id.as_deref() == Some(resume_id)
                && journal
                    .source_identity
                    .as_ref()
                    .is_some_and(|identity| identity.slot == nelomai_contracts::RuntimeSlot::Stable)
        }))
    }

    pub(crate) fn installed_container_version(&self) -> &str {
        &self.manifest.manifest().container_version
    }

    pub(crate) fn owner_lock(&self) -> Arc<ContainerOwnerLock> {
        self.owner.clone()
    }

    pub(crate) fn is_verified_manifest_target(&self, target: &RuntimeTarget) -> bool {
        self.manifest
            .identity(target.runtime_slot, None)
            .is_ok_and(|identity| RuntimeTarget::from_identity(&identity) == *target)
    }

    pub(crate) async fn prepare_update_stop<F>(
        &self,
        expected_operation_id: Option<&str>,
        persist_requested: F,
    ) -> Result<SwitchJournalV1, SwitchError>
    where
        F: FnOnce(&SwitchJournalV1, nelomai_contracts::RuntimeSlot) -> Result<(), SwitchError>,
    {
        let _execution = self.execution.lock().await;
        let (broker, control) = self.components()?;
        if let Some(expected) = expected_operation_id {
            let journal = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
            if journal.operation_id != expected {
                return Err(SwitchError::RecoveryRequired);
            }
            match journal.phase {
                SwitchPhase::Requested
                | SwitchPhase::CleanupHandedOff
                | SwitchPhase::RuntimeStopping => {
                    self.retry_local_stop(broker, control, &journal, None, || true)
                        .await?;
                }
                SwitchPhase::LocalStopped => {}
                _ => return Err(SwitchError::RecoveryRequired),
            }
            let stopped = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
            if stopped.operation_id != expected || stopped.phase != SwitchPhase::LocalStopped {
                return Err(SwitchError::RecoveryRequired);
            }
            return Ok(stopped);
        }
        if self
            .snapshot()?
            .is_some_and(|journal| journal.phase != SwitchPhase::Complete)
        {
            return Err(SwitchJournalError::Pending.into());
        }
        let selection =
            current_selection(&self.owner, &self.manifest).map_err(SwitchJournalError::Io)?;
        let source = broker.transition_source().await?;
        let source_identity = source
            .identity()
            .cloned()
            .ok_or(SwitchError::RecoveryRequired)?;
        let selected_identity = self
            .manifest
            .identity(selection.selected_slot, None)
            .map_err(|_| SwitchError::RecoveryRequired)?;
        if RuntimeTarget::from_identity(&source_identity)
            != RuntimeTarget::from_identity(&selected_identity)
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let handoff = control.handoff_cleanup(&source).await?;
        let runtime_snapshot = handoff.snapshot().clone();
        if !source.matches_runtime_scope(runtime_snapshot.auth_scope.as_ref())
            || source_identity.slot != runtime_snapshot.slot
            || source_identity.runtime_version != runtime_snapshot.runtime_version
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let cleanup_envelope = CleanupEnvelopeV1::from_runtime_snapshot(
            &runtime_snapshot,
            CleanupEngineRoleV1::Primary,
            None,
        )
        .map_err(|_| SwitchError::RecoveryRequired)?;
        let target_identity = RuntimeTarget::from_identity(&source_identity);
        let operation_id = Uuid::new_v4().to_string();
        let request = RuntimeSwitchReconcileRequest {
            operation_id: operation_id.clone(),
            source_identity: Some(source_identity.clone()),
            target_identity: target_identity.clone(),
            expected_session_generation: source.expected_session_generation(),
            cleanup_contract_version: cleanup_envelope.cleanup_contract_version,
            lease_ids: cleanup_envelope.lease_ids.clone(),
            redundant_session_ids: cleanup_envelope.redundant_session_ids.clone(),
            client_operation_ids: cleanup_envelope
                .operations
                .iter()
                .map(|operation| operation.operation_id.clone())
                .collect(),
        };
        let frozen = FrozenReconcileRequest::new(request, &source)?;
        let mut journal = SwitchJournalV1::requested(
            operation_id,
            frozen.request_fingerprint().into(),
            Some(source_identity),
            Some(source.device_id().into()),
            source.scope_fingerprint().into(),
            target_identity,
            source.expected_session_generation(),
            cleanup_envelope,
        );
        journal.runtime_snapshot = Some(runtime_snapshot);
        persist_requested(&journal, selection.selected_slot)?;
        self.begin_requested(journal)?;
        self.stop_handoff(control, handoff).await?;
        let stopped = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
        if stopped.phase != SwitchPhase::LocalStopped {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(stopped)
    }

    pub(crate) async fn cancel_update_stop(
        &self,
        operation_id: &str,
        deadline: Option<Instant>,
    ) -> Result<SwitchProgress, SwitchError> {
        let _execution = match deadline {
            Some(deadline) => timeout_at(deadline, self.execution.lock())
                .await
                .map_err(|_| SwitchError::RecoveryRequired)?,
            None => self.execution.lock().await,
        };
        self.cancel_update_stop_locked(operation_id, deadline).await
    }

    async fn cancel_update_stop_locked(
        &self,
        operation_id: &str,
        deadline: Option<Instant>,
    ) -> Result<SwitchProgress, SwitchError> {
        let Some(journal) = self.snapshot()? else {
            return Ok(SwitchProgress::Ready);
        };
        if journal.operation_id != operation_id {
            return if journal.phase == SwitchPhase::Complete {
                Ok(SwitchProgress::Ready)
            } else {
                Err(SwitchError::RecoveryRequired)
            };
        }
        if journal.phase == SwitchPhase::Complete {
            return match journal.decision {
                Some(SwitchDecision::Cancel) => Ok(SwitchProgress::Ready),
                _ => Err(SwitchError::RecoveryRequired),
            };
        }
        let (broker, control) = self.components()?;
        self.update(|journal| journal.cancel_requested = true)?;
        self.recover_locked(broker, control, deadline).await
    }

    pub(crate) fn restore_update_selection(
        &self,
        previous: nelomai_contracts::RuntimeSlot,
    ) -> Result<(), SwitchError> {
        finish_selection(&self.owner, &self.manifest, previous)
            .map_err(SwitchJournalError::Io)
            .map_err(Into::into)
    }

    pub(crate) async fn lock_logout_cleanup(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.execution.lock().await
    }

    /// Called under the switch execution lock before a logout can release a
    /// runtime record. An already completed switch no longer gates admission.
    pub(crate) async fn check_logout_covers_pending_switch(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
    ) -> Result<Option<RuntimeCleanupSnapshotV1>, SwitchError> {
        let Some(journal) = self
            .snapshot()?
            .filter(|journal| journal.phase != SwitchPhase::Complete)
        else {
            return Ok(None);
        };
        if !self.logout_covers_journal(receipt, &journal).await? {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(journal.runtime_snapshot)
    }

    async fn logout_covers_journal(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        journal: &SwitchJournalV1,
    ) -> Result<bool, SwitchError> {
        let (broker, _) = self.components()?;
        Ok(broker
            .logout_covers_transition(
                receipt,
                &journal.operation_id,
                &journal.source_scope_fingerprint,
                journal.source_device_id.as_deref(),
            )
            .await?)
    }

    /// Caller holds execution and writer quiescence and has successfully
    /// stopped/cleared the exact logout source. Keep the protected ACK until
    /// selection and journal retirement are both durable.
    pub(crate) async fn retire_logout_journal(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
    ) -> Result<(), SwitchError> {
        let (broker, _) = self.components()?;
        if broker.completed_runtime_logout().await?.as_ref() != Some(receipt) {
            return Err(SwitchError::RecoveryRequired);
        }
        let Some(journal) = self.snapshot()? else {
            // Replay after durable retirement but before ACK consumption. The
            // caller already stopped/cleared the receipt's exact runtime scope.
            self.initial_transition_satisfied
                .store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !self.logout_covers_journal(receipt, &journal).await? {
            return match journal.phase {
                SwitchPhase::Complete => {
                    // Cleanup opened the selected record. Keep the unrelated
                    // terminal journal without reviving a transition from it.
                    self.initial_transition_satisfied
                        .store(true, Ordering::SeqCst);
                    Ok(())
                }
                _ => Err(SwitchError::RecoveryRequired),
            };
        }
        let selection =
            current_selection(&self.owner, &self.manifest).map_err(SwitchJournalError::Io)?;
        finish_selection(&self.owner, &self.manifest, selection.selected_slot)
            .map_err(SwitchJournalError::Io)?;
        let _journal = self
            .owner
            .lock_transition_journal()
            .map_err(SwitchJournalError::Io)?;
        if load_journal(&self.path)?.as_ref() != Some(&journal) {
            return Err(SwitchError::RecoveryRequired);
        }
        std::fs::remove_file(&self.path).map_err(SwitchJournalError::Io)?;
        #[cfg(unix)]
        File::open(self.path.parent().ok_or(SwitchJournalError::Invalid)?)
            .and_then(|directory| directory.sync_all())
            .map_err(SwitchJournalError::Io)?;
        // This process must not resurrect the retired startup transition on
        // the next login. Independent update/pending-switch barriers remain.
        self.initial_transition_satisfied
            .store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn recover_refresh_before_start(&self) -> Result<(), SwitchError> {
        self.recover_refresh_for(None).await
    }

    pub(crate) async fn recover_refresh_for(
        &self,
        active: Option<&RuntimeTarget>,
    ) -> Result<(), SwitchError> {
        let _execution = self.execution.lock().await;
        self.require_selected(active)?;
        if let Some(broker) = &self.broker {
            broker.recover_pending_refresh().await?;
        }
        Ok(())
    }

    pub async fn before_tunnel_start(&self) -> Result<(), SwitchError> {
        let _execution = self.execution.lock().await;
        self.before_tunnel_start_locked_for(None, None).await
    }

    pub async fn before_tunnel_start_for(&self, active: &RuntimeTarget) -> Result<(), SwitchError> {
        let _execution = self.execution.lock().await;
        self.before_tunnel_start_locked_for(Some(active), None)
            .await
    }

    pub(crate) async fn before_tunnel_start_until(
        &self,
        active: Option<&RuntimeTarget>,
        deadline: Instant,
    ) -> Result<(), SwitchError> {
        let _execution = timeout_at(deadline, self.execution.lock())
            .await
            .map_err(|_| BrokerError::Timeout)?;
        self.before_tunnel_start_locked_for(active, Some(deadline))
            .await
    }

    fn require_selected(&self, active: Option<&RuntimeTarget>) -> Result<(), SwitchError> {
        if let Some(target) = active {
            if self.status_for(target)?.restart_required() {
                return Err(SwitchError::RecoveryRequired);
            }
        }
        Ok(())
    }

    pub(crate) async fn lock_runtime_admission(
        &self,
        active: &RuntimeTarget,
        deadline: Instant,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, SwitchError> {
        let guard = timeout_at(deadline, self.execution.lock())
            .await
            .map_err(|_| BrokerError::Timeout)?;
        let status = self.status_for(active)?;
        // Preflight and final auth Grant are separate IPC work. A confirmed
        // switch can freeze the snapshot between them. The old owner must
        // not regain access or clear its native Stop fence in that interval.
        if status.restart_required()
            || status
                .phase
                .is_some_and(|phase| phase != SwitchPhase::Complete)
            || crate::update_barrier_pending(&self.owner)?
        {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(guard)
    }

    async fn before_tunnel_start_locked_for(
        &self,
        active: Option<&RuntimeTarget>,
        deadline: Option<Instant>,
    ) -> Result<(), SwitchError> {
        self.require_selected(active)?;
        match crate::update_start_recovery(self)? {
            crate::UpdateStartRecovery::None => {
                self.before_tunnel_start_locked(false, deadline).await
            }
            crate::UpdateStartRecovery::Blocked => Err(SwitchError::RecoveryRequired),
            recovery => {
                self.recover_update_for_start_locked(recovery, deadline)
                    .await
            }
        }
    }

    /// Prepares a full runtime-process relaunch without weakening update
    /// replacement gates. Recovery may remain server-pending, but local stop
    /// and its durable handoff must already be complete before relaunch.
    pub async fn prepare_runtime_restart(
        &self,
        active: &RuntimeTarget,
    ) -> Result<RuntimeSwitchStatusV1, SwitchError> {
        self.prepare_runtime_restart_if(active, |_| true).await
    }

    pub(crate) async fn prepare_runtime_restart_if(
        &self,
        active: &RuntimeTarget,
        admitted: impl FnOnce(&RuntimeSwitchStatusV1) -> bool,
    ) -> Result<RuntimeSwitchStatusV1, SwitchError> {
        let _execution = self.execution.lock().await;
        if crate::update_barrier_pending(&self.owner)? {
            return Err(SwitchError::RecoveryRequired);
        }
        let status = self.status_for(active)?;
        if !status.restart_required() || !admitted(&status) {
            return Err(SwitchError::RecoveryRequired);
        }
        // The successor completes server reconciliation before start admission.
        // A durable local Stop already permits process handoff; retrying HTTP
        // here can exhaust the IPC deadline before native relaunch is reached.
        if !status.local_stop_confirmed() {
            let journal = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
            let (broker, control) = self.components()?;
            self.retry_local_stop(broker, control, &journal, None, || true)
                .await?;
        }
        let mut status = self.status_for(active)?;
        if !status.restart_required() || !status.local_stop_confirmed() {
            return Err(SwitchError::RecoveryRequired);
        }
        if let Some(pending) = status.pending_slot {
            finish_selection(&self.owner, &self.manifest, pending)
                .map_err(SwitchJournalError::Io)?;
            status = self.status_for(active)?;
        }
        Ok(status)
    }

    pub(crate) async fn recover_installed_update(
        &self,
        deadline: Option<Instant>,
    ) -> Result<(), SwitchError> {
        let _execution = match deadline {
            Some(deadline) => timeout_at(deadline, self.execution.lock())
                .await
                .map_err(|_| SwitchError::RecoveryRequired)?,
            None => self.execution.lock().await,
        };
        let recovery = crate::update_start_recovery(self)?;
        if !matches!(recovery, crate::UpdateStartRecovery::Installed { .. }) {
            return Err(SwitchError::RecoveryRequired);
        }
        self.recover_update_for_start_locked(recovery, deadline)
            .await
    }

    async fn recover_update_for_start_locked(
        &self,
        recovery: crate::UpdateStartRecovery,
        deadline: Option<Instant>,
    ) -> Result<(), SwitchError> {
        let operation_id = match recovery {
            crate::UpdateStartRecovery::Cancel {
                operation_id,
                previous_slot,
            } => {
                if matches!(
                    self.cancel_update_stop_locked(&operation_id, deadline)
                        .await?,
                    SwitchProgress::Pending { .. }
                ) {
                    return Err(SwitchError::RecoveryRequired);
                }
                self.restore_update_selection(previous_slot)?;
                operation_id
            }
            crate::UpdateStartRecovery::Installed { operation_id } => {
                self.before_tunnel_start_locked(true, deadline).await?;
                operation_id
            }
            crate::UpdateStartRecovery::None | crate::UpdateStartRecovery::Blocked => {
                return Err(SwitchError::RecoveryRequired)
            }
        };
        crate::finish_update_recovery(&self.owner, &operation_id)?;
        Ok(())
    }

    async fn validate_interrupted_update_provenance(
        &self,
        journal: &SwitchJournalV1,
    ) -> Result<(), SwitchError> {
        let (broker, _) = self.components()?;
        // Update preparation froze a stop against the original source itself.
        // Later supersedes replace the active target/fingerprint, but retain
        // that protected root authority. Public crosslinks alone cannot prove it.
        let source = journal
            .source_identity
            .as_ref()
            .ok_or(SwitchError::RecoveryRequired)?;
        let mut original = journal.reconcile_request();
        original.operation_id = journal.operation_id.clone();
        original.target_identity = RuntimeTarget::from_identity(source);
        let fingerprint = digest_json(&original)?;
        let protected = broker
            .restore_transition_request(original, &fingerprint)
            .await?;
        if protected.request().source_identity.as_ref() != Some(source)
            || protected.source_device_id()
                != journal.source_device_id.as_deref().unwrap_or_default()
            || protected.source_scope_fingerprint() != journal.source_scope_fingerprint
        {
            return Err(SwitchError::RecoveryRequired);
        }
        // Validate the active successor's exact target, cleanup and operation
        // before retirement or replay can change any protected/public state.
        let active = broker
            .restore_transition_request(journal.reconcile_request(), &journal.request_fingerprint)
            .await?;
        if active.request().expected_session_generation
            != journal
                .active_session_generation
                .or(journal.expected_session_generation)
        {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(())
    }

    async fn before_tunnel_start_locked(
        &self,
        recovering_installed_update: bool,
        deadline: Option<Instant>,
    ) -> Result<(), SwitchError> {
        let (broker, control) = self.components()?;
        if matches!(
            self.recover_locked(broker, control, deadline).await?,
            SwitchProgress::Pending { .. }
        ) {
            return Err(SwitchError::RecoveryRequired);
        }
        if !self.initial_transition_required(self.snapshot()?.as_ref())? {
            self.initial_transition_satisfied
                .store(true, Ordering::SeqCst);
            return Ok(());
        }
        let target = self
            .required_initial_target
            .ok_or(SwitchError::RecoveryRequired)?;
        match self
            .request_locked(target, recovering_installed_update, deadline, || true)
            .await?
        {
            SwitchProgress::Ready => {
                self.initial_transition_satisfied
                    .store(true, Ordering::SeqCst);
                Ok(())
            }
            SwitchProgress::Pending { .. } => Err(SwitchError::RecoveryRequired),
        }
    }

    fn initial_transition_required(
        &self,
        journal: Option<&SwitchJournalV1>,
    ) -> Result<bool, SwitchError> {
        // Startup admission is one obligation. Once fulfilled, a subsequent
        // explicit slot selection must not be replaced by the startup target.
        // After restart the host derives the obligation again from the record.
        if self.initial_transition_satisfied.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let Some(slot) = self.required_initial_target else {
            return Ok(false);
        };
        let target = RuntimeTarget::from_identity(
            &self
                .manifest
                .identity(slot, None)
                .map_err(|_| SwitchError::RecoveryRequired)?,
        );
        let completed_target = journal
            .filter(|journal| {
                journal.phase == SwitchPhase::Complete
                    && self.stale_initial_completion.as_deref() != Some(journal.operation_id())
            })
            .and_then(|journal| match journal.decision {
                Some(SwitchDecision::Apply) => Some(journal.target_identity.clone()),
                Some(SwitchDecision::Cancel) => journal
                    .source_identity
                    .as_ref()
                    .map(RuntimeTarget::from_identity),
                None => None,
            });
        Ok(completed_target.as_ref() != Some(&target))
    }

    #[cfg(target_os = "android")]
    pub(crate) fn startup_transition_pending(&self) -> Result<bool, SwitchError> {
        let journal = self.snapshot()?;
        Ok(journal
            .as_ref()
            .is_some_and(|journal| journal.phase != SwitchPhase::Complete)
            || self.initial_transition_required(journal.as_ref())?
            || matches!(
                crate::update_start_recovery(self)?,
                crate::UpdateStartRecovery::Installed { .. }
                    | crate::UpdateStartRecovery::Cancel { .. }
            ))
    }

    /// Non-recovering admission check used only under the lifecycle writer
    /// gate. A request must acquire that gate before publishing Requested, so
    /// the journal cannot cross from ready to pending until this start exits.
    fn check_start_barrier(&self) -> Result<(), SwitchError> {
        let journal = self.snapshot()?;
        if journal
            .as_ref()
            .is_some_and(|journal| journal.phase != SwitchPhase::Complete)
            || crate::update_barrier_pending(&self.owner)?
            || self.initial_transition_required(journal.as_ref())?
        {
            return Err(SwitchError::RecoveryRequired);
        }
        Ok(())
    }

    pub async fn cancel_pending(&self) -> Result<SwitchProgress, SwitchError> {
        let _execution = self.execution.lock().await;
        if crate::update_barrier_pending(&self.owner)? {
            return Err(SwitchError::RecoveryRequired);
        }
        let (broker, control) = self.components()?;
        self.update(|journal| journal.cancel_requested = true)?;
        self.recover_locked(broker, control, None).await
    }

    pub(crate) fn stopped_cancel_for(
        &self,
        active: &RuntimeTarget,
    ) -> Result<Option<String>, SwitchError> {
        Ok(self
            .snapshot()?
            .filter(|journal| {
                journal.cancel_requested
                    && journal.phase != SwitchPhase::Complete
                    && journal.local_stop_receipt.is_some()
                    && journal.source_snapshot_matches(active)
            })
            .map(|journal| journal.operation_id))
    }

    pub(crate) async fn record_stopped_cancel(
        &self,
        active: &RuntimeTarget,
        operation_id: &str,
        deadline: Instant,
    ) -> Result<(), SwitchError> {
        let _execution = timeout_at(deadline, self.execution.lock())
            .await
            .map_err(|_| SwitchError::RecoveryRequired)?;
        if crate::update_barrier_pending(&self.owner)? || !self.is_verified_manifest_target(active)
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let journal = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
        // Cancel resumes the original confirmed identity. A legacy source
        // without one can still apply the switch but cannot resume as itself.
        if journal.operation_id != operation_id
            || journal.source_identity.is_none()
            || !journal.source_snapshot_matches(active)
            || journal.local_stop_receipt.is_none()
        {
            return Err(SwitchError::RecoveryRequired);
        }
        if journal.phase == SwitchPhase::Complete {
            return Err(SwitchError::RecoveryRequired);
        }
        if !journal.cancel_requested {
            self.update(|journal| journal.cancel_requested = true)?;
        }
        Ok(())
    }

    pub(crate) async fn recover_stopped_cancel(
        &self,
        operation_id: &str,
    ) -> Result<SwitchProgress, SwitchError> {
        let _execution = self.execution.lock().await;
        let journal = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
        if journal.operation_id != operation_id || journal.phase == SwitchPhase::Complete {
            return Ok(SwitchProgress::Ready);
        }
        if !journal.cancel_requested
            || journal.local_stop_receipt.is_none()
            || crate::update_barrier_pending(&self.owner)?
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let (broker, control) = self.components()?;
        let progress = self.recover_locked(broker, control, None).await;
        if let Err(failure @ SwitchError::Broker(BrokerError::Api(error))) = &progress {
            if let Some(after) = error
                .retry_after_seconds()
                .and_then(|seconds| failure.network_retry_delay(seconds))
            {
                // Preserve the server's lower bound across another recovery
                // entry point and process restart. The polling interval can
                // remain capped without retrying the HTTP request early.
                self.update(|journal| {
                    let attempt = journal.retry.as_ref().map_or(1, |retry| retry.attempt);
                    journal.retry = Some(SwitchRetryV1 {
                        attempt,
                        retry_after_seconds: after.clamp(1, 30) as u32,
                        retry_not_before_unix_ms: unix_time_ms()
                            .saturating_add(after.saturating_mul(1000)),
                    });
                })?;
            }
        }
        progress
    }

    pub async fn cancel_pending_for(
        &self,
        active: &RuntimeTarget,
    ) -> Result<SwitchProgress, SwitchError> {
        self.cancel_pending_for_if(active, None, || true).await
    }

    pub(crate) fn completed_reverse_for(
        &self,
        active: &RuntimeTarget,
    ) -> Result<Option<String>, SwitchError> {
        Ok(self
            .snapshot()?
            .filter(|journal| journal.completed_apply_from(active))
            .map(|journal| journal.operation_id))
    }

    pub(crate) async fn cancel_pending_for_if(
        &self,
        active: &RuntimeTarget,
        confirmed_reverse_id: Option<&str>,
        allow_reverse: impl Fn() -> bool,
    ) -> Result<SwitchProgress, SwitchError> {
        let _execution = self.execution.lock().await;
        if crate::update_barrier_pending(&self.owner)? || !self.is_verified_manifest_target(active)
        {
            return Err(SwitchError::RecoveryRequired);
        }
        let journal = self.snapshot()?.ok_or(SwitchError::RecoveryRequired)?;
        if confirmed_reverse_id
            .is_some_and(|id| journal.operation_id() != id || !journal.completed_apply_from(active))
        {
            return Err(SwitchError::RecoveryRequired);
        }
        if journal
            .source_identity
            .as_ref()
            .map(RuntimeTarget::from_identity)
            .as_ref()
            != Some(active)
        {
            return Err(SwitchError::RecoveryRequired);
        }
        if journal.phase == SwitchPhase::Complete {
            if !journal.completed_apply_from(active) || !allow_reverse() {
                return Err(SwitchError::RecoveryRequired);
            }
            // A completed Apply is immutable. Returning to the still-active
            // runtime is a fresh reverse transition with its own authority,
            // never a replay of the completed operation as Cancel.
            return self
                .request_locked(active.runtime_slot, false, None, allow_reverse)
                .await;
        }
        self.update(|journal| journal.cancel_requested = true)?;
        let (broker, control) = self.components()?;
        self.recover_locked(broker, control, None).await
    }

    fn components(
        &self,
    ) -> Result<(&Arc<AuthBroker>, &Arc<dyn RuntimeSwitchControl>), SwitchError> {
        Ok((
            self.broker.as_ref().ok_or(SwitchError::RecoveryRequired)?,
            self.control.as_ref().ok_or(SwitchError::RecoveryRequired)?,
        ))
    }

    async fn recover_locked(
        &self,
        broker: &AuthBroker,
        control: &Arc<dyn RuntimeSwitchControl>,
        deadline: Option<Instant>,
    ) -> Result<SwitchProgress, SwitchError> {
        loop {
            let journal = match self.snapshot()? {
                Some(journal) => journal,
                None => return Ok(SwitchProgress::Ready),
            };
            let obsolete_resume = journal.phase == SwitchPhase::AuthResuming
                && !self.is_verified_manifest_target(&journal.target_identity);
            // Public recover() reaches this loop without the startup wrapper.
            // Validate update linkage and protected root/successor provenance
            // here, before any caller can replay an obsolete installed update.
            if (obsolete_resume || journal.active_reconcile_operation_id.is_some())
                && matches!(
                    crate::update_start_recovery(self)?,
                    crate::UpdateStartRecovery::Installed { .. }
                )
            {
                self.validate_interrupted_update_provenance(&journal)
                    .await?;
            }
            // An obsolete resume must prove its exact protected ticket/result
            // before even maintenance changes auth. Retire on the next pass
            // after recovery has superseded it to a verified installed target.
            if !obsolete_resume {
                broker
                    .retire_completed_transitions(
                        &journal.operation_id,
                        journal.active_reconcile_operation_id.as_deref(),
                    )
                    .await?;
            }
            let snapshot = journal
                .runtime_snapshot
                .as_ref()
                .ok_or(SwitchError::RecoveryRequired)?;
            match journal.phase {
                SwitchPhase::Requested
                | SwitchPhase::CleanupHandedOff
                | SwitchPhase::RuntimeStopping => {
                    self.retry_local_stop(broker, control, &journal, None, || true)
                        .await?;
                }
                SwitchPhase::LocalStopped => {
                    self.update(|journal| journal.phase = SwitchPhase::ServerReconciling)?;
                }
                SwitchPhase::ServerReconciling => {
                    if let Some(retry) = &journal.retry {
                        let now = unix_time_ms();
                        if now < retry.retry_not_before_unix_ms {
                            return Ok(SwitchProgress::Pending {
                                retry_after_seconds: retry.retry_after_seconds,
                            });
                        }
                    }
                    let attempt = journal
                        .retry
                        .as_ref()
                        .map_or(1, |retry| retry.attempt.saturating_add(1).min(32));
                    let delay = retry_delay(attempt);
                    self.update(|journal| {
                        journal.retry = Some(SwitchRetryV1 {
                            attempt,
                            retry_after_seconds: delay,
                            retry_not_before_unix_ms: unix_time_ms()
                                .saturating_add(u64::from(delay) * 1000),
                        });
                    })?;
                    let request = journal.reconcile_request();
                    let frozen = if journal.active_reconcile_operation_id.is_some() {
                        broker
                            .restore_transition_request(request, &journal.request_fingerprint)
                            .await?
                    } else {
                        FrozenReconcileRequest::from_persisted(
                            request,
                            journal
                                .source_device_id
                                .clone()
                                .ok_or(SwitchError::RecoveryRequired)?,
                            journal.source_scope_fingerprint.clone(),
                            Some(&journal.request_fingerprint),
                        )?
                    };
                    let receipt =
                        match broker_before(deadline, broker.reconcile_transition(frozen.clone()))
                            .await
                        {
                            Ok(receipt) => receipt,
                            Err(BrokerError::Timeout)
                            | Err(BrokerError::Api(
                                ClientApiError::Transport(_)
                                | ClientApiError::ControlTransportUnavailable,
                            )) => {
                                return Ok(SwitchProgress::Pending {
                                    retry_after_seconds: delay,
                                });
                            }
                            Err(error) => return Err(error.into()),
                        };
                    if receipt.state == RuntimeSwitchState::Retry {
                        let delay = receipt.retry_after_seconds.unwrap_or(delay).clamp(1, 30);
                        self.update(|journal| {
                            journal.retry = Some(SwitchRetryV1 {
                                attempt,
                                retry_after_seconds: delay,
                                retry_not_before_unix_ms: unix_time_ms()
                                    .saturating_add(u64::from(delay) * 1000),
                            });
                        })?;
                        return Ok(SwitchProgress::Pending {
                            retry_after_seconds: delay,
                        });
                    }
                    let cancel =
                        journal.cancel_requested && journal.active_reconcile_operation_id.is_none();
                    if !cancel {
                        let selection = current_selection(&self.owner, &self.manifest)
                            .map_err(SwitchJournalError::Io)?;
                        let desired_slot =
                            selection.pending_slot.unwrap_or(selection.selected_slot);
                        let desired = RuntimeTarget::from_identity(
                            &self
                                .manifest
                                .identity(desired_slot, None)
                                .map_err(|_| SwitchError::RecoveryRequired)?,
                        );
                        if desired != journal.target_identity {
                            let supersede_operation_id = match &journal.supersede_operation_id {
                                Some(operation_id)
                                    if journal.supersede_target.as_ref() == Some(&desired) =>
                                {
                                    operation_id.clone()
                                }
                                Some(_) => return Err(SwitchError::RecoveryRequired),
                                None => {
                                    let operation_id = Uuid::new_v4().to_string();
                                    let saved_operation_id = operation_id.clone();
                                    let saved_target = desired.clone();
                                    self.update(|journal| {
                                        journal.supersede_operation_id = Some(saved_operation_id);
                                        journal.supersede_target = Some(saved_target);
                                    })?;
                                    operation_id
                                }
                            };
                            let superseded = match broker_before(
                                deadline,
                                broker.supersede_transition(
                                    &supersede_operation_id,
                                    frozen,
                                    desired.clone(),
                                ),
                            )
                            .await
                            {
                                Ok(response) => response,
                                Err(BrokerError::Timeout)
                                | Err(BrokerError::Api(
                                    ClientApiError::Transport(_)
                                    | ClientApiError::ControlTransportUnavailable,
                                )) => {
                                    return Ok(SwitchProgress::Pending {
                                        retry_after_seconds: delay,
                                    });
                                }
                                Err(error) => return Err(error.into()),
                            };
                            if superseded.state == RuntimeSwitchState::Retry {
                                let delay =
                                    superseded.retry_after_seconds.unwrap_or(delay).clamp(1, 30);
                                self.update(|journal| {
                                    journal.retry = Some(SwitchRetryV1 {
                                        attempt,
                                        retry_after_seconds: delay,
                                        retry_not_before_unix_ms: unix_time_ms()
                                            .saturating_add(u64::from(delay) * 1000),
                                    });
                                })?;
                                return Ok(SwitchProgress::Pending {
                                    retry_after_seconds: delay,
                                });
                            }
                            let successor_id = superseded.reconcile_operation_id.clone();
                            let successor_source = broker.transition_source().await?;
                            let mut successor_request = journal.reconcile_request();
                            successor_request.operation_id = successor_id.clone();
                            successor_request.source_identity =
                                successor_source.identity().cloned();
                            successor_request.expected_session_generation =
                                successor_source.expected_session_generation();
                            successor_request.target_identity = desired.clone();
                            let successor =
                                FrozenReconcileRequest::new(successor_request, &successor_source)?;
                            let successor_fingerprint = successor.request_fingerprint().to_owned();
                            self.update(|journal| {
                                journal.active_reconcile_operation_id = Some(successor_id.clone());
                                journal.active_session_generation =
                                    successor_source.expected_session_generation();
                                journal.target_identity = desired;
                                journal.request_fingerprint = successor_fingerprint;
                                journal.retry = None;
                                journal.resume_operation_id = Some(Uuid::new_v4().to_string());
                                journal.decision = Some(SwitchDecision::Apply);
                                journal.phase = SwitchPhase::AuthResuming;
                            })?;
                            broker
                                .finish_supersede(
                                    &supersede_operation_id,
                                    &superseded.reconcile_operation_id,
                                )
                                .await?;
                            self.update(|journal| {
                                journal.supersede_operation_id = None;
                                journal.supersede_target = None;
                            })?;
                            continue;
                        }
                    }
                    self.update(|journal| {
                        journal.retry = None;
                        journal.resume_operation_id = Some(Uuid::new_v4().to_string());
                        journal.decision = Some(if cancel {
                            SwitchDecision::Cancel
                        } else {
                            SwitchDecision::Apply
                        });
                        journal.phase = SwitchPhase::AuthResuming;
                    })?;
                }
                SwitchPhase::AuthResuming => {
                    if journal.cancel_requested
                        && journal.decision == Some(SwitchDecision::Apply)
                        && journal.active_reconcile_operation_id.is_none()
                        && broker
                            .transition_resume_is_undispatched(
                                journal
                                    .active_reconcile_operation_id
                                    .as_deref()
                                    .unwrap_or(&journal.operation_id),
                            )
                            .await?
                    {
                        // Prepared intent may be cancelled; a protected ticket
                        // (even outcome unknown) must instead replay unchanged.
                        self.update(|journal| {
                            journal.decision = Some(SwitchDecision::Cancel);
                            journal.resume_operation_id = Some(Uuid::new_v4().to_string());
                            journal.retry = None;
                        })?;
                        continue;
                    }
                    if let Some(retry) = &journal.retry {
                        if unix_time_ms() < retry.retry_not_before_unix_ms {
                            return Ok(SwitchProgress::Pending {
                                retry_after_seconds: retry.retry_after_seconds,
                            });
                        }
                    }
                    if let (Some(operation_id), Some(supersede_target), Some(successor_id)) = (
                        journal.supersede_operation_id.as_deref(),
                        journal.supersede_target.as_ref(),
                        journal.active_reconcile_operation_id.as_deref(),
                    ) {
                        if &journal.target_identity == supersede_target {
                            broker.finish_supersede(operation_id, successor_id).await?;
                            self.update(|journal| {
                                journal.supersede_operation_id = None;
                                journal.supersede_target = None;
                            })?;
                            continue;
                        }
                    }
                    let decision = journal.decision.ok_or(SwitchError::RecoveryRequired)?;
                    let target = match decision {
                        SwitchDecision::Apply => journal.target_identity.clone(),
                        SwitchDecision::Cancel => RuntimeTarget::from_identity(
                            journal
                                .source_identity
                                .as_ref()
                                .ok_or(SwitchError::RecoveryRequired)?,
                        ),
                    };
                    let resumed = broker_before(
                        deadline,
                        broker.resume_transition_for_installed_target(
                            ResumeArguments {
                                operation_id: journal
                                    .resume_operation_id
                                    .clone()
                                    .ok_or(SwitchError::RecoveryRequired)?,
                                reconcile_operation_id: journal
                                    .active_reconcile_operation_id
                                    .clone()
                                    .unwrap_or_else(|| journal.operation_id.clone()),
                                decision: match decision {
                                    SwitchDecision::Apply => "apply",
                                    SwitchDecision::Cancel => "cancel",
                                }
                                .into(),
                                target,
                                expected_session_generation: journal
                                    .active_session_generation
                                    .or(journal.expected_session_generation),
                            },
                            self.installed_target.as_ref(),
                        ),
                    )
                    .await;
                    #[cfg(target_os = "macos")]
                    if resumed.is_err() {
                        broker.record_switch_failure("resume");
                    }
                    let resumed = resumed?;
                    if decision == SwitchDecision::Apply {
                        let selection = current_selection(&self.owner, &self.manifest)
                            .map_err(SwitchJournalError::Io)?;
                        let desired_slot =
                            selection.pending_slot.unwrap_or(selection.selected_slot);
                        let desired = RuntimeTarget::from_identity(
                            &self
                                .manifest
                                .identity(desired_slot, None)
                                .map_err(|_| SwitchError::RecoveryRequired)?,
                        );
                        if RuntimeTarget::from_identity(resumed.identity()) != desired {
                            let predecessor = broker
                                .restore_transition_request(
                                    journal.reconcile_request(),
                                    &journal.request_fingerprint,
                                )
                                .await?;
                            let successor = broker
                                .prepare_completed_apply_reconcile(
                                    predecessor,
                                    journal
                                        .resume_operation_id
                                        .as_deref()
                                        .ok_or(SwitchError::RecoveryRequired)?,
                                    desired,
                                    journal
                                        .supersede_operation_id
                                        .as_deref()
                                        .zip(journal.supersede_target.as_ref()),
                                )
                                .await?;
                            // Keep the original root identity, stop receipt and
                            // cleanup snapshot. Only the active server request
                            // advances, after its protected capture is durable.
                            self.update(|journal| {
                                journal.active_reconcile_operation_id =
                                    Some(successor.request().operation_id.clone());
                                journal.active_session_generation =
                                    successor.request().expected_session_generation;
                                journal.target_identity =
                                    successor.request().target_identity.clone();
                                journal.request_fingerprint =
                                    successor.request_fingerprint().to_owned();
                                journal.resume_operation_id = None;
                                journal.decision = None;
                                journal.retry = None;
                                journal.supersede_operation_id = None;
                                journal.supersede_target = None;
                                journal.phase = SwitchPhase::ServerReconciling;
                            })?;
                            continue;
                        }
                    }
                    let access = resumed
                        .current_access()
                        .ok_or(SwitchError::RecoveryRequired)?;
                    let local = journal
                        .local_stop_receipt
                        .as_ref()
                        .ok_or(SwitchError::RecoveryRequired)?;
                    if let Err(error) = control
                        .complete_cleanup_and_admit(snapshot, local, access)
                        .await
                    {
                        #[cfg(target_os = "macos")]
                        {
                            broker.record_switch_failure("cleanup_admission");
                            if let Ok(mut failures) = self.admission_failures.lock() {
                                match failures.as_mut() {
                                    Some((id, count)) if *id == journal.operation_id => {
                                        *count = count.saturating_add(1)
                                    }
                                    _ => *failures = Some((journal.operation_id.clone(), 1)),
                                }
                            }
                        }
                        return Err(error.into());
                    }
                    #[cfg(target_os = "macos")]
                    if let Ok(mut failures) = self.admission_failures.lock() {
                        *failures = None;
                    }
                    let selected = match decision {
                        SwitchDecision::Apply => journal.target_identity.runtime_slot,
                        SwitchDecision::Cancel => {
                            journal
                                .source_identity
                                .as_ref()
                                .ok_or(SwitchError::RecoveryRequired)?
                                .slot
                        }
                    };
                    finish_selection(&self.owner, &self.manifest, selected)
                        .map_err(SwitchJournalError::Io)?;
                    self.update(|journal| journal.phase = SwitchPhase::Complete)?;
                }
                SwitchPhase::Complete => return Ok(SwitchProgress::Ready),
            }
        }
    }

    async fn stop_handoff(
        &self,
        control: &Arc<dyn RuntimeSwitchControl>,
        handoff: RuntimeCleanupHandoff,
    ) -> Result<(), SwitchError> {
        let journal = self.snapshot()?.ok_or(SwitchJournalError::Invalid)?;
        let snapshot = handoff.snapshot();
        if journal.runtime_snapshot.as_ref() != Some(snapshot) {
            return Err(SwitchError::RecoveryRequired);
        }
        if journal.phase == SwitchPhase::Requested {
            self.update(|journal| journal.phase = SwitchPhase::CleanupHandedOff)?;
        }
        self.update(|journal| journal.phase = SwitchPhase::RuntimeStopping)?;
        let preserve_child =
            self.inherited_stop_operation.as_deref() == Some(journal.operation_id.as_str());
        let forced = if journal.force_stop_requested && !preserve_child {
            control.force_stop(&journal.operation_id, snapshot).await?;
            true
        } else {
            let mut graceful_budget = std::time::Duration::from_secs(5);
            if self.manifest.latest().platform != "android"
                || (!preserve_child && snapshot.slot != journal.target_identity.runtime_slot)
            {
                // A live slot switch starts with a V1 control on Android too.
                // Dropping its waiter at 5s closes the whole channel before
                // the 10s ACK deadline. Keep the local Stop budget after it.
                // Leave inherited and same-slot Android update budgets intact.
                graceful_budget += crate::ipc::REQUEST_BUDGET;
            }
            match tokio::time::timeout(
                graceful_budget,
                control.graceful_stop(&journal.operation_id, snapshot),
            )
            .await
            {
                Ok(Ok(())) => false,
                // The previous owner's force intent is not authority to kill
                // the successor, even if it launched the same slot/version.
                Ok(Err(error)) if preserve_child => return Err(error.into()),
                Err(_) if preserve_child => return Err(SwitchError::RecoveryRequired),
                Ok(Err(_)) | Err(_) => {
                    self.update(|journal| journal.force_stop_requested = true)?;
                    control.force_stop(&journal.operation_id, snapshot).await?;
                    true
                }
            }
        };
        let receipt = LocalStopReceiptV1 {
            operation_id: journal.operation_id,
            source_scope_fingerprint: journal.source_scope_fingerprint,
            runtime_slot: snapshot.slot,
            runtime_version: snapshot.runtime_version.clone(),
            forced,
        };
        self.update(|journal| {
            journal.local_stop_receipt = Some(receipt);
            journal.phase = SwitchPhase::LocalStopped;
        })?;
        Ok(())
    }

    fn update(
        &self,
        change: impl FnOnce(&mut SwitchJournalV1),
    ) -> Result<SwitchJournalV1, SwitchJournalError> {
        let _guard = self.owner.lock_transition_journal()?;
        let mut journal = load_journal(&self.path)?.ok_or(SwitchJournalError::Invalid)?;
        change(&mut journal);
        validate_journal(&journal)?;
        let bytes = serde_json::to_vec(&journal).map_err(|_| SwitchJournalError::Invalid)?;
        if bytes.len() > MAX_SWITCH_JOURNAL_BYTES {
            return Err(SwitchJournalError::Invalid);
        }
        atomic_nonsecret_write(&self.path, &bytes)?;
        Ok(journal)
    }
}

#[async_trait]
impl RuntimeStartPreflight for SwitchCoordinator {
    async fn before_tunnel_start(&self) -> Result<(), CoreError> {
        match SwitchCoordinator::before_tunnel_start(self).await {
            Ok(()) => Ok(()),
            Err(_) => Err(CoreError::AuthRecoveryRequired),
        }
    }
    fn check_start_barrier(&self) -> Result<(), CoreError> {
        SwitchCoordinator::check_start_barrier(self).map_err(|_| CoreError::AuthRecoveryRequired)
    }
}

impl SwitchJournalV1 {
    fn reconcile_request(&self) -> RuntimeSwitchReconcileRequest {
        RuntimeSwitchReconcileRequest {
            operation_id: self
                .active_reconcile_operation_id
                .clone()
                .unwrap_or_else(|| self.operation_id.clone()),
            source_identity: self.source_identity.clone(),
            target_identity: self.target_identity.clone(),
            expected_session_generation: self.expected_session_generation,
            cleanup_contract_version: self.cleanup_envelope.cleanup_contract_version,
            lease_ids: self.cleanup_envelope.lease_ids.clone(),
            redundant_session_ids: self.cleanup_envelope.redundant_session_ids.clone(),
            client_operation_ids: self
                .cleanup_envelope
                .operations
                .iter()
                .map(|operation| operation.operation_id.clone())
                .collect(),
        }
    }
}

// Only protected broker/HTTP waits use the earlier cutoff. The caller reserves
// time for native cleanup/admission acknowledgements and the IPC reply.
async fn broker_before<T>(
    deadline: Option<Instant>,
    work: impl Future<Output = Result<T, BrokerError>>,
) -> Result<T, BrokerError> {
    match deadline {
        Some(deadline) => {
            if Instant::now() >= deadline {
                return Err(BrokerError::Timeout);
            }
            timeout_at(deadline, work)
                .await
                .map_err(|_| BrokerError::Timeout)?
        }
        None => work.await,
    }
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or_default()
}

fn retry_delay(attempt: u32) -> u32 {
    1_u32
        .checked_shl(attempt.saturating_sub(1).min(5))
        .unwrap_or(30)
        .min(30)
}

/// The journal rename is the sole switch-intent commit. Preference consumers
/// project this validated intent; a second selection-file write is not required
/// to remember Requested. Terminal/foreign-container journals cannot retarget it.
pub(crate) fn desired_slot_from_journal(
    path: &PathBuf,
    manifest: &VerifiedContainerManifest,
) -> io::Result<Option<nelomai_contracts::RuntimeSlot>> {
    let Some(journal) = load_journal(path).map_err(|_| crate::installed_runtime::blocked())? else {
        return Ok(None);
    };
    if journal.phase == SwitchPhase::Complete
        || journal.target_identity.container_version != manifest.manifest().container_version
    {
        return Ok(None);
    }
    let target = if journal.cancel_requested {
        journal
            .source_identity
            .as_ref()
            .map(RuntimeTarget::from_identity)
    } else {
        Some(journal.target_identity)
    };
    Ok(target
        .filter(|target| {
            manifest
                .identity(target.runtime_slot, None)
                .is_ok_and(|identity| RuntimeTarget::from_identity(&identity) == *target)
        })
        .map(|target| target.runtime_slot))
}

fn load_journal(path: &PathBuf) -> Result<Option<SwitchJournalV1>, SwitchJournalError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take((MAX_SWITCH_JOURNAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SWITCH_JOURNAL_BYTES {
        return Err(SwitchJournalError::Invalid);
    }
    let journal: SwitchJournalV1 =
        serde_json::from_slice(&bytes).map_err(|_| SwitchJournalError::Invalid)?;
    validate_journal(&journal)?;
    Ok(Some(journal))
}

fn validate_journal(journal: &SwitchJournalV1) -> Result<(), SwitchJournalError> {
    if journal.schema_version != SWITCH_SCHEMA_VERSION
        || !canonical_uuid(&journal.operation_id)
        || !valid_fingerprint(&journal.request_fingerprint)
        || !valid_fingerprint(&journal.source_scope_fingerprint)
        || !journal.cleanup_envelope.validate()
        || journal
            .source_device_id
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 256)
    {
        return Err(SwitchJournalError::Invalid);
    }
    match &journal.source_identity {
        Some(source)
            if source.validate().is_ok()
                && source.session_generation == journal.expected_session_generation
                && source.session_generation.is_some() => {}
        None if journal.expected_session_generation.is_none() => {}
        _ => return Err(SwitchJournalError::Invalid),
    }
    journal
        .target_identity
        .identity(None)
        .map_err(|_| SwitchJournalError::Invalid)?;
    if journal
        .resume_operation_id
        .as_ref()
        .is_some_and(|value| !canonical_uuid(value))
        || journal.resume_operation_id.is_some() != journal.decision.is_some()
        || journal
            .active_reconcile_operation_id
            .as_ref()
            .is_some_and(|value| !canonical_uuid(value) || value == &journal.operation_id)
        || journal.active_reconcile_operation_id.is_some()
            != journal.active_session_generation.is_some()
        || journal
            .active_session_generation
            .is_some_and(|generation| generation == 0 || generation > i64::MAX as u64)
        || journal.supersede_operation_id.is_some() != journal.supersede_target.is_some()
        || journal
            .supersede_operation_id
            .as_ref()
            .is_some_and(|value| !canonical_uuid(value))
        || journal
            .supersede_target
            .as_ref()
            .is_some_and(|target| target.identity(None).is_err())
        || journal.supersede_operation_id.is_some()
            && !matches!(
                journal.phase,
                SwitchPhase::ServerReconciling | SwitchPhase::AuthResuming
            )
        || journal.retry.as_ref().is_some_and(|retry| {
            !(1..=32).contains(&retry.attempt)
                || !(1..=30).contains(&retry.retry_after_seconds)
                || retry.retry_not_before_unix_ms == 0
        })
        || matches!(
            journal.phase,
            SwitchPhase::AuthResuming | SwitchPhase::Complete
        ) != (journal.resume_operation_id.is_some() && journal.decision.is_some())
    {
        return Err(SwitchJournalError::Invalid);
    }
    if let Some(snapshot) = &journal.runtime_snapshot {
        validate_runtime_snapshot(journal, snapshot)?;
    }
    if matches!(
        journal.phase,
        SwitchPhase::LocalStopped
            | SwitchPhase::ServerReconciling
            | SwitchPhase::AuthResuming
            | SwitchPhase::Complete
    ) {
        let receipt = journal
            .local_stop_receipt
            .as_ref()
            .ok_or(SwitchJournalError::Invalid)?;
        let snapshot = journal
            .runtime_snapshot
            .as_ref()
            .ok_or(SwitchJournalError::Invalid)?;
        if receipt.operation_id != journal.operation_id
            || receipt.source_scope_fingerprint != journal.source_scope_fingerprint
            || receipt.runtime_slot != snapshot.slot
            || receipt.runtime_version != snapshot.runtime_version
        {
            return Err(SwitchJournalError::Invalid);
        }
    } else if journal.local_stop_receipt.is_some() {
        return Err(SwitchJournalError::Invalid);
    }
    Ok(())
}

fn validate_runtime_snapshot(
    journal: &SwitchJournalV1,
    snapshot: &RuntimeCleanupSnapshotV1,
) -> Result<(), SwitchJournalError> {
    if snapshot.runtime_version.is_empty()
        || snapshot.runtime_version.len() > 64
        || snapshot.operations.iter().any(|operation| {
            operation.request_fingerprint.is_some() != operation.contract_version.is_some()
        })
    {
        return Err(SwitchJournalError::Invalid);
    }
    let projected =
        CleanupEnvelopeV1::from_runtime_snapshot(snapshot, CleanupEngineRoleV1::Primary, None)
            .map_err(|_| SwitchJournalError::Invalid)?;
    if projected != journal.cleanup_envelope {
        return Err(SwitchJournalError::Invalid);
    }
    match (&journal.source_identity, &snapshot.auth_scope) {
        (None, None) if snapshot.cleanup_only => {}
        (Some(identity), Some(scope)) if !snapshot.cleanup_only => {
            scope.validate().map_err(|_| SwitchJournalError::Invalid)?;
            if &scope.identity != identity
                || snapshot.slot != identity.slot
                || snapshot.runtime_version != identity.runtime_version
            {
                return Err(SwitchJournalError::Invalid);
            }
            let fingerprint = digest_json(&serde_json::json!({
                "auth_epoch": scope.auth_epoch,
                "family": scope.family,
                "identity": identity,
                "device_id": journal.source_device_id,
            }))
            .map_err(|_| SwitchJournalError::Invalid)?;
            if fingerprint != journal.source_scope_fingerprint {
                return Err(SwitchJournalError::Invalid);
            }
        }
        _ => return Err(SwitchJournalError::Invalid),
    }
    Ok(())
}

fn validate_new_target(
    journal: &SwitchJournalV1,
    manifest: &VerifiedContainerManifest,
) -> Result<(), SwitchJournalError> {
    let selected = manifest
        .identity(journal.target_identity.runtime_slot, None)
        .map_err(|_| SwitchJournalError::Invalid)?;
    if RuntimeTarget::from_identity(&selected) != journal.target_identity {
        return Err(SwitchJournalError::Invalid);
    }
    Ok(())
}

fn canonical_uuid(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value)
}
